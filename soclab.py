#!/usr/bin/env python3
"""SOC Lab incremental bootstrap CLI — MVP 0.2.

MVP 0.1: reproducible Wazuh laboratory baseline.
MVP 0.2.3: Wazuh alerts -> project-owned bridge -> Apache Kafka.
MVP 0.2.2: Docker Desktop pause-state recovery for the platform stack.

The helper intentionally keeps Wazuh as the L1 SIEM/correlation boundary. Kafka is
added after Wazuh correlation and is not placed in front of agent ingestion.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PIN_FILE = ROOT / "infra" / "wazuh" / "pin.env"
PLATFORM_PIN_FILE = ROOT / "infra" / "platform" / "pin.env"
VENDOR = ROOT / "vendor" / "wazuh-docker"
SINGLE = VENDOR / "single-node"
AGENT = VENDOR / "wazuh-agent"
PLATFORM = ROOT / "infra" / "platform"
PLATFORM_RUNTIME_ENV = PLATFORM / ".env.runtime"
LAB_LOG_DIR = ROOT / "lab" / "logs"
SYNTHETIC_LOG = LAB_LOG_DIR / "synthetic.log"


def load_env_file(path: Path) -> dict[str, str]:
    data: dict[str, str] = {}
    if not path.exists():
        return data
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        data[k.strip()] = v.strip()
    return data


PIN = load_env_file(PIN_FILE)
PLATFORM_PIN = load_env_file(PLATFORM_PIN_FILE)
REPO = PIN["WAZUH_DOCKER_REPO"]
VERSION = PIN["WAZUH_VERSION"]
WAZUH_PROJECT = PIN.get("WAZUH_COMPOSE_PROJECT", "soclab-wazuh")
AGENT_PROJECT = PIN.get("WAZUH_AGENT_PROJECT", "soclab-agent")
PLATFORM_PROJECT = PLATFORM_PIN.get("PLATFORM_COMPOSE_PROJECT", "soclab-platform")
KAFKA_IMAGE = PLATFORM_PIN.get("KAFKA_IMAGE", "apache/kafka:4.3.2")
KAFKA_PYTHON_VERSION = PLATFORM_PIN.get("KAFKA_PYTHON_VERSION", "3.0.12")
KAFKA_CONTAINER = "soclab-kafka"
BRIDGE_CONTAINER = "soclab-ingest-bridge"
RAW_TOPIC = "soc.alerts.raw"
DLQ_TOPIC = "soc.dlq"


def run(cmd: list[str], cwd: Path | None = None, check: bool = True) -> subprocess.CompletedProcess:
    pretty = " ".join(cmd)
    print(f"\n$ {pretty}")
    return subprocess.run(cmd, cwd=str(cwd) if cwd else None, check=check, text=True)


def run_capture(cmd: list[str], cwd: Path | None = None, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        check=check,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )


def capture(cmd: list[str], cwd: Path | None = None) -> str:
    return subprocess.check_output(cmd, cwd=str(cwd) if cwd else None, text=True, stderr=subprocess.STDOUT).strip()


def have(binary: str) -> bool:
    return shutil.which(binary) is not None


def docker_compose_ok() -> bool:
    try:
        subprocess.run(["docker", "compose", "version"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except Exception:
        return False


def port_free(port: int) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.3)
    try:
        return s.connect_ex(("127.0.0.1", port)) != 0
    finally:
        s.close()


def docker_project_containers(project: str) -> list[str]:
    if not have("docker"):
        return []
    cp = run_capture(
        ["docker", "ps", "-a", "--filter", f"label=com.docker.compose.project={project}", "--format", "{{.ID}}"],
        check=False,
    )
    return [x.strip() for x in cp.stdout.splitlines() if x.strip()]


def print_project_status(project: str, title: str) -> None:
    print(f"\n--- {title} ({project}) ---")
    cp = run_capture(
        [
            "docker",
            "ps",
            "-a",
            "--filter",
            f"label=com.docker.compose.project={project}",
            "--format",
            "table {{.Names}}\t{{.Status}}\t{{.Ports}}",
        ],
        check=False,
    )
    print(cp.stdout.strip() or "No containers found.")




def container_state(name: str) -> str:
    cp = run_capture(["docker", "inspect", "-f", "{{.State.Status}}", name], check=False)
    return cp.stdout.strip() if cp.returncode == 0 else "missing"


def container_restart_count(name: str) -> int:
    cp = run_capture(["docker", "inspect", "-f", "{{.RestartCount}}", name], check=False)
    if cp.returncode != 0:
        return -1
    try:
        return int(cp.stdout.strip())
    except ValueError:
        return -1


def wait_container_stable(name: str, seconds: int = 8) -> bool:
    """Require a container to stay running without increasing RestartCount."""
    if container_state(name) != "running":
        return False
    start_restarts = container_restart_count(name)
    deadline = time.time() + seconds
    while time.time() < deadline:
        time.sleep(1)
        if container_state(name) != "running":
            return False
        current = container_restart_count(name)
        if start_restarts >= 0 and current != start_restarts:
            return False
    return True


def project_paused_containers(project: str) -> list[str]:
    cp = run_capture(
        [
            "docker", "ps", "-a",
            "--filter", f"label=com.docker.compose.project={project}",
            "--filter", "status=paused",
            "--format", "{{.Names}}",
        ],
        check=False,
    )
    return [x.strip() for x in cp.stdout.splitlines() if x.strip()]


def unpause_project(project: str, title: str) -> int:
    """Safely unpause every paused container in a Compose project."""
    resumed = 0
    paused = project_paused_containers(project)
    if not paused:
        print(f"[OK] {title}: no paused containers")
        return resumed
    print(f"Resuming {title}: {', '.join(paused)}")
    for name in paused:
        cp = run_capture(["docker", "unpause", name], check=False)
        if cp.returncode == 0:
            resumed += 1
            print(f"[OK] resumed {name}")
        else:
            print(f"[WARN] could not resume {name}: {cp.stdout.strip()}")
    return resumed


def preflight_pipeline() -> list[str]:
    problems: list[str] = []
    for project, label in ((WAZUH_PROJECT, "Wazuh central"), (AGENT_PROJECT, "Wazuh agent")):
        paused = project_paused_containers(project)
        if paused:
            problems.append(f"{label} has paused containers: {', '.join(paused)}")
    state = container_state(BRIDGE_CONTAINER)
    if state != "running":
        problems.append(f"Ingest bridge state is {state!r}; expected 'running'.")
    elif container_restart_count(BRIDGE_CONTAINER) > 0:
        # A non-zero restart count is informational by itself; require current stability.
        if not wait_container_stable(BRIDGE_CONTAINER, seconds=3):
            problems.append("Ingest bridge is restarting or unstable.")
    kstate = container_state(KAFKA_CONTAINER)
    if kstate != "running":
        problems.append(f"Kafka state is {kstate!r}; expected 'running'.")
    return problems

def doctor(_: argparse.Namespace) -> int:
    print("SOC Lab doctor — MVP 0.2.3")
    print(f"OS: {platform.platform()}")
    print(f"Python: {sys.version.split()[0]}")
    print(f"Pinned Wazuh: {VERSION}")
    print(f"Pinned Kafka: {KAFKA_IMAGE}")
    failures = 0

    for name in ("git", "docker"):
        ok = have(name)
        print(f"[{'OK' if ok else 'FAIL'}] {name}")
        failures += 0 if ok else 1

    compose = docker_compose_ok() if have("docker") else False
    print(f"[{'OK' if compose else 'FAIL'}] docker compose")
    failures += 0 if compose else 1

    if have("docker"):
        try:
            subprocess.run(["docker", "info"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            print("[OK] Docker daemon reachable")
        except Exception:
            print("[FAIL] Docker daemon is not reachable. Start Docker Engine/Desktop.")
            failures += 1

    required_ports = [443, 1514, 1515, 55000, 9200, 9092]
    busy = [p for p in required_ports if not port_free(p)]
    if busy:
        print(f"[WARN] Ports already in use: {busy}. This is expected for an already-running lab.")
    else:
        print("[OK] Common Wazuh/Kafka TCP ports appear free")

    free_gb = shutil.disk_usage(ROOT).free / (1024 ** 3)
    print(f"[{'OK' if free_gb >= 50 else 'WARN'}] Free disk: {free_gb:.1f} GB (Wazuh baseline target >= 50 GB)")

    if platform.system() == "Linux" and have("sysctl"):
        try:
            value = capture(["sysctl", "-n", "vm.max_map_count"])
            ivalue = int(value)
            print(f"[{'OK' if ivalue >= 262144 else 'WARN'}] vm.max_map_count={ivalue} (target >= 262144)")
        except Exception as exc:
            print(f"[WARN] Could not inspect vm.max_map_count: {exc}")
    elif platform.system() == "Windows":
        print("[INFO] Docker Desktop/WSL2 users: vm.max_map_count applies inside the Linux Docker host.")

    if failures:
        print(f"\nDoctor found {failures} blocking prerequisite(s).")
        return 1
    print("\nEnvironment is ready.")
    return 0


def bootstrap(_: argparse.Namespace) -> int:
    if not have("git"):
        raise SystemExit("Git is required. Run `python soclab.py doctor` first.")

    VENDOR.parent.mkdir(parents=True, exist_ok=True)
    if not VENDOR.exists():
        run(["git", "clone", "--depth", "1", "--branch", VERSION, REPO, str(VENDOR)])
    else:
        print(f"Vendor repository already exists: {VENDOR}")
        run(["git", "fetch", "--tags", "origin"], cwd=VENDOR)
        run(["git", "checkout", VERSION], cwd=VENDOR)

    actual = capture(["git", "describe", "--tags", "--exact-match"], cwd=VENDOR)
    if actual != VERSION:
        raise SystemExit(f"Unexpected Wazuh checkout: {actual!r}, expected {VERSION!r}")
    print(f"[OK] Wazuh Docker pinned to {actual}")
    return 0


def ensure_vendor() -> None:
    if not SINGLE.exists():
        raise SystemExit("Wazuh vendor tree is missing. Run `python soclab.py bootstrap` first.")


def certs_present() -> bool:
    return (SINGLE / "config" / "wazuh_indexer_ssl_certs" / "root-ca.pem").exists()


def wait_dashboard(timeout: int = 180) -> bool:
    context = ssl._create_unverified_context()
    deadline = time.time() + timeout
    url = "https://127.0.0.1/"
    while time.time() < deadline:
        try:
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, context=context, timeout=4) as resp:
                if resp.status in (200, 302, 401):
                    return True
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            pass
        time.sleep(5)
    return False


def up(_: argparse.Namespace) -> int:
    ensure_vendor()
    if not docker_compose_ok():
        raise SystemExit("Docker Compose is not available. Run `python soclab.py doctor`.")

    if not certs_present():
        print("Generating Wazuh self-signed certificates...")
        run(["docker", "compose", "-f", "generate-indexer-certs.yml", "run", "--rm", "generator"], cwd=SINGLE)
    else:
        print("[OK] Existing Wazuh certificates detected")

    run(["docker", "compose", "-p", WAZUH_PROJECT, "up", "-d"], cwd=SINGLE)
    print("Waiting for dashboard readiness (self-signed TLS)...")
    if wait_dashboard():
        print("[OK] Wazuh dashboard responds at https://localhost")
    else:
        print("[WARN] Dashboard did not respond within the wait window. Use `python soclab.py status`.")
    print("Default upstream lab credentials: admin / SecretPassword. Change them before any non-local use.")
    return 0


def _locate_agent_conf() -> Path:
    candidate = AGENT / "config" / "wazuh-agent-conf"
    if candidate.is_file():
        return candidate
    if candidate.is_dir():
        nested = candidate / "ossec.conf"
        if nested.is_file():
            return nested
    matches = list((AGENT / "config").rglob("ossec.conf")) if (AGENT / "config").exists() else []
    if len(matches) == 1:
        return matches[0]
    raise SystemExit("Could not locate the upstream Wazuh agent ossec.conf. Upstream layout may have changed.")


def patch_agent() -> None:
    compose = AGENT / "docker-compose.yml"
    if not compose.exists():
        raise SystemExit("Upstream Wazuh agent compose file not found.")
    text = compose.read_text(encoding="utf-8")
    text = text.replace("WAZUH_MANAGER_SERVER=<WAZUH_MANAGER_IP>", "WAZUH_MANAGER_SERVER=host.docker.internal")

    if "host.docker.internal:host-gateway" not in text:
        text = text.replace(
            "    restart: always\n",
            "    restart: always\n    extra_hosts:\n      - \"host.docker.internal:host-gateway\"\n",
            1,
        )
    mount = "      - ../../../lab/logs:/var/log/soc-lab:ro"
    if mount not in text:
        marker = "      - ./config/wazuh-agent-conf:/wazuh-config-mount/etc/ossec.conf"
        if marker not in text:
            raise SystemExit("Could not patch agent volume layout; upstream compose changed.")
        text = text.replace(marker, marker + "\n" + mount, 1)
    compose.write_text(text, encoding="utf-8")

    conf = _locate_agent_conf()
    ctext = conf.read_text(encoding="utf-8")
    marker = "/var/log/soc-lab/synthetic.log"
    if marker not in ctext:
        block = """
  <!-- SOC-LAB: controlled synthetic log source -->
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/soc-lab/synthetic.log</location>
  </localfile>
"""
        pos = ctext.rfind("</ossec_config>")
        if pos < 0:
            raise SystemExit("Could not patch agent config: closing </ossec_config> not found.")
        ctext = ctext[:pos] + block + ctext[pos:]
        conf.write_text(ctext, encoding="utf-8")


def agent(_: argparse.Namespace) -> int:
    ensure_vendor()
    if not AGENT.exists():
        raise SystemExit("Official wazuh-agent directory not found in vendor checkout.")
    LAB_LOG_DIR.mkdir(parents=True, exist_ok=True)
    SYNTHETIC_LOG.touch(exist_ok=True)
    patch_agent()
    run(["docker", "compose", "-p", AGENT_PROJECT, "up", "-d"], cwd=AGENT)
    print("[OK] Laboratory Wazuh agent started.")
    print("Open Wazuh -> Agent management -> Summary and confirm the agent becomes active.")
    return 0


def discover_running_agent_log_dir() -> Path | None:
    """Find the host directory mounted at /var/log/soc-lab by an existing MVP 0.1/0.2 agent."""
    for cid in docker_project_containers(AGENT_PROJECT):
        cp = run_capture(["docker", "inspect", "-f", "{{json .Mounts}}", cid], check=False)
        if cp.returncode != 0 or not cp.stdout.strip():
            continue
        try:
            mounts = json.loads(cp.stdout.strip())
        except json.JSONDecodeError:
            continue
        for m in mounts:
            if m.get("Destination") == "/var/log/soc-lab" and m.get("Type") == "bind":
                src = m.get("Source")
                if src:
                    candidate = Path(src)
                    if candidate.exists():
                        return candidate
    return None


def append_synthetic_event(username: str = "soclab", srcip: str = "203.0.113.10") -> tuple[Path, str]:
    log_dir = discover_running_agent_log_dir() or LAB_LOG_DIR
    log_dir.mkdir(parents=True, exist_ok=True)
    path = log_dir / "synthetic.log"
    now = dt.datetime.now().astimezone()
    stamp = now.strftime("%b %d %H:%M:%S")
    line = f"{stamp} soclab sshd[4242]: Failed password for invalid user {username} from {srcip} port 4242 ssh2"
    with path.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(line + "\n")
    return path, line


def generate(_: argparse.Namespace) -> int:
    path, line = append_synthetic_event()
    print("Synthetic event appended:")
    print(line)
    print(f"File: {path}")
    if path.parent != LAB_LOG_DIR:
        print("[INFO] Reused the log directory mounted by the already-running MVP 0.1 agent.")
    print("Search Wazuh for 203.0.113.10 or 'invalid user soclab'.")
    return 0


def discover_wazuh_logs_volume() -> str:
    cp = run_capture(
        [
            "docker",
            "volume",
            "ls",
            "--filter",
            f"label=com.docker.compose.project={WAZUH_PROJECT}",
            "--format",
            "{{.Name}}",
        ],
        check=False,
    )
    names = [x.strip() for x in cp.stdout.splitlines() if x.strip()]
    preferred = [n for n in names if n.endswith("_wazuh_logs")]
    candidates = preferred or [n for n in names if "wazuh_logs" in n]
    if len(candidates) == 1:
        return candidates[0]
    if not candidates:
        raise SystemExit(
            f"Could not discover the Wazuh logs Docker volume for project {WAZUH_PROJECT!r}. "
            "Confirm MVP 0.1 Wazuh is running with `python soclab.py status`."
        )
    raise SystemExit(f"Multiple possible Wazuh log volumes found: {candidates}")


def write_platform_runtime_env(wazuh_logs_volume: str) -> None:
    PLATFORM_RUNTIME_ENV.write_text(
        "\n".join(
            [
                "# Auto-generated by soclab.py; safe to regenerate.",
                f"WAZUH_LOGS_VOLUME={wazuh_logs_volume}",
                f"KAFKA_IMAGE={KAFKA_IMAGE}",
                f"KAFKA_PYTHON_VERSION={KAFKA_PYTHON_VERSION}",
                "",
            ]
        ),
        encoding="utf-8",
    )


def platform_compose_base() -> list[str]:
    return ["docker", "compose", "--env-file", str(PLATFORM_RUNTIME_ENV), "-p", PLATFORM_PROJECT]


def wait_container_healthy(name: str, timeout: int = 120) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        cp = run_capture(["docker", "inspect", "-f", "{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}", name], check=False)
        status = cp.stdout.strip()
        if status in {"healthy", "running"}:
            return True
        if status in {"unhealthy", "exited", "dead"}:
            return False
        time.sleep(3)
    return False


def create_topic(topic: str, retention_ms: int) -> None:
    run(
        [
            "docker",
            "exec",
            KAFKA_CONTAINER,
            "/opt/kafka/bin/kafka-topics.sh",
            "--bootstrap-server",
            "localhost:9092",
            "--create",
            "--if-not-exists",
            "--topic",
            topic,
            "--partitions",
            "1",
            "--replication-factor",
            "1",
            "--config",
            f"retention.ms={retention_ms}",
        ]
    )


def kafka_up(_: argparse.Namespace) -> int:
    if not docker_compose_ok():
        raise SystemExit("Docker Compose is required.")
    volume = discover_wazuh_logs_volume()
    print(f"[OK] Discovered Wazuh alert volume: {volume}")
    write_platform_runtime_env(volume)

    # Docker Desktop may preserve an older Compose project in the paused state.
    # `docker compose up` cannot start a paused container, so recover it first.
    unpause_project(PLATFORM_PROJECT, "Kafka + ingest bridge")

    cmd = platform_compose_base() + ["up", "-d", "--build"]
    run(cmd, cwd=PLATFORM)

    print("Waiting for Kafka health...")
    if not wait_container_healthy(KAFKA_CONTAINER, timeout=150):
        print("[ERROR] Kafka did not become healthy. Inspect `python soclab.py kafka-logs kafka`.")
        return 1

    create_topic(RAW_TOPIC, 72 * 60 * 60 * 1000)
    create_topic(DLQ_TOPIC, 7 * 24 * 60 * 60 * 1000)

    print("Waiting for ingest bridge stability...")
    deadline = time.time() + 45
    bridge_ok = False
    while time.time() < deadline:
        if wait_container_stable(BRIDGE_CONTAINER, seconds=8):
            bridge_ok = True
            break
        time.sleep(2)
    if not bridge_ok:
        print("[ERROR] Ingest bridge did not remain stable for 8 seconds. Recent logs:")
        run(["docker", "logs", "--tail", "100", BRIDGE_CONTAINER], check=False)
        return 1

    print(f"[OK] Kafka ready: localhost:9092 ({KAFKA_IMAGE})")
    print("[OK] Ingest bridge is running")
    print(f"[OK] Topic {RAW_TOPIC}: retention 72 h")
    print(f"[OK] Topic {DLQ_TOPIC}: retention 7 d")
    print("Bridge starts at the current end of Wazuh alerts.json on first execution, avoiding historical flood.")
    print("Next: `python soclab.py kafka-test`")
    return 0


def kafka_topics(_: argparse.Namespace) -> int:
    run(
        [
            "docker",
            "exec",
            KAFKA_CONTAINER,
            "/opt/kafka/bin/kafka-topics.sh",
            "--bootstrap-server",
            "localhost:9092",
            "--describe",
        ],
        check=False,
    )
    for topic in (RAW_TOPIC, DLQ_TOPIC):
        run(
            [
                "docker",
                "exec",
                KAFKA_CONTAINER,
                "/opt/kafka/bin/kafka-configs.sh",
                "--bootstrap-server",
                "localhost:9092",
                "--entity-type",
                "topics",
                "--entity-name",
                topic,
                "--describe",
            ],
            check=False,
        )
    return 0


def consume_topic_output(topic: str, timeout_ms: int = 3000, max_messages: int = 500) -> str:
    cp = run_capture(
        [
            "docker",
            "exec",
            KAFKA_CONTAINER,
            "/opt/kafka/bin/kafka-console-consumer.sh",
            "--bootstrap-server",
            "localhost:9092",
            "--topic",
            topic,
            "--from-beginning",
            "--timeout-ms",
            str(timeout_ms),
            "--max-messages",
            str(max_messages),
        ],
        check=False,
    )
    return cp.stdout


def kafka_peek(args: argparse.Namespace) -> int:
    output = consume_topic_output(args.topic, timeout_ms=args.timeout_ms, max_messages=args.max_messages)
    lines = [x for x in output.splitlines() if x.strip() and not x.startswith("[202")]
    if not lines:
        print(f"No messages read from {args.topic} within timeout.")
        return 1
    for line in lines[-args.tail :]:
        try:
            obj = json.loads(line)
            print(json.dumps(obj, indent=2, ensure_ascii=False))
        except json.JSONDecodeError:
            print(line)
    return 0


def kafka_test(_: argparse.Namespace) -> int:
    if not docker_project_containers(PLATFORM_PROJECT):
        raise SystemExit("Platform stack is not running. Run `python soclab.py kafka-up` first.")
    problems = preflight_pipeline()
    if problems:
        print("[FAIL] Pipeline preflight found blocking conditions:")
        for problem in problems:
            print(f"  - {problem}")
        print("\nIf Wazuh/agent containers are paused, unpause them before retrying.")
        print("Then run `python soclab.py status` and `python soclab.py bridge-logs`.")
        return 2
    marker = f"soclabtest-{uuid.uuid4().hex[:8]}"
    path, line = append_synthetic_event(username=marker)
    print("Generated unique end-to-end test event:")
    print(line)
    print(f"Source file: {path}")
    print("Waiting for Wazuh -> bridge -> Kafka...")

    deadline = time.time() + 60
    while time.time() < deadline:
        output = consume_topic_output(RAW_TOPIC, timeout_ms=2500, max_messages=1000)
        for raw in output.splitlines():
            raw = raw.strip()
            if not raw.startswith("{") or marker not in raw:
                continue
            try:
                obj = json.loads(raw)
            except json.JSONDecodeError:
                continue
            print("\n[OK] End-to-end event found in Kafka.")
            print(f"trace_id: {obj.get('trace_id')}")
            print(f"wazuh event_id: {obj.get('event_id')}")
            print(f"rule: {(obj.get('rule') or {}).get('id')} / {(obj.get('rule') or {}).get('description')}")
            print(f"agent: {(obj.get('agent') or {}).get('id')} / {(obj.get('agent') or {}).get('name')}")
            print(f"topic: {RAW_TOPIC}")
            return 0
        time.sleep(2)

    print("[FAIL] Unique event was not observed in Kafka within 60 seconds.")
    print("Inspect:")
    print("  python soclab.py bridge-logs")
    print("  python soclab.py kafka-peek --tail 5")
    print("  Wazuh dashboard search for the generated marker")
    return 2


def bridge_logs(args: argparse.Namespace) -> int:
    run(["docker", "logs", "--tail", str(args.tail), BRIDGE_CONTAINER], check=False)
    return 0


def kafka_logs(args: argparse.Namespace) -> int:
    target = BRIDGE_CONTAINER if args.service == "bridge" else KAFKA_CONTAINER
    run(["docker", "logs", "--tail", str(args.tail), target], check=False)
    return 0


def kafka_down(_: argparse.Namespace) -> int:
    if PLATFORM_RUNTIME_ENV.exists():
        run(platform_compose_base() + ["down"], cwd=PLATFORM, check=False)
    else:
        print("Platform runtime env not found; nothing managed from this folder.")
    return 0


def resume(_: argparse.Namespace) -> int:
    resumed = 0
    for project, title in (
        (WAZUH_PROJECT, "Wazuh central"),
        (AGENT_PROJECT, "Wazuh lab agent"),
        (PLATFORM_PROJECT, "Kafka + ingest bridge"),
    ):
        resumed += unpause_project(project, title)
    if resumed:
        print(f"[OK] Resumed {resumed} container(s).")
    return 0


def status(_: argparse.Namespace) -> int:
    print_project_status(WAZUH_PROJECT, "Wazuh central")
    print_project_status(AGENT_PROJECT, "Wazuh lab agent")
    print_project_status(PLATFORM_PROJECT, "Kafka + ingest bridge")
    paused_wazuh = project_paused_containers(WAZUH_PROJECT) + project_paused_containers(AGENT_PROJECT)
    paused_platform = project_paused_containers(PLATFORM_PROJECT)
    if paused_wazuh:
        print("\n[WARN] Paused Wazuh containers detected. Run `python soclab.py resume` before end-to-end tests.")
    if paused_platform:
        print(f"[WARN] Paused platform containers detected: {', '.join(paused_platform)}. `kafka-up` 0.2.3 will unpause them automatically, or run `python soclab.py resume`.")
    if container_state(BRIDGE_CONTAINER) not in {"running", "missing"}:
        print("[WARN] Ingest bridge is not stable. Run `python soclab.py bridge-logs`.")
    return 0


def logs(args: argparse.Namespace) -> int:
    ensure_vendor()
    service = args.service
    cmd = ["docker", "compose", "-p", WAZUH_PROJECT, "logs", "--tail", str(args.tail)]
    if service:
        cmd.append(service)
    run(cmd, cwd=SINGLE, check=False)
    return 0


def down(_: argparse.Namespace) -> int:
    kafka_down(argparse.Namespace())
    if AGENT.exists():
        run(["docker", "compose", "-p", AGENT_PROJECT, "down"], cwd=AGENT, check=False)
    else:
        print("[INFO] Local vendor/agent tree absent; an older running agent was left untouched.")
    if SINGLE.exists():
        run(["docker", "compose", "-p", WAZUH_PROJECT, "down"], cwd=SINGLE, check=False)
    else:
        print("[INFO] Local vendor/Wazuh tree absent; an older running Wazuh stack was left untouched.")
    return 0


def reset(args: argparse.Namespace) -> int:
    if not args.yes:
        raise SystemExit("Reset deletes project-owned Docker volumes and the local vendor checkout. Re-run with --yes if intended.")
    if PLATFORM_RUNTIME_ENV.exists():
        run(platform_compose_base() + ["down", "-v", "--remove-orphans"], cwd=PLATFORM, check=False)
        PLATFORM_RUNTIME_ENV.unlink(missing_ok=True)
    if AGENT.exists():
        run(["docker", "compose", "-p", AGENT_PROJECT, "down", "-v"], cwd=AGENT, check=False)
    if SINGLE.exists():
        run(["docker", "compose", "-p", WAZUH_PROJECT, "down", "-v"], cwd=SINGLE, check=False)
    if VENDOR.exists():
        shutil.rmtree(VENDOR)
    if SYNTHETIC_LOG.exists():
        SYNTHETIC_LOG.unlink()
    print("[OK] Local MVP 0.2 runtime state reset. External Wazuh volumes are not removed by the platform stack.")
    return 0


def test_bridge(_: argparse.Namespace) -> int:
    service = ROOT / "services" / "ingest_bridge"
    env = os.environ.copy()
    current = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(service) + (os.pathsep + current if current else "")
    print("\n$ python -m unittest discover -s services/ingest_bridge/tests -v")
    cp = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", str(service / "tests"), "-v"],
        cwd=str(ROOT),
        env=env,
        text=True,
    )
    return cp.returncode


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="SOC Lab incremental sandbox — MVP 0.2.2")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("doctor", help="Check local prerequisites").set_defaults(func=doctor)
    sub.add_parser("bootstrap", help="Clone/check out pinned Wazuh Docker").set_defaults(func=bootstrap)
    sub.add_parser("up", help="Generate certificates if needed and start Wazuh single-node").set_defaults(func=up)
    sub.add_parser("agent", help="Patch/start the Wazuh lab agent").set_defaults(func=agent)
    sub.add_parser("generate", help="Append a controlled synthetic SSH failure log").set_defaults(func=generate)
    sub.add_parser("status", help="Show Wazuh, agent and platform container status").set_defaults(func=status)
    sub.add_parser("resume", help="Unpause Wazuh, lab-agent and Kafka/bridge containers").set_defaults(func=resume)

    lp = sub.add_parser("logs", help="Show central Wazuh compose logs")
    lp.add_argument("service", nargs="?", help="Optional compose service name")
    lp.add_argument("--tail", type=int, default=100)
    lp.set_defaults(func=logs)

    sub.add_parser("kafka-up", help="Discover Wazuh alerts volume and start Kafka + bridge").set_defaults(func=kafka_up)
    sub.add_parser("kafka-topics", help="Describe Kafka topics").set_defaults(func=kafka_topics)

    kp = sub.add_parser("kafka-peek", help="Read recent values from a sandbox Kafka topic")
    kp.add_argument("--topic", default=RAW_TOPIC)
    kp.add_argument("--tail", type=int, default=5)
    kp.add_argument("--max-messages", type=int, default=500)
    kp.add_argument("--timeout-ms", type=int, default=4000)
    kp.set_defaults(func=kafka_peek)

    bl = sub.add_parser("bridge-logs", help="Show Wazuh-to-Kafka bridge logs")
    bl.add_argument("--tail", type=int, default=100)
    bl.set_defaults(func=bridge_logs)

    kl = sub.add_parser("kafka-logs", help="Show Kafka or bridge container logs")
    kl.add_argument("service", nargs="?", choices=["kafka", "bridge"], default="kafka")
    kl.add_argument("--tail", type=int, default=100)
    kl.set_defaults(func=kafka_logs)

    sub.add_parser("kafka-test", help="Generate a unique Wazuh event and prove it reaches Kafka").set_defaults(func=kafka_test)
    sub.add_parser("kafka-down", help="Stop Kafka + bridge while preserving their volumes").set_defaults(func=kafka_down)
    sub.add_parser("test-bridge", help="Run local envelope unit tests").set_defaults(func=test_bridge)
    sub.add_parser("down", help="Stop locally managed stacks without deleting volumes").set_defaults(func=down)

    rp = sub.add_parser("reset", help="Delete locally managed runtime volumes and vendor checkout")
    rp.add_argument("--yes", action="store_true")
    rp.set_defaults(func=reset)
    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        return int(args.func(args) or 0)
    except subprocess.CalledProcessError as exc:
        print(f"\n[ERROR] Command failed with exit code {exc.returncode}", file=sys.stderr)
        return exc.returncode or 1
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
