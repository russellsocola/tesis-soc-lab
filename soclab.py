#!/usr/bin/env python3
"""SOC Lab incremental bootstrap CLI — MVP 0.9.1.

MVP 0.1: reproducible Wazuh laboratory baseline.
MVP 0.2.3: Wazuh alerts -> project-owned bridge -> Apache Kafka.
MVP 0.3.1: normalized IoCs -> PostgreSQL + Kafka.
MVP 0.4.1: feature-semantics hardening + Random Forest engineering scoring.
MVP 0.5.0: Mini-Batch K-Means engineering clustering signal.
MVP 0.6.0: explainable hybrid priority engine (Wazuh + RF + MBK + context).
MVP 0.7.0: localhost SOC Analyst Console + auditable Human-in-the-Loop workflow.
MVP 0.8.0: human-approved SOAR requests + safe lab execution + optional Shuffle webhook.
MVP 0.9.0: experimental timing instrumentation + conservative historical-dataset curation.
MVP 0.9.1: TV2/CUS-1 live-demo hardening, multi-source burst and trace inspection.

Wazuh remains the L1 SIEM/correlation boundary. Kafka transports project-owned
envelopes, while PostgreSQL stores operational state for the prototype.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import os
import platform
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
import webbrowser
from pathlib import Path

from tools import cus2_demo as cus2
from tools import cus3_demo as cus3
from tools import cus4_demo as cus4
from tools import cus5_demo as cus5
from tools.tv2_demo import demo_source_ips, source_network_label

if os.name == "nt":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

ROOT = Path(__file__).resolve().parent
PIN_FILE = ROOT / "infra" / "wazuh" / "pin.env"
PLATFORM_PIN_FILE = ROOT / "infra" / "platform" / "pin.env"
VENDOR = ROOT / "vendor" / "wazuh-docker"
SINGLE = VENDOR / "single-node"
AGENT = VENDOR / "wazuh-agent"
PLATFORM = ROOT / "infra" / "platform"
PLATFORM_RUNTIME_ENV = PLATFORM / ".env.runtime"
SHUFFLE = ROOT / "infra" / "shuffle"
SHUFFLE_RUNTIME_ENV = SHUFFLE / ".env.runtime"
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
POSTGRES_IMAGE = PLATFORM_PIN.get("POSTGRES_IMAGE", "postgres:17.11")
PSYCOPG_VERSION = PLATFORM_PIN.get("PSYCOPG_VERSION", "3.3.6")
SCIKIT_LEARN_VERSION = PLATFORM_PIN.get("SCIKIT_LEARN_VERSION", "1.9.1")
POSTGRES_DB = PLATFORM_PIN.get("POSTGRES_DB", "soclab")
POSTGRES_USER = PLATFORM_PIN.get("POSTGRES_USER", "soclab")
POSTGRES_PASSWORD = PLATFORM_PIN.get("POSTGRES_PASSWORD", "soclab_dev_only")
POSTGRES_HOST_PORT = PLATFORM_PIN.get("POSTGRES_HOST_PORT", "5433")
IOC_TTL_HOURS = PLATFORM_PIN.get("IOC_TTL_HOURS", "24")
PRIORITY_RF_WAIT_SECONDS = PLATFORM_PIN.get("PRIORITY_RF_WAIT_SECONDS", "20")
FASTAPI_VERSION = PLATFORM_PIN.get("FASTAPI_VERSION", "0.162.0")
UVICORN_VERSION = PLATFORM_PIN.get("UVICORN_VERSION", "0.54.0")
ANALYST_CONSOLE_PORT = PLATFORM_PIN.get("ANALYST_CONSOLE_PORT", "8080")
SOAR_GATEWAY_PORT = PLATFORM_PIN.get("SOAR_GATEWAY_PORT", "8091")
SOAR_GATEWAY_BIND = PLATFORM_PIN.get("SOAR_GATEWAY_BIND", "127.0.0.1")
SOAR_EXECUTION_MODE = PLATFORM_PIN.get("SOAR_EXECUTION_MODE", "LAB_SIMULATOR")
SOAR_POLL_INTERVAL_SECONDS = PLATFORM_PIN.get("SOAR_POLL_INTERVAL_SECONDS", "1.0")
SHUFFLE_VERSION = PLATFORM_PIN.get("SHUFFLE_VERSION", "2.2.1")
SHUFFLE_WEBHOOK_URL = PLATFORM_PIN.get("SHUFFLE_WEBHOOK_URL", "")
SHUFFLE_WEBHOOK_AUTH_HEADER = PLATFORM_PIN.get("SHUFFLE_WEBHOOK_AUTH_HEADER", "")
SHUFFLE_WEBHOOK_AUTH_VALUE = PLATFORM_PIN.get("SHUFFLE_WEBHOOK_AUTH_VALUE", "")
SOAR_CALLBACK_TOKEN = PLATFORM_PIN.get("SOAR_CALLBACK_TOKEN", "soclab-dev-callback-token")
SOAR_GATEWAY_PUBLIC_URL = PLATFORM_PIN.get("SOAR_GATEWAY_PUBLIC_URL", "http://host.docker.internal:8091")
KAFKA_CONTAINER = "soclab-kafka"
BRIDGE_CONTAINER = "soclab-ingest-bridge"
POSTGRES_CONTAINER = "soclab-postgres"
NORMALIZER_CONTAINER = "soclab-normalizer"
ML_SCORER_CONTAINER = "soclab-ml-scorer"
MBK_CLUSTERER_CONTAINER = "soclab-mbk-clusterer"
PRIORITY_ENGINE_CONTAINER = "soclab-priority-engine"
ANALYST_CONSOLE_CONTAINER = "soclab-analyst-console"
SOAR_GATEWAY_CONTAINER = "soclab-soar-gateway"
RAW_TOPIC = "soc.alerts.raw"
NORMALIZED_TOPIC = "soc.ioc.normalized"
ML_SCORED_TOPIC = "soc.ml.scored"
ML_CLUSTERED_TOPIC = "soc.ml.clustered"
PRIORITIZED_TOPIC = "soc.alerts.prioritized"
ACTIONS_REQUESTED_TOPIC = "soc.actions.requested"
ACTIONS_RESULTS_TOPIC = "soc.actions.results"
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
    print("SOC Lab doctor — MVP 0.4.1")
    print(f"OS: {platform.platform()}")
    print(f"Python: {sys.version.split()[0]}")
    print(f"Pinned Wazuh: {VERSION}")
    print(f"Pinned Kafka: {KAFKA_IMAGE}")
    print(f"Pinned PostgreSQL: {POSTGRES_IMAGE}")
    print(f"Pinned scikit-learn: {SCIKIT_LEARN_VERSION}")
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

    required_ports = [443, 1514, 1515, 55000, 9200, 9092, int(POSTGRES_HOST_PORT), int(ANALYST_CONSOLE_PORT), int(SOAR_GATEWAY_PORT)]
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


def append_synthetic_event(
    username: str = "soclab", srcip: str = "203.0.113.10", *, log_dir: Path | None = None,
) -> tuple[Path, str]:
    log_dir = log_dir or discover_running_agent_log_dir() or LAB_LOG_DIR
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
                f"POSTGRES_IMAGE={POSTGRES_IMAGE}",
                f"PSYCOPG_VERSION={PSYCOPG_VERSION}",
                f"SCIKIT_LEARN_VERSION={SCIKIT_LEARN_VERSION}",
                f"POSTGRES_DB={POSTGRES_DB}",
                f"POSTGRES_USER={POSTGRES_USER}",
                f"POSTGRES_PASSWORD={POSTGRES_PASSWORD}",
                f"POSTGRES_HOST_PORT={POSTGRES_HOST_PORT}",
                f"IOC_TTL_HOURS={IOC_TTL_HOURS}",
                f"PRIORITY_RF_WAIT_SECONDS={PRIORITY_RF_WAIT_SECONDS}",
                f"FASTAPI_VERSION={FASTAPI_VERSION}",
                f"UVICORN_VERSION={UVICORN_VERSION}",
                f"ANALYST_CONSOLE_PORT={ANALYST_CONSOLE_PORT}",
                f"SOAR_GATEWAY_PORT={SOAR_GATEWAY_PORT}",
                f"SOAR_GATEWAY_BIND={SOAR_GATEWAY_BIND}",
                f"SOAR_EXECUTION_MODE={SOAR_EXECUTION_MODE}",
                f"SOAR_POLL_INTERVAL_SECONDS={SOAR_POLL_INTERVAL_SECONDS}",
                f"SHUFFLE_WEBHOOK_URL={SHUFFLE_WEBHOOK_URL}",
                f"SHUFFLE_WEBHOOK_AUTH_HEADER={SHUFFLE_WEBHOOK_AUTH_HEADER}",
                f"SHUFFLE_WEBHOOK_AUTH_VALUE={SHUFFLE_WEBHOOK_AUTH_VALUE}",
                f"SOAR_CALLBACK_TOKEN={SOAR_CALLBACK_TOKEN}",
                f"SOAR_GATEWAY_PUBLIC_URL={SOAR_GATEWAY_PUBLIC_URL}",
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
    for topic in (RAW_TOPIC, NORMALIZED_TOPIC, ML_SCORED_TOPIC, ML_CLUSTERED_TOPIC, PRIORITIZED_TOPIC, DLQ_TOPIC):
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
    noise = ("org.apache.kafka.common.errors.TimeoutException", "Processed a total of")
    lines = [x for x in output.splitlines() if x.strip() and not x.startswith("[202") and not x.startswith(noise)]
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
        run(platform_compose_base() + ["--profile", "data", "--profile", "ml", "--profile", "cluster", "--profile", "priority", "--profile", "console", "--profile", "soar", "down"], cwd=PLATFORM, check=False)
    else:
        print("Platform runtime env not found; nothing managed from this folder.")
    return 0



def container_health(name: str) -> str:
    cp = run_capture(["docker", "inspect", "-f", "{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}", name], check=False)
    return cp.stdout.strip() if cp.returncode == 0 else "missing"


def wait_service_stable(name: str, timeout: int = 60, stable_seconds: int = 8) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if wait_container_stable(name, seconds=stable_seconds):
            return True
        time.sleep(2)
    return False


def apply_postgres_migration(path: Path) -> int:
    if not path.exists():
        print(f"[ERROR] Migration file not found: {path}")
        return 1
    sql = path.read_text(encoding="utf-8")
    if path.name == "011_soar_dispatch_hardening.sql":
        # 012 owns the newer status constraint. Replaying 011 after 012 would narrow it.
        sql = (
            "SELECT to_regclass('response_approvals') IS NULL AS apply_soar_011 \\gset\n"
            "\\if :apply_soar_011\n" + sql + "\n\\endif\n"
        )
    cp = subprocess.run(
        [
            "docker", "exec", "-i", POSTGRES_CONTAINER,
            "psql", "-v", "ON_ERROR_STOP=1",
            "-U", POSTGRES_USER, "-d", POSTGRES_DB, "-X",
        ],
        input=sql,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    if cp.returncode != 0:
        print(cp.stdout)
        return cp.returncode
    print(f"[OK] Applied PostgreSQL migration: {path.name}")
    return 0


def platform_up(_: argparse.Namespace) -> int:
    """Start cumulative MVP 0.9 without recreating Wazuh/agent or deleting data."""
    if not docker_compose_ok():
        raise SystemExit("Docker Compose is required.")
    volume = discover_wazuh_logs_volume()
    print(f"[OK] Discovered Wazuh alert volume: {volume}")
    write_platform_runtime_env(volume)
    unpause_project(PLATFORM_PROJECT, "SOC platform")

    # Bring up the already-validated transport/data path first.
    cmd = platform_compose_base() + ["--profile", "data", "up", "-d", "--build"]
    run(cmd, cwd=PLATFORM)

    print("Waiting for Kafka health...")
    if not wait_container_healthy(KAFKA_CONTAINER, timeout=150):
        print("[ERROR] Kafka did not become healthy.")
        return 1

    create_topic(RAW_TOPIC, 72 * 60 * 60 * 1000)
    create_topic(NORMALIZED_TOPIC, 7 * 24 * 60 * 60 * 1000)
    create_topic(ML_SCORED_TOPIC, 7 * 24 * 60 * 60 * 1000)
    create_topic(ML_CLUSTERED_TOPIC, 7 * 24 * 60 * 60 * 1000)
    create_topic(PRIORITIZED_TOPIC, 7 * 24 * 60 * 60 * 1000)
    create_topic(ACTIONS_REQUESTED_TOPIC, 7 * 24 * 60 * 60 * 1000)
    create_topic(ACTIONS_RESULTS_TOPIC, 7 * 24 * 60 * 60 * 1000)
    create_topic(DLQ_TOPIC, 7 * 24 * 60 * 60 * 1000)

    print("Waiting for PostgreSQL health...")
    if not wait_container_healthy(POSTGRES_CONTAINER, timeout=120):
        print("[ERROR] PostgreSQL did not become healthy. Run `python soclab.py postgres-logs`.")
        return 1

    migrations = [
        ("002_ml_schema.sql", "ML"),
        ("003_cluster_schema.sql", "clustering"),
        ("004_priority_schema.sql", "priority-engine"),
        ("005_hitl_schema.sql", "Human-in-the-Loop"),
        ("006_soar_schema.sql", "SOAR response"),
        ("007_experiment_schema.sql", "experimental metrics"),
        ("011_soar_dispatch_hardening.sql", "SOAR dispatch hardening"),
        ("012_soar_human_approval.sql", "separate human SOAR approval"),
    ]
    for filename, label in migrations:
        if apply_postgres_migration(PLATFORM / "postgres" / filename) != 0:
            print(f"[ERROR] Could not apply the {label} database migration.")
            return 1

    # Build/start analytics, HITL console and the human-approved SOAR gateway.
    cmd = platform_compose_base() + [
        "--profile", "data", "--profile", "ml", "--profile", "cluster", "--profile", "priority",
        "--profile", "console", "--profile", "soar",
        "up", "-d", "--build", "ml-scorer", "mbk-clusterer", "priority-engine", "analyst-console", "soar-gateway"
    ]
    run(cmd, cwd=PLATFORM)

    checks = [
        (BRIDGE_CONTAINER, "ingest bridge", 45, 8, 100),
        (NORMALIZER_CONTAINER, "normalizer", 60, 8, 120),
        (ML_SCORER_CONTAINER, "Random Forest scorer", 90, 8, 140),
        (MBK_CLUSTERER_CONTAINER, "Mini-Batch K-Means clusterer", 90, 8, 160),
        (PRIORITY_ENGINE_CONTAINER, "hybrid priority engine", 90, 8, 180),
    ]
    for container, label, timeout, stable, tail in checks:
        print(f"Waiting for {label} stability...")
        if not wait_service_stable(container, timeout=timeout, stable_seconds=stable):
            print(f"[ERROR] {label} is unstable.")
            run(["docker", "logs", "--tail", str(tail), container], check=False)
            return 1

    print("Waiting for SOC Analyst Console health...")
    if not wait_container_healthy(ANALYST_CONSOLE_CONTAINER, timeout=90):
        print("[ERROR] SOC Analyst Console did not become healthy.")
        run(["docker", "logs", "--tail", "160", ANALYST_CONSOLE_CONTAINER], check=False)
        return 1

    print("Waiting for SOAR Gateway health...")
    if not wait_container_healthy(SOAR_GATEWAY_CONTAINER, timeout=90):
        print("[ERROR] SOAR Gateway did not become healthy.")
        run(["docker", "logs", "--tail", "180", SOAR_GATEWAY_CONTAINER], check=False)
        return 1


    print(f"[OK] Kafka: {KAFKA_IMAGE}")
    print(f"[OK] PostgreSQL: {POSTGRES_IMAGE} (localhost:{POSTGRES_HOST_PORT})")
    print(f"[OK] scikit-learn: {SCIKIT_LEARN_VERSION}")
    print("[OK] Wazuh ingest bridge is running")
    print("[OK] IoC normalizer is running")
    print("[OK] Random Forest scorer is running")
    print("[OK] Mini-Batch K-Means clusterer is running")
    print("[OK] Hybrid priority engine is running")
    print(f"[OK] SOC Analyst Console is healthy at http://localhost:{ANALYST_CONSOLE_PORT}")
    print(f"[OK] SOAR Gateway is healthy at http://localhost:{SOAR_GATEWAY_PORT} (mode={SOAR_EXECUTION_MODE})")
    print(f"[OK] Topic {RAW_TOPIC}: retention 72 h")
    print(f"[OK] Topic {NORMALIZED_TOPIC}: retention 7 d")
    print(f"[OK] Topic {ML_SCORED_TOPIC}: retention 7 d")
    print(f"[OK] Topic {ML_CLUSTERED_TOPIC}: retention 7 d")
    print(f"[OK] Topic {PRIORITIZED_TOPIC}: retention 7 d")
    print(f"[OK] Topic {ACTIONS_REQUESTED_TOPIC}: retention 7 d")
    print(f"[OK] Topic {ACTIONS_RESULTS_TOPIC}: retention 7 d")
    print(f"[OK] Topic {DLQ_TOPIC}: retention 7 d")
    print(f"[INFO] IoC laboratory TTL: {IOC_TTL_HOURS} h; ACTIVE means locally current, not confirmed malicious.")
    print("[INFO] RF and MBK models are engineering seeds only; their synthetic diagnostics are NOT thesis validation results.")
    print("[INFO] Priority weights/thresholds are an explainable engineering policy, NOT calibrated thesis results.")
    print("[INFO] SOAR response is human-approved. LAB_SIMULATOR never modifies host firewall/endpoint/network state.")
    if SOAR_EXECUTION_MODE == "SHUFFLE_WEBHOOK":
        print(f"[INFO] Shuffle webhook mode enabled: {'configured' if SHUFFLE_WEBHOOK_URL else 'MISSING URL'}")
    else:
        print("[INFO] Shuffle is optional in this mode; use `python soclab.py shuffle-init` + `shuffle-up` when ready.")
    print("[OK] Experimental metrics schema is available")
    print("TV2: `python soclab.py cus1-demo`; experiments: `python soclab.py experiment-run --events 5`")
    return 0


def db_exec(sql: str, check: bool = True) -> subprocess.CompletedProcess:
    return run_capture(
        [
            "docker", "exec", POSTGRES_CONTAINER,
            "psql", "-U", POSTGRES_USER, "-d", POSTGRES_DB,
            "-X", "-A", "-t", "-c", sql,
        ],
        check=check,
    )


def db_scalar(sql: str) -> str:
    cp = db_exec(sql, check=False)
    if cp.returncode != 0:
        raise RuntimeError(cp.stdout.strip() or "PostgreSQL query failed")
    lines = [line.strip() for line in cp.stdout.splitlines() if line.strip()]
    return lines[-1] if lines else ""


def db_peek(args: argparse.Namespace) -> int:
    if container_state(POSTGRES_CONTAINER) != "running":
        print("PostgreSQL is not running. Run `python soclab.py platform-up` first.")
        return 1
    sql = f"""
    SELECT ioc_type || E'\t' || normalized_value || E'\t' || status || E'\t' ||
           to_char(first_seen AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS') || E'\t' ||
           to_char(last_seen AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS') || E'\t' ||
           to_char(valid_until AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS') || E'\t' ||
           observation_count::text
      FROM v_ioc_summary
     ORDER BY last_seen DESC
     LIMIT {max(1, min(args.limit, 100))};
    """
    cp = db_exec(sql, check=False)
    if cp.returncode != 0:
        print(cp.stdout)
        return cp.returncode
    print("type\tvalue\tstatus\tfirst_seen_utc\tlast_seen_utc\tvalid_until_utc\tobservations")
    print(cp.stdout.strip() or "(no IoCs persisted yet)")
    return 0


def db_counts(_: argparse.Namespace) -> int:
    sql = "SELECT (SELECT count(*) FROM soc_events)||'|'||(SELECT count(*) FROM iocs)||'|'||(SELECT count(*) FROM ioc_observations);"
    raw = db_scalar(sql)
    parts = raw.split("|")
    if len(parts) == 3:
        print(f"events={parts[0]} iocs={parts[1]} observations={parts[2]}")
    else:
        print(raw)
    return 0




def _sql_like_literal(value: str) -> str:
    return value.replace("'", "''").replace("%", "\\%").replace("_", "\\_")


def _query_cus1_rows(prefix: str) -> list[dict[str, object]]:
    safe = _sql_like_literal(prefix)
    sql = f"""
    SELECT to_char(e.observed_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS.MS') || '|' ||
           COALESCE(e.wazuh_event_id,'') || '|' || e.trace_id::text || '|' ||
           COALESCE(e.agent_id,'') || '|' || COALESCE(e.agent_name,'') || '|' ||
           COALESCE(e.rule_id,'') || '|' || COALESCE(e.rule_level::text,'') || '|' ||
           replace(COALESCE(e.rule_description,''),'|','/') || '|' ||
           i.ioc_id::text || '|' || i.ioc_type || '|' || i.normalized_value || '|' || i.status || '|' ||
           (SELECT count(*)::text FROM ioc_observations x WHERE x.ioc_id=i.ioc_id) || '|' ||
           COALESCE(substring(e.full_log from 'invalid user ([^ ]+)'),'')
      FROM soc_events e
      JOIN ioc_observations o ON o.event_pk=e.event_pk
      JOIN iocs i ON i.ioc_id=o.ioc_id
     WHERE e.full_log LIKE '%{safe}%' ESCAPE '\\'
     ORDER BY e.observed_at, e.event_pk;
    """
    cp = db_exec(sql, check=False)
    if cp.returncode != 0:
        return []
    rows: list[dict[str, object]] = []
    for line in cp.stdout.splitlines():
        parts=line.rstrip().split('|')
        if len(parts) < 14:
            continue
        rows.append({
            'observed_at_utc': parts[0], 'wazuh_event_id': parts[1], 'trace_id': parts[2],
            'agent_id': parts[3], 'agent_name': parts[4], 'rule_id': parts[5],
            'rule_level': parts[6], 'rule_description': parts[7], 'ioc_id': parts[8],
            'ioc_type': parts[9], 'normalized_value': parts[10], 'ioc_status': parts[11],
            'observation_count': int(parts[12] or '0'), 'marker': parts[13],
            'source_network': source_network_label(parts[10]),
        })
    return rows


def _wait_cus1_rows(prefix: str, expected: int, timeout: int = 90, expected_markers: set[str] | None = None) -> list[dict[str, object]]:
    """Wait for CUS-1 evidence. When markers are supplied, require every generated marker.

    Marker-based completion prevents duplicate/cumulative IoC rows from masking a missing
    event and makes TV2 failures diagnosable by the exact source marker.
    """
    deadline=time.time()+timeout
    last: list[dict[str, object]]=[]
    while time.time() < deadline:
        last=_query_cus1_rows(prefix)
        if expected_markers is not None:
            seen={str(x.get('marker') or '') for x in last}
            if expected_markers.issubset(seen):
                return last
        elif len(last) >= expected:
            return last
        time.sleep(1.5)
    return last


def _missing_cus1_markers(rows: list[dict[str, object]], expected_markers: set[str]) -> list[str]:
    seen={str(x.get('marker') or '') for x in rows}
    return sorted(expected_markers-seen)


def _print_cus1_rows(rows: list[dict[str, object]]) -> None:
    print("\n--- CUS-1 live evidence ---")
    print("time_utc\torigin\tnetwork\tendpoint\trule\ttrace_id\tioc_status\tobs")
    for r in rows:
        endpoint=f"{r['agent_id']}/{r['agent_name']}"
        rule=f"{r['rule_id']}({r['rule_level']})"
        print(f"{r['observed_at_utc']}\t{r['normalized_value']}\t{r['source_network']}\t{endpoint}\t{rule}\t{r['trace_id']}\t{r['ioc_status']}\t{r['observation_count']}")


def demo_burst(args: argparse.Namespace) -> int:
    problems=preflight_ioc_pipeline()
    if problems:
        print('[FAIL] Demo preflight found blocking conditions:')
        for problem in problems:
            print(f'  - {problem}')
        return 2
    attackers=max(1,min(int(args.attackers),12))
    per=max(1,min(int(args.events_per_attacker),20))
    interval=max(0.0,float(args.interval))
    run_tag=f"tv2burst-{uuid.uuid4().hex[:8]}"
    sources=demo_source_ips(attackers)
    print('=== TV2 controlled multi-source burst ===')
    print(f'run_tag: {run_tag}')
    print(f'attackers: {attackers}; events_per_attacker: {per}; total_events: {attackers*per}')
    print('Safety: synthetic SSH failures only; TEST-NET documentation IPs; no external traffic is sent.')
    print(f'Live monitor: http://localhost:{ANALYST_CONSOLE_PORT}  (section: CUS-1 Live Monitor)')
    for event_idx in range(per):
        for attacker_idx, ip in enumerate(sources, start=1):
            marker=f"{run_tag}-a{attacker_idx:02d}-e{event_idx+1:02d}"
            _, line=append_synthetic_event(username=marker,srcip=ip)
            print(line)
            if interval:
                time.sleep(interval)
    print('\n[OK] Burst generated. Wazuh/bridge/normalizer will ingest asynchronously.')
    print(f'To verify persistence: python soclab.py cus1-watch --run-tag {run_tag} --expected {attackers*per}')
    return 0


def cus1_watch(args: argparse.Namespace) -> int:
    expected=max(1,int(args.expected))
    rows=_wait_cus1_rows(args.run_tag, expected, timeout=max(10,int(args.timeout)))
    _print_cus1_rows(rows)
    unique_origins=sorted({str(x['normalized_value']) for x in rows})
    print(f"\nPersisted events: {len(rows)}/{expected}; unique origins: {len(unique_origins)}")
    if len(rows) < expected:
        print('[FAIL] Not all demo events reached normalized PostgreSQL state before timeout.')
        return 2
    print('[OK] CUS-1 burst is visible, normalized and persisted end to end.')
    return 0


def cus1_demo(args: argparse.Namespace) -> int:
    problems=preflight_ioc_pipeline()
    if problems:
        print('[FAIL] CUS-1 preflight found blocking conditions:')
        for problem in problems:
            print(f'  - {problem}')
        return 2
    attackers=max(1,min(int(args.attackers),12))
    per=max(1,min(int(args.events_per_attacker),10))
    interval=max(0.0,float(args.interval))
    sources=demo_source_ips(attackers)
    run_tag=f"cus1tv2-{uuid.uuid4().hex[:8]}"
    expected=attackers*per
    print('='*72)
    print('CUS-1 — REGISTRAR Y VALIDAR EVENTOS E IoC · TV2 LIVE DEMO')
    print('='*72)
    print(f'run_tag: {run_tag}')
    print(f'endpoint: Wazuh lab agent ({AGENT_PROJECT})')
    print(f'simulated origins: {attackers}; events: {expected}')
    print('Safety: TEST-NET addresses only; synthetic local log injection; no attack traffic leaves the host.')
    print(f'Visual monitor: http://localhost:{ANALYST_CONSOLE_PORT}')
    print('\n[1/4] Generating controlled SSH failure burst...')
    expected_markers: set[str]=set()
    for event_idx in range(per):
        for attacker_idx, ip in enumerate(sources, start=1):
            marker=f"{run_tag}-a{attacker_idx:02d}-e{event_idx+1:02d}"
            expected_markers.add(marker)
            append_synthetic_event(username=marker,srcip=ip)
            if interval:
                time.sleep(interval)
    print('[2/4] Waiting for Wazuh -> Kafka -> normalizer -> PostgreSQL...')
    rows=_wait_cus1_rows(run_tag, expected, timeout=max(30,int(args.timeout)), expected_markers=expected_markers)
    _print_cus1_rows(rows)
    missing=_missing_cus1_markers(rows, expected_markers)
    if missing:
        print(f'\n[FAIL] Expected {expected} generated markers; {len(missing)} did not reach normalized PostgreSQL state.')
        print('  Missing marker(s):')
        for marker in missing:
            print(f'    - {marker}')
        print('  Diagnostic: verify the same marker in Wazuh, then bridge/normalizer logs.')
        print(f'  Re-check later with: python soclab.py cus1-watch --run-tag {run_tag} --expected {expected} --timeout 30')
        return 2
    unique_origins=sorted({str(x['normalized_value']) for x in rows})
    unique_traces={str(x['trace_id']) for x in rows}
    unique_events={str(x['wazuh_event_id']) for x in rows}
    print('\n[3/4] Validation checks')
    print(f'  Wazuh event IDs: {len(unique_events)}/{expected}')
    print(f'  Trace IDs:       {len(unique_traces)}/{expected}')
    print(f'  Source IoCs:     {len(unique_origins)}/{attackers}')
    for ip in unique_origins:
        ip_rows=[x for x in rows if x['normalized_value']==ip]
        run_obs=len({str(x['marker']) for x in ip_rows})
        total_obs=max(int(x['observation_count']) for x in ip_rows)
        print(f'  {ip:<15} {source_network_label(ip):<10} lifecycle=ACTIVE/managed run_observations={run_obs}/{per} total_observations={total_obs}')
    sample=rows[-1]
    print('\n[4/4] Traceability sample')
    print(f"  source marker   -> {sample['marker']}")
    print(f"  Wazuh event_id  -> {sample['wazuh_event_id']}")
    print(f"  trace_id        -> {sample['trace_id']}")
    print(f"  ioc_id          -> {sample['ioc_id']}")
    print(f"  normalized IoC  -> {sample['normalized_value']} ({sample['source_network']})")
    print(f"  endpoint/agent  -> {sample['agent_id']} / {sample['agent_name']}")
    print(f"  Wazuh rule      -> {sample['rule_id']} level {sample['rule_level']} / {sample['rule_description']}")
    print('\n'+'='*72)
    print('[OK] CUS-1 END-TO-END VERIFIED')
    print('Automatic ingestion + Wazuh detection + IoC validation/normalization + persistence + traceability.')
    print('='*72)
    print(f"Use `python soclab.py trace-show {sample['trace_id']}` for the selected trace.")
    return 0


def trace_show(args: argparse.Namespace) -> int:
    try:
        trace=str(uuid.UUID(str(args.trace_id)))
    except ValueError:
        print('[FAIL] trace_id must be a UUID.')
        return 2
    sql=f"""
    SELECT json_build_object(
      'trace_id',e.trace_id::text,'wazuh_event_id',e.wazuh_event_id,
      'observed_at',e.observed_at,'persisted_at',e.created_at,
      'agent_id',e.agent_id,'agent_name',e.agent_name,
      'rule_id',e.rule_id,'rule_level',e.rule_level,'rule_description',e.rule_description,
      'full_log',e.full_log,
      'iocs',COALESCE((SELECT json_agg(json_build_object(
          'ioc_id',i.ioc_id::text,'type',i.ioc_type,'value',i.normalized_value,
          'status',i.status,'first_seen',i.first_seen,'last_seen',i.last_seen,
          'valid_until',i.valid_until,'extraction_method',o.extraction_method))
        FROM ioc_observations o JOIN iocs i ON i.ioc_id=o.ioc_id WHERE o.trace_id=e.trace_id),'[]'::json),
      'priority', (SELECT json_build_object('result_id',p.result_id::text,'level',p.priority_level,'score',p.priority_score,'prioritized_at',p.prioritized_at) FROM priority_results p WHERE p.trace_id=e.trace_id ORDER BY p.prioritized_at DESC LIMIT 1)
    )::text FROM soc_events e WHERE e.trace_id='{trace}'::uuid LIMIT 1;
    """
    raw=db_scalar(sql)
    if not raw:
        print('[FAIL] Trace not found.')
        return 1
    obj=json.loads(raw)
    print('=== TRACE SHOW ===')
    print(f"trace_id:       {obj.get('trace_id')}")
    print(f"observed_at:    {obj.get('observed_at')}")
    print(f"Wazuh event_id: {obj.get('wazuh_event_id')}")
    print(f"endpoint:       {obj.get('agent_id')} / {obj.get('agent_name')}")
    print(f"rule:           {obj.get('rule_id')} level {obj.get('rule_level')} / {obj.get('rule_description')}")
    print(f"raw event:      {obj.get('full_log')}")
    for ioc in obj.get('iocs') or []:
        scope=source_network_label(ioc.get('value','')) if ioc.get('type')=='ipv4' else 'n/a'
        print(f"IoC:            {ioc.get('type')} {ioc.get('value')} · {scope} · {ioc.get('status')} · {ioc.get('ioc_id')}")
    p=obj.get('priority')
    if p:
        print(f"priority:       {p.get('level')} score={p.get('score')} result_id={p.get('result_id')}")
    else:
        print('priority:       pending/not required for CUS-1')
    print(f"transport:      {RAW_TOPIC} -> {NORMALIZED_TOPIC}")
    print(f"persistence:    PostgreSQL/{POSTGRES_DB} [OK]")
    return 0


def _cus2_read(command: list[str], label: str, *, allowed: tuple[int, ...] = (0,)) -> str:
    result = subprocess.run(["docker", *command], capture_output=True, text=True,
                            encoding="utf-8", errors="replace", timeout=20, cwd=ROOT)
    if result.returncode not in allowed:
        raise RuntimeError(f"{label}: Docker devolvio {result.returncode}: {result.stderr.strip()}")
    return result.stdout


def _cus2_kafka_offsets(topic: str = RAW_TOPIC) -> dict[int, int]:
    output = _cus2_read(
        ["exec", KAFKA_CONTAINER, "/opt/kafka/bin/kafka-get-offsets.sh", "--bootstrap-server",
         "localhost:9092", "--topic", topic, "--time", "-1"], "Kafka",
    )
    offsets = {}
    for line in output.splitlines():
        parts = line.split(":")
        if len(parts) == 3 and parts[0] == topic:
            offsets[int(parts[1])] = int(parts[2])
    if not offsets:
        raise RuntimeError(f"Kafka: no se obtuvieron offsets de {topic}")
    return offsets


def _cus2_preflight(agent_name: str | None) -> tuple[str, str, Path, dict[int, int]]:
    def containers(project: str, extra: list[str] = ()) -> list[str]:
        return _cus2_read(["ps", "--filter", f"label=com.docker.compose.project={project}",
                           *extra, "--format", "{{.Names}}"], f"Proyecto {project}").splitlines()

    managers = containers(WAZUH_PROJECT, ["--filter", "label=com.docker.compose.service=wazuh.manager"])
    if len(managers) != 1:
        raise RuntimeError("Wazuh manager: se requiere un unico contenedor activo")
    manager = managers[0]
    image = _cus2_read(["inspect", "--format", "{{.Config.Image}}", manager], "Imagen Wazuh").strip()
    if image.rsplit(":", 1)[-1] != "4.14.9":
        raise RuntimeError(f"Wazuh manager: se requiere 4.14.9, imagen observada {image}")
    # The status command reports optional disabled daemons with exit code 1.
    processes = _cus2_read(["exec", manager, "/var/ossec/bin/wazuh-control", "status"],
                           "Wazuh manager", allowed=(0, 1))
    if not all(f"{name} is running" in processes for name in ("wazuh-analysisd", "wazuh-remoted")):
        raise RuntimeError("Wazuh manager: analysisd/remoted no estan activos")
    rules = _cus2_read(["exec", manager, "cat", "/var/ossec/ruleset/rules/0095-sshd_rules.xml"],
                      "Reglas SSH")
    if not cus2.native_rule_available(rules):
        raise RuntimeError("Wazuh necesita 5710 y 5712 nativas con 8 eventos / 120 segundos / misma IP")
    config = _cus2_read(
        ["exec", manager, "grep", "-E", "rule_dir|rule_exclude|log_alert_level|jsonout_output",
         "/var/ossec/etc/ossec.conf"], "Configuracion Wazuh",
    )
    if ("<rule_dir>ruleset/rules</rule_dir>" not in config or "0095-sshd_rules.xml" in config
            or "<jsonout_output>yes</jsonout_output>" not in config):
        raise RuntimeError("Wazuh: verificar el ruleset SSH y la salida JSON del manager")
    levels = re.findall(r"<log_alert_level>\s*(\d+)\s*</log_alert_level>", config)
    if any(int(level) > 5 for level in levels):
        raise RuntimeError("Wazuh: el umbral de alertas impide conservar las alertas base de nivel 5")
    print("  Wazuh manager / 5712 ... OK")

    agents = containers(AGENT_PROJECT)
    if len(agents) != 1:
        raise RuntimeError("Agente: se requiere un unico contenedor activo del proyecto de laboratorio")
    agent = agents[0]
    hostname = _cus2_read(["inspect", "--format", "{{.Config.Hostname}}", agent], "Agente").strip()
    registrations = _cus2_read(["exec", manager, "/var/ossec/bin/agent_control", "-lc"], "Agentes activos")
    registrations = re.findall(r"ID:\s*(\d+),\s*Name:\s*([^,]+),", registrations)
    names = {agent_name} if agent_name else {hostname, f"wazuh-agent-{hostname}"}
    matches = [identifier for identifier, name in registrations
               if identifier != "000" and name.strip() in names]
    if len(matches) != 1:
        raise RuntimeError(f"Agente: {agent_name or hostname!r} no figura como activo y unico en el manager")
    mounts = json.loads(_cus2_read(["inspect", "--format", "{{json .Mounts}}", agent], "Mount del agente"))
    mounted = [mount["Source"] for mount in mounts if mount.get("Type") == "bind"
               and mount.get("Destination") == "/var/log/soc-lab"]
    if len(mounted) != 1:
        raise RuntimeError("Agente: falta el bind mount de /var/log/soc-lab")
    source = mounted[0]
    if os.name == "nt":
        desktop = re.fullmatch(r"/(?:run/desktop/mnt/host|host_mnt)/([a-zA-Z])/(.+)", source)
        if desktop:
            source = f"{desktop[1]}:/{desktop[2]}"
    log_dir = Path(source)
    if not (log_dir / "synthetic.log").is_file():
        raise RuntimeError("Agente: synthetic.log no esta disponible en el mount del host")
    _cus2_read(["exec", agent, "grep", "-F", "/var/log/soc-lab/synthetic.log",
                "/var/ossec/etc/ossec.conf"], "Configuracion del agente")
    print("  Agente activo .......... OK")

    for name, label, healthy in ((BRIDGE_CONTAINER, "Ingest bridge", {"running", "healthy"}),
                                 (KAFKA_CONTAINER, "Kafka", {"healthy"}),
                                 (NORMALIZER_CONTAINER, "Normalizer", {"running", "healthy"}),
                                 (POSTGRES_CONTAINER, "PostgreSQL", {"healthy"})):
        state = _cus2_read(["inspect", "--format",
                            "{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}",
                            name], label).strip()
        if state not in healthy:
            raise RuntimeError(f"{label}: estado {state!r}")
        print(f"  {label:<24} OK")
    _cus2_read(["exec", BRIDGE_CONTAINER, "test", "-r", "/wazuh-logs/alerts/alerts.json"],
               "Lectura de alertas por el bridge")
    gateway = _cus2_read(["ps", "--filter", "name=^/soclab-notification-gateway$", "--format", "{{.Names}}"],
                         "Aislamiento CU-07").strip()
    if gateway:
        mode = _cus2_read(["exec", gateway, "printenv", "NOTIFICATION_EXECUTION_MODE"],
                          "Modo CU-07", allowed=(0, 1)).strip()
        if mode.upper() == "AWS_SES":
            raise RuntimeError("CU-07 esta activo en modo AWS_SES. Aisle la demo antes de inyectar eventos.")
    _cus2_postgres("SELECT 1 FROM soc_events LIMIT 0")
    return manager, matches[0], log_dir, _cus2_kafka_offsets()


def _cus2_postgres(sql: str) -> str:
    return _cus2_read(["exec", POSTGRES_CONTAINER, "psql", "-v", "ON_ERROR_STOP=1", "-U", POSTGRES_USER,
                       "-d", POSTGRES_DB, "-X", "-At", "-c", sql], "Consulta PostgreSQL")


def _cus2_kafka_alert(alert: dict, start_offsets: dict[int, int]) -> dict | None:
    end_offsets = _cus2_kafka_offsets()
    if end_offsets.keys() != start_offsets.keys():
        raise RuntimeError("Kafka: las particiones cambiaron durante la demostracion")
    for partition, start in start_offsets.items():
        count = end_offsets[partition] - start
        if not 0 <= count <= 5000:
            raise RuntimeError("Kafka: el trafico o la retencion excedieron el rango de auditoria")
        if not count:
            continue
        output = _cus2_read(
            ["exec", KAFKA_CONTAINER, "/opt/kafka/bin/kafka-console-consumer.sh", "--bootstrap-server",
             "localhost:9092", "--topic", RAW_TOPIC, "--partition", str(partition), "--offset", str(start),
             "--consumer-property", "enable.auto.commit=false", "--max-messages", str(count),
             "--timeout-ms", "2500"], "Lectura Kafka",
        )
        for event in cus2.json_objects(output):
            if (str(event.get("event_id")) == str(alert["id"]) and event.get("raw") == alert
                    and cus2.rule_id(event) == cus2.CORRELATED_RULE):
                return event
    return None


def cus2_demo(args: argparse.Namespace) -> int:
    run_id = uuid.uuid4().hex[:12]
    run_tag = f"cus2-{run_id}"
    print("=" * 72)
    print("CUS-2 - CORRELACIONAR EVENTOS Y GENERAR ALERTAS")
    print("=" * 72)
    print(f"run_tag: {run_tag} | CU-02 / RF-03 | LAB_ENGINEERING | TEST-NET")
    stage = "Preflight"
    print(f"\n[1/5] {stage}")
    try:
        manager, agent_id, log_dir, offsets = _cus2_preflight(args.agent_name)
        started_at = dt.datetime.now(dt.timezone.utc)
        positive_ip, source_a, source_b = cus2.sources(run_id)
        markers = [f"{run_tag}-pos-e{i:02d}" for i in range(1, 9)]
        positive = dict.fromkeys(markers, positive_ip)
        negative = {f"{run_tag}-neg-{group}-e{i:02d}": ip
                    for group, ip in (("a", source_a), ("b", source_b)) for i in range(1, 5)}
        collected: dict[str, dict] = {}

        def read_alerts(expected: dict[str, str], *, history: bool = False) -> list[dict]:
            output = _cus2_read(["exec", manager, "grep", "-F", run_tag,
                                 "/var/ossec/logs/alerts/alerts.json"], "Lectura de alerts.json",
                                allowed=(0, 1))
            for alert in cus2.json_objects(output):
                if alert.get("id"):
                    collected[str(alert["id"])] = alert
            return cus2.scoped_alerts(collected.values(), expected, agent_id, started_at, history=history)

        def inject(events: dict[str, str]) -> None:
            for marker, address in events.items():
                append_synthetic_event(username=marker, srcip=address, log_dir=log_dir)
                time.sleep(0.60)

        stage = "Correlacion positiva"
        print(f"\n[2/5] {stage}")
        inject(positive)
        alert = cus2.wait_for(lambda: cus2.positive_alert(read_alerts(positive), markers), args.timeout)
        print(f"  source ................. {positive_ip}")
        print("  injected events ........ 8")
        print("  base antecedents ....... 7")
        print("  correlated rule ........ 5712 | level 10 | frequency 8")
        print("  RESULT ................. PASS")

        print("\n[3/5] Causalidad")
        print("  e01-e07 -> previous_output (7/7)")
        print(f"  e08     -> full_log / trigger ({markers[-1]})")
        print("  RESULT ................. PASS")

        stage = "Control negativo por fuente"
        print(f"\n[4/5] {stage}")
        inject(negative)

        def check_negative() -> bool:
            rows = read_alerts(negative, history=True)
            if any(cus2.rule_id(row) == cus2.CORRELATED_RULE for row in rows):
                raise RuntimeError("se encontro una alerta 5712 atribuible al control negativo")
            return cus2.negative_passes(rows, negative)

        cus2.wait_for(check_negative, args.timeout)
        print(f"  {source_a} ............. 4/4")
        print(f"  {source_b} ............. 4/4")
        print(f"  Observando {cus2.TIMEFRAME} s tras confirmar las alertas base...")
        negative_until = time.monotonic() + cus2.TIMEFRAME
        while True:
            check_negative()
            remaining = negative_until - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(3.0, remaining))
        print("  correlated 5712 ......... 0")
        print("  RESULT ................. PASS")

        stage = "Trazabilidad extremo a extremo"
        print(f"\n[5/5] {stage}")
        event = cus2.wait_for(lambda: _cus2_kafka_alert(alert, offsets), args.timeout)
        trace_id = str(uuid.UUID(event["trace_id"]))

        def persisted() -> bool:
            sql = f"""SELECT json_build_object('id', wazuh_event_id, 'rule', rule_id, 'level', rule_level,
                      'agent', agent_id, 'envelope', raw_event)
                      FROM soc_events WHERE trace_id='{trace_id}'::uuid"""
            return any(
                row["id"] == str(alert["id"]) and str(row["rule"]) == cus2.CORRELATED_RULE
                and row["level"] == 10 and row["agent"] == agent_id and row["envelope"] == event
                for row in cus2.json_objects(_cus2_postgres(sql))
            )

        cus2.wait_for(persisted, args.timeout)
        print(f"  Wazuh event_id .......... {alert['id']}")
        print(f"  trace_id ................ {trace_id}")
        print(f"  agent ................... {agent_id} / {alert['agent'].get('name')}")
        print(f"  rule / level / srcip .... 5712 / 10 / {positive_ip}")
        print("  Kafka ................... OK")
        print("  PostgreSQL .............. OK")
        print("\n[OK] CUS-2 END-TO-END VERIFIED")
        return 0
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"[FAIL] {stage}: {exc}")
        return 2


def _cus3_preflight(agent_name: str | None):
    # Shared laboratory preflight also aborts if CU-07 is active in AWS_SES mode.
    _, agent_id, log_dir, _ = _cus2_preflight(agent_name)
    for container, label in ((ML_SCORER_CONTAINER, "Random Forest"), (MBK_CLUSTERER_CONTAINER, "MBK"),
                             (PRIORITY_ENGINE_CONTAINER, "Priority Engine")):
        state = _cus2_read(["inspect", "--format",
                            "{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}",
                            container], label).strip()
        if state not in {"running", "healthy"}:
            raise RuntimeError(f"{label}: estado {state!r}")
        print(f"  {label:<24} OK")
    for table in ("ml_results", "cluster_results", "priority_results"):
        _cus2_postgres(f"SELECT 1 FROM {table} LIMIT 0")
    return agent_id, log_dir


def _cus3_one(rows, label: str):
    values = list(rows)
    if len(values) > 1:
        raise ValueError(f"{label}: mas de una evidencia coincide con la observacion")
    return values[0] if values else None


def _cus3_source(marker: str, ip: str, agent_id: str, started: dt.datetime) -> dict | None:
    # Marker, IP, agent ID and date are generated or validated by the preflight.
    if not re.fullmatch(r"cus3-[0-9a-f]+-e01", marker) or not agent_id.isdecimal():
        raise ValueError("Marcador o agente invalido")
    sql = f"""
        SELECT json_build_object(
            'trace_id', e.trace_id, 'wazuh_event_id', e.wazuh_event_id, 'ioc_id', i.ioc_id,
            'ioc_type', i.ioc_type, 'normalized_value', i.normalized_value, 'rule_id', e.rule_id,
            'rule_level', e.rule_level, 'rule_description', e.rule_description, 'agent_id', e.agent_id,
            'observed_at', e.observed_at, 'observation_total',
            (SELECT COUNT(*) FROM ioc_observations all_iocs WHERE all_iocs.event_pk=e.event_pk))
        FROM soc_events e
        JOIN ioc_observations o ON o.event_pk=e.event_pk
        JOIN iocs i ON i.ioc_id=o.ioc_id
        WHERE split_part(split_part(e.full_log, 'invalid user ', 2), ' ', 1)='{marker}'
          AND i.normalized_value='{ip}' AND e.agent_id='{agent_id}'
          AND e.observed_at >= '{started.isoformat()}'::timestamptz
    """
    return _cus3_one(cus2.json_objects(_cus2_postgres(sql)), "Observacion Wazuh")


def _cus3_kafka_since(topic: str, cursors: dict[int, int]):
    end = _cus2_kafka_offsets(topic)
    if end.keys() != cursors.keys():
        raise RuntimeError(f"{topic}: las particiones cambiaron durante la corrida")
    for partition, start in cursors.items():
        count = end[partition] - start
        if not 0 <= count <= 5000:
            raise RuntimeError(f"{topic}: rango de offsets fuera de los limites de la demo")
        if not count:
            continue
        output = _cus2_read(
            ["exec", KAFKA_CONTAINER, "/opt/kafka/bin/kafka-console-consumer.sh", "--bootstrap-server",
             "localhost:9092", "--topic", topic, "--partition", str(partition), "--offset", str(start),
             "--command-property", "enable.auto.commit=false", "--max-messages", str(count),
             "--timeout-ms", "2500", "--formatter-property", "print.partition=true",
             "--formatter-property", "print.offset=true"], f"Lectura {topic}",
        )
        for record in cus3.records(topic, output):
            if record.partition != partition:
                raise ValueError(f"{topic}: particion inesperada en el lector")
            if start <= record.offset < end[partition]:
                cursors[partition] = max(cursors[partition], record.offset + 1)
                yield record


def _cus3_pair(topic: str, cursors: dict[int, int], source: dict, timeout: int, *, table: str | None = None):
    trace, ioc, _ = cus3.identity(source)
    trace, ioc = str(uuid.UUID(trace)), str(uuid.UUID(ioc))
    kafka = None
    row = None

    def read():
        nonlocal kafka, row
        for candidate in _cus3_kafka_since(topic, cursors):
            if cus3.identity(candidate.payload)[:2] != (trace, ioc):
                continue
            if kafka and candidate.payload != kafka.payload:
                raise ValueError(f"{topic}: mensajes diferentes para la misma observacion")
            kafka = kafka or candidate
        if table:
            sql = (f"SELECT to_jsonb(r) FROM {table} r WHERE "
                   f"r.trace_id='{trace}'::uuid AND r.ioc_id='{ioc}'::uuid")
            row = _cus3_one(cus2.json_objects(_cus2_postgres(sql)), table)
        return (kafka, row) if kafka and (row is not None or table is None) else None

    try:
        return cus2.wait_for(read, timeout)
    except TimeoutError as exc:
        kafka_state = "presente" if kafka else "ausente"
        sql_state = "presente" if row else "ausente"
        detail = f"Kafka {kafka_state}" if not table else f"Kafka {kafka_state}, PostgreSQL {sql_state}"
        raise ValueError(f"{topic}: evidencia incompleta ({detail})") from exc


def cus3_demo(args: argparse.Namespace) -> int:
    run_id = uuid.uuid4().hex[:12]
    run_tag = f"cus3-{run_id}"
    marker = f"{run_tag}-e01"
    ip = cus2.sources(run_id)[0]
    print("=" * 72)
    print("CUS-3 - CLASIFICAR IoC Y GENERAR SENAL ANALITICA")
    print("=" * 72)
    print(f"{run_tag} | TEST-NET | {cus3.SCOPE} | {cus3.VALIDATION}")
    stage = "Preflight"
    try:
        agent_id, log_dir = _cus3_preflight(args.agent_name)
        schema = json.loads((ROOT / "docs/contracts/feature-schema-v0.4.1.json").read_text(encoding="utf-8"))
        cus3.require(schema["schema_version"] == cus3.SCHEMA, "Contrato de features inesperado")
        topics = (NORMALIZED_TOPIC, ML_SCORED_TOPIC, ML_CLUSTERED_TOPIC, PRIORITIZED_TOPIC)
        cursors = {topic: _cus2_kafka_offsets(topic) for topic in topics}

        stage = "[1/5] Input normalizado"
        print(stage)
        started = dt.datetime.now(dt.timezone.utc)
        append_synthetic_event(username=marker, srcip=ip, log_dir=log_dir)
        source = cus2.wait_for(lambda: _cus3_source(marker, ip, agent_id, started), args.timeout)
        cus3.require(source["observation_total"] == 1, "Se esperaba un unico IoC para la traza de la demo")
        normalized, _ = _cus3_pair(NORMALIZED_TOPIC, cursors[NORMALIZED_TOPIC], source, args.timeout)
        cus3.verify_normalized(normalized.payload, source)
        print(f"  trace_id={source['trace_id']} ioc_id={source['ioc_id']} wazuh_event_id={source['wazuh_event_id']}")
        print(f"  Kafka topic={normalized.topic} partition={normalized.partition} offset={normalized.offset}")
        print(f"  Input Kafka exacto: {normalized.raw_value}")
        print(f"  Feature schema={cus3.SCHEMA} | feature count esperado={cus3.COUNT}")
        print("  RESULT: PASS")

        stage = "[2/5] Random Forest"
        print(stage)
        rf_event, rf_row = _cus3_pair(ML_SCORED_TOPIC, cursors[ML_SCORED_TOPIC], source, args.timeout,
                                     table="ml_results")
        rf = cus3.verify_model(rf_event, rf_row, source, cus3.RF)
        print(f"  Kafka topic={rf_event.topic} partition={rf_event.partition} offset={rf_event.offset}")
        print(f"  {rf['result_id']} | {rf['model']['version']} | {rf['model']['algorithm']}")
        print(f"  {rf['prediction']} | {rf['inference_latency_ms']} ms | scored_at={rf_row['scored_at']}")
        print(f"  Feature schema={rf['features']['schema_version']} | 28 nombres y valores")
        print("  malicious_probability no esta calibrada cientificamente.")
        print("  Kafka + PostgreSQL: PASS")

        stage = "[3/5] Mini-Batch K-Means"
        print(stage)
        mbk_event, mbk_row = _cus3_pair(ML_CLUSTERED_TOPIC, cursors[ML_CLUSTERED_TOPIC], source, args.timeout,
                                       table="cluster_results")
        mbk = cus3.verify_model(mbk_event, mbk_row, source, cus3.MBK)
        print(f"  Kafka topic={mbk_event.topic} partition={mbk_event.partition} offset={mbk_event.offset}")
        print(f"  {mbk['result_id']} | {mbk['model']['version']} | {mbk['model']['algorithm']}")
        print(f"  {mbk['clustering']} | {mbk['inference_latency_ms']} ms | clustered_at={mbk_row['clustered_at']}")
        print(f"  Feature schema={mbk['features']['schema_version']} | 28 nombres y valores")
        print("  Features persistidas: vector previo al escalado. Distancia: espacio estandarizado.")
        print("  anomaly_signal es una senal de ingenieria, no una probabilidad calibrada.")
        print("  Kafka + PostgreSQL: PASS")

        stage = "[4/5] Consistencia de features"
        print(stage)
        ordered = cus3.verify_features(rf, mbk, schema["features"])
        if args.show_features:
            print("  index | feature_name | RF value | MBK value | match")
            for index, (name, value) in enumerate(ordered, start=1):
                print(f"  {index:02d} | {name} | {value} | {mbk['features']['values'][name]} | YES")
        print(f"  Schemas RF/MBK: {cus3.SCHEMA} / {cus3.SCHEMA} | 28/28 identicas")
        print("  RESULT: PASS")

        stage = "[5/5] Union analitica / Priority Engine"
        print(stage)
        priority_event, priority_row = _cus3_pair(PRIORITIZED_TOPIC, cursors[PRIORITIZED_TOPIC], source,
                                                 args.timeout, table="priority_results")
        result = cus3.verify_priority(priority_event, priority_row, source, rf_row, mbk_row)
        print(f"  Kafka topic={priority_event.topic} partition={priority_event.partition} offset={priority_event.offset}")
        print(f"  RF result_id={priority_row['rf_result_id']} MBK result_id={priority_row['cluster_result_id']}")
        print(f"  Wazuh: {result['inputs']['wazuh']}")
        priority = result["priority"]
        print(f"  score={priority['score']} level={priority['level']} policy={priority['policy_version']}")
        print("  Kafka + PostgreSQL: PASS")
        print(f"[OK] CUS-3 ANALYTIC SIGNAL VERIFIED | {cus3.SCOPE} | {cus3.VALIDATION}")
        return 0
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
        print(f"[FAIL] {stage}: {exc}")
        return 2


def test_tv2_demo(_: argparse.Namespace) -> int:
    return run([sys.executable, '-m', 'unittest', 'discover', '-s', str(ROOT/'tools'/'tests'), '-p', 'test_tv2_demo.py', '-v'], cwd=ROOT, check=False).returncode

def preflight_ml_pipeline() -> list[str]:
    problems = preflight_ioc_pipeline()
    state = container_state(ML_SCORER_CONTAINER)
    if state != "running":
        problems.append(f"ML scorer state is {state!r}; expected 'running'.")
    elif not wait_container_stable(ML_SCORER_CONTAINER, seconds=3):
        problems.append("ML scorer is restarting or unstable.")
    return problems

def find_marker_ml(marker: str, normalized_value: str) -> dict[str, object] | None:
    sql = f"""
    SELECT json_build_object(
        'trace_id', e.trace_id::text,
        'wazuh_event_id', e.wazuh_event_id,
        'ioc_id', i.ioc_id::text,
        'ioc_type', i.ioc_type,
        'normalized_value', i.normalized_value,
        'result_id', r.result_id::text,
        'model_version', r.model_version,
        'predicted_class', r.predicted_class,
        'malicious_probability', r.malicious_probability,
        'feature_schema_version', r.feature_schema_version,
        'inference_latency_ms', r.inference_latency_ms,
        'scored_at', r.scored_at
    )::text
      FROM soc_events e
      JOIN ioc_observations o ON o.event_pk=e.event_pk
      JOIN iocs i ON i.ioc_id=o.ioc_id
      JOIN ml_results r ON r.trace_id=e.trace_id AND r.ioc_id=i.ioc_id
     WHERE e.full_log LIKE '%{marker}%' AND i.normalized_value='{normalized_value}'
     ORDER BY r.scored_at DESC
     LIMIT 1;
    """
    raw = db_scalar(sql)
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None

def wait_marker_ml(marker: str, normalized_value: str, timeout: int = 90) -> dict[str, object] | None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            result = find_marker_ml(marker, normalized_value)
        except RuntimeError:
            result = None
        if result:
            return result
        time.sleep(2)
    return None

def ml_test(_: argparse.Namespace) -> int:
    problems = preflight_ml_pipeline()
    if problems:
        print("[FAIL] ML pipeline preflight found blocking conditions:")
        for problem in problems:
            print(f"  - {problem}")
        print("Run `python soclab.py platform-up`, then inspect `ml-logs` / `normalizer-logs`.")
        return 2

    octet = 10 + (int(uuid.uuid4().hex[:4], 16) % 240)
    test_ip = f"203.0.113.{octet}"
    marker = f"soclabml-{uuid.uuid4().hex[:8]}"
    path, line = append_synthetic_event(username=marker, srcip=test_ip)
    print("Generated ML end-to-end test event:")
    print(line)
    print(f"Source file: {path}")
    print("Waiting for Wazuh -> Kafka -> normalizer -> Random Forest -> PostgreSQL...")

    result = wait_marker_ml(marker, test_ip, timeout=90)
    if not result:
        print("[FAIL] ML score was not persisted within the timeout.")
        print("Inspect:")
        print("  python soclab.py bridge-logs")
        print("  python soclab.py normalizer-logs")
        print("  python soclab.py ml-logs")
        return 2

    print("\n[OK] End-to-end Random Forest scoring verified.")
    print(f"trace_id: {result.get('trace_id')}")
    print(f"wazuh event_id: {result.get('wazuh_event_id')}")
    print(f"ioc_id: {result.get('ioc_id')}")
    print(f"ioc_type: {result.get('ioc_type')}")
    print(f"normalized_value: {result.get('normalized_value')}")
    print(f"result_id: {result.get('result_id')}")
    print(f"model_version: {result.get('model_version')}")
    print(f"predicted_class: {result.get('predicted_class')}")
    print(f"malicious_probability: {result.get('malicious_probability')}")
    print(f"feature_schema_version: {result.get('feature_schema_version')}")
    print(f"inference_latency_ms: {result.get('inference_latency_ms')}")
    print(f"topic: {ML_SCORED_TOPIC}")
    print(f"database: PostgreSQL / {POSTGRES_DB}")
    print("[INFO] Prediction is from an engineering seed model and is NOT a thesis validation result.")
    return 0

def ml_logs(args: argparse.Namespace) -> int:
    run(["docker", "logs", "--tail", str(args.tail), ML_SCORER_CONTAINER], check=False)
    return 0

def ml_peek(args: argparse.Namespace) -> int:
    if container_state(POSTGRES_CONTAINER) != "running":
        print("PostgreSQL is not running. Run `python soclab.py platform-up` first.")
        return 1
    sql = f"""
    SELECT i.normalized_value || E'\t' || r.predicted_class || E'\t' ||
           round(r.malicious_probability::numeric,4)::text || E'\t' ||
           r.model_version || E'\t' || round(r.inference_latency_ms::numeric,4)::text || E'\t' ||
           to_char(r.scored_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS')
      FROM ml_results r
      JOIN iocs i ON i.ioc_id=r.ioc_id
     ORDER BY r.scored_at DESC
     LIMIT {max(1, min(args.limit, 100))};
    """
    cp = db_exec(sql, check=False)
    if cp.returncode != 0:
        print(cp.stdout)
        return cp.returncode
    print("ioc\tprediction\tmalicious_probability\tmodel_version\tlatency_ms\tscored_at_utc")
    print(cp.stdout.strip() or "(no ML results persisted yet)")
    return 0

def model_info(_: argparse.Namespace) -> int:
    if container_state(ML_SCORER_CONTAINER) != "running":
        print("ML scorer is not running. Run `python soclab.py platform-up` first.")
        return 1
    run(["docker", "exec", ML_SCORER_CONTAINER, "cat", "/app/model/metadata.json"], check=False)
    return 0

def test_ml(_: argparse.Namespace) -> int:
    service = ROOT / "services" / "ml_scorer"
    env = os.environ.copy()
    current = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(service) + (os.pathsep + current if current else "")
    print("\n$ python -m unittest discover -s services/ml_scorer/tests -v")
    cp = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", str(service / "tests"), "-v"],
        cwd=str(ROOT),
        env=env,
        text=True,
    )
    return cp.returncode

def feature_check(_: argparse.Namespace) -> int:
    service = ROOT / "services" / "ml_scorer"
    sys.path.insert(0, str(service))
    try:
        from feature_extractor import FEATURE_SCHEMA_VERSION, extract_feature_dict
    finally:
        try:
            sys.path.remove(str(service))
        except ValueError:
            pass

    samples = [
        ("TEST-NET-3", "ipv4", "203.0.113.222"),
        ("RFC1918", "ipv4", "192.168.10.5"),
        ("Domain", "domain", "sub.example.com"),
        ("URL", "url", "https://example.com/a/b?x=1&y=2"),
    ]
    keys = [
        "ipv4_is_rfc1918", "ipv4_is_global", "ipv4_is_documentation",
        "ipv4_is_loopback", "ipv4_is_multicast", "domain_label_count",
    ]
    print(f"Feature schema: {FEATURE_SCHEMA_VERSION}")
    for label, ioc_type, value in samples:
        d = extract_feature_dict({
            "ioc": {"type": ioc_type, "normalized_value": value, "observation_count": 1},
            "provenance": {"rule_level": 5},
        })
        print(f"\n{label}: {value}")
        for key in keys:
            print(f"  {key}: {d[key]}")
    return 0


def preflight_cluster_pipeline() -> list[str]:
    problems = preflight_ml_pipeline()
    state = container_state(MBK_CLUSTERER_CONTAINER)
    if state != "running":
        problems.append(f"MBK clusterer state is {state!r}; expected 'running'.")
    elif not wait_container_stable(MBK_CLUSTERER_CONTAINER, seconds=3):
        problems.append("MBK clusterer is restarting or unstable.")
    return problems


def find_marker_cluster(marker: str, normalized_value: str) -> dict[str, object] | None:
    sql = f"""
    SELECT json_build_object(
        'trace_id', e.trace_id::text,
        'wazuh_event_id', e.wazuh_event_id,
        'ioc_id', i.ioc_id::text,
        'ioc_type', i.ioc_type,
        'normalized_value', i.normalized_value,
        'cluster_result_id', c.result_id::text,
        'cluster_model_version', c.model_version,
        'cluster_id', c.cluster_id,
        'distance_to_centroid', c.distance_to_centroid,
        'anomaly_signal', c.anomaly_signal,
        'feature_schema_version', c.feature_schema_version,
        'cluster_latency_ms', c.inference_latency_ms,
        'rf_result_id', r.result_id::text,
        'rf_model_version', r.model_version,
        'rf_predicted_class', r.predicted_class,
        'rf_malicious_probability', r.malicious_probability,
        'rf_latency_ms', r.inference_latency_ms
    )::text
      FROM soc_events e
      JOIN ioc_observations o ON o.event_pk=e.event_pk
      JOIN iocs i ON i.ioc_id=o.ioc_id
      JOIN cluster_results c ON c.trace_id=e.trace_id AND c.ioc_id=i.ioc_id
      LEFT JOIN LATERAL (
          SELECT mr.* FROM ml_results mr
           WHERE mr.trace_id=e.trace_id AND mr.ioc_id=i.ioc_id
           ORDER BY mr.scored_at DESC LIMIT 1
      ) r ON TRUE
     WHERE e.full_log LIKE '%{marker}%' AND i.normalized_value='{normalized_value}'
     ORDER BY c.clustered_at DESC
     LIMIT 1;
    """
    raw = db_scalar(sql)
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


def wait_marker_cluster(marker: str, normalized_value: str, timeout: int = 90) -> dict[str, object] | None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            result = find_marker_cluster(marker, normalized_value)
        except RuntimeError:
            result = None
        if result:
            return result
        time.sleep(2)
    return None


def cluster_test(_: argparse.Namespace) -> int:
    problems = preflight_cluster_pipeline()
    if problems:
        print("[FAIL] Hybrid analytical pipeline preflight found blocking conditions:")
        for problem in problems:
            print(f"  - {problem}")
        print("Run `python soclab.py platform-up`, then inspect `cluster-logs`, `ml-logs` and `normalizer-logs`.")
        return 2

    octet = 10 + (int(uuid.uuid4().hex[:4], 16) % 240)
    test_ip = f"203.0.113.{octet}"
    marker = f"soclabmbk-{uuid.uuid4().hex[:8]}"
    path, line = append_synthetic_event(username=marker, srcip=test_ip)
    print("Generated hybrid RF + MBK end-to-end test event:")
    print(line)
    print(f"Source file: {path}")
    print("Waiting for Wazuh -> Kafka -> normalizer -> RF + Mini-Batch K-Means -> PostgreSQL...")

    result = wait_marker_cluster(marker, test_ip, timeout=100)
    if not result:
        print("[FAIL] MBK clustering result was not persisted within the timeout.")
        print("Inspect:")
        print("  python soclab.py bridge-logs")
        print("  python soclab.py normalizer-logs")
        print("  python soclab.py ml-logs")
        print("  python soclab.py cluster-logs")
        return 2

    # RF and MBK consume the same normalized message independently. Give RF a brief
    # opportunity to finish so the test can demonstrate both signals for one trace.
    if not result.get("rf_result_id"):
        rf_deadline = time.time() + 15
        while time.time() < rf_deadline:
            refreshed = find_marker_cluster(marker, test_ip)
            if refreshed and refreshed.get("rf_result_id"):
                result = refreshed
                break
            time.sleep(1)

    print("\n[OK] End-to-end Mini-Batch K-Means clustering verified.")
    print(f"trace_id: {result.get('trace_id')}")
    print(f"wazuh event_id: {result.get('wazuh_event_id')}")
    print(f"ioc_id: {result.get('ioc_id')}")
    print(f"ioc_type: {result.get('ioc_type')}")
    print(f"normalized_value: {result.get('normalized_value')}")
    print(f"cluster_result_id: {result.get('cluster_result_id')}")
    print(f"model_version: {result.get('cluster_model_version')}")
    print(f"cluster_id: {result.get('cluster_id')}")
    print(f"distance_to_centroid: {result.get('distance_to_centroid')}")
    print(f"anomaly_signal: {result.get('anomaly_signal')}")
    print(f"feature_schema_version: {result.get('feature_schema_version')}")
    print(f"inference_latency_ms: {result.get('cluster_latency_ms')}")
    print(f"topic: {ML_CLUSTERED_TOPIC}")
    print(f"database: PostgreSQL / {POSTGRES_DB}")
    print("[INFO] anomaly_signal is an engineering-normalized distance, NOT a maliciousness probability.")
    if result.get("rf_result_id"):
        print("\n--- Parallel Random Forest signal for the same trace ---")
        print(f"rf_model_version: {result.get('rf_model_version')}")
        print(f"rf_predicted_class: {result.get('rf_predicted_class')}")
        print(f"rf_malicious_probability: {result.get('rf_malicious_probability')}")
        print(f"rf_inference_latency_ms: {result.get('rf_latency_ms')}")
        print("[OK] Same IoC/trace produced both RF and MBK analytical signals.")
    else:
        print("[WARN] MBK result exists but matching RF result was not found yet for the same trace.")
    print("[INFO] MBK model is an engineering seed and is NOT a thesis validation result.")
    return 0


def cluster_logs(args: argparse.Namespace) -> int:
    run(["docker", "logs", "--tail", str(args.tail), MBK_CLUSTERER_CONTAINER], check=False)
    return 0


def cluster_peek(args: argparse.Namespace) -> int:
    if container_state(POSTGRES_CONTAINER) != "running":
        print("PostgreSQL is not running. Run `python soclab.py platform-up` first.")
        return 1
    sql = f"""
    SELECT i.normalized_value || E'\t' || c.cluster_id::text || E'\t' ||
           round(c.distance_to_centroid::numeric,4)::text || E'\t' ||
           round(c.anomaly_signal::numeric,4)::text || E'\t' || c.model_version || E'\t' ||
           round(c.inference_latency_ms::numeric,4)::text || E'\t' ||
           COALESCE(r.predicted_class,'-') || E'\t' ||
           COALESCE(round(r.malicious_probability::numeric,4)::text,'-') || E'\t' ||
           to_char(c.clustered_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS')
      FROM cluster_results c
      JOIN iocs i ON i.ioc_id=c.ioc_id
      LEFT JOIN LATERAL (
          SELECT mr.* FROM ml_results mr
           WHERE mr.trace_id=c.trace_id AND mr.ioc_id=c.ioc_id
           ORDER BY mr.scored_at DESC LIMIT 1
      ) r ON TRUE
     ORDER BY c.clustered_at DESC
     LIMIT {max(1, min(args.limit, 100))};
    """
    cp = db_exec(sql, check=False)
    if cp.returncode != 0:
        print(cp.stdout)
        return cp.returncode
    print("ioc\tcluster\tdistance\tanomaly_signal\tmbk_model\tmbk_latency_ms\trf_class\trf_probability\tclustered_at_utc")
    print(cp.stdout.strip() or "(no clustering results persisted yet)")
    return 0


def cluster_model_info(_: argparse.Namespace) -> int:
    if container_state(MBK_CLUSTERER_CONTAINER) != "running":
        print("MBK clusterer is not running. Run `python soclab.py platform-up` first.")
        return 1
    run(["docker", "exec", MBK_CLUSTERER_CONTAINER, "cat", "/app/model/metadata.json"], check=False)
    return 0


def test_cluster(_: argparse.Namespace) -> int:
    service = ROOT / "services" / "mbk_clusterer"
    env = os.environ.copy()
    current = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(service) + (os.pathsep + current if current else "")
    print("\n$ python -m unittest discover -s services/mbk_clusterer/tests -v")
    cp = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", str(service / "tests"), "-v"],
        cwd=str(ROOT), env=env, text=True,
    )
    return cp.returncode


def preflight_priority_pipeline() -> list[str]:
    problems = preflight_cluster_pipeline()
    state = container_state(PRIORITY_ENGINE_CONTAINER)
    if state != "running":
        problems.append(f"Priority engine state is {state!r}; expected 'running'.")
    elif not wait_container_stable(PRIORITY_ENGINE_CONTAINER, seconds=3):
        problems.append("Priority engine is restarting or unstable.")
    return problems


def find_marker_priority(marker: str, normalized_value: str) -> dict[str, object] | None:
    sql = f"""
    SELECT json_build_object(
        'trace_id', e.trace_id::text,
        'wazuh_event_id', e.wazuh_event_id,
        'ioc_id', i.ioc_id::text,
        'ioc_type', i.ioc_type,
        'normalized_value', i.normalized_value,
        'ioc_status', i.status,
        'priority_result_id', p.result_id::text,
        'policy_version', p.policy_version,
        'priority_score', p.priority_score,
        'priority_level', p.priority_level,
        'wazuh_rule_level', p.wazuh_rule_level,
        'rf_result_id', p.rf_result_id::text,
        'rf_model_version', r.model_version,
        'rf_predicted_class', r.predicted_class,
        'rf_probability', p.rf_probability,
        'mbk_result_id', p.cluster_result_id::text,
        'mbk_model_version', c.model_version,
        'cluster_id', c.cluster_id,
        'distance_to_centroid', c.distance_to_centroid,
        'mbk_anomaly_signal', p.mbk_anomaly_signal,
        'freshness_signal', p.freshness_signal,
        'frequency_signal', p.frequency_signal,
        'observation_count', (SELECT count(*) FROM ioc_observations x WHERE x.ioc_id=i.ioc_id),
        'component_scores', p.component_scores,
        'explanation', p.explanation,
        'calculation_latency_ms', p.calculation_latency_ms,
        'validation_status', pp.validation_status
    )::text
      FROM soc_events e
      JOIN ioc_observations o ON o.event_pk=e.event_pk
      JOIN iocs i ON i.ioc_id=o.ioc_id
      JOIN priority_results p ON p.trace_id=e.trace_id AND p.ioc_id=i.ioc_id
      JOIN priority_policies pp ON pp.policy_version=p.policy_version
      JOIN ml_results r ON r.result_id=p.rf_result_id
      JOIN cluster_results c ON c.result_id=p.cluster_result_id
     WHERE e.full_log LIKE '%{marker}%' AND i.normalized_value='{normalized_value}'
     ORDER BY p.prioritized_at DESC
     LIMIT 1;
    """
    raw = db_scalar(sql)
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


def wait_marker_priority(marker: str, normalized_value: str, timeout: int = 120) -> dict[str, object] | None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            result = find_marker_priority(marker, normalized_value)
        except RuntimeError:
            result = None
        if result:
            return result
        time.sleep(2)
    return None


def priority_test(_: argparse.Namespace) -> int:
    problems = preflight_priority_pipeline()
    if problems:
        print("[FAIL] Hybrid priority pipeline preflight found blocking conditions:")
        for problem in problems:
            print(f"  - {problem}")
        print("Run `python soclab.py platform-up`, then inspect priority/cluster/ML logs.")
        return 2

    octet = 10 + (int(uuid.uuid4().hex[:4], 16) % 240)
    test_ip = f"203.0.113.{octet}"
    marker = f"soclabprio-{uuid.uuid4().hex[:8]}"
    path, line = append_synthetic_event(username=marker, srcip=test_ip)
    print("Generated hybrid priority end-to-end test event:")
    print(line)
    print(f"Source file: {path}")
    print("Waiting for Wazuh -> Kafka -> normalizer -> RF + MBK -> Priority Engine -> PostgreSQL...")

    result = wait_marker_priority(marker, test_ip, timeout=130)
    if not result:
        print("[FAIL] Priority result was not persisted within the timeout.")
        print("Inspect:")
        print("  python soclab.py bridge-logs")
        print("  python soclab.py normalizer-logs")
        print("  python soclab.py ml-logs")
        print("  python soclab.py cluster-logs")
        print("  python soclab.py priority-logs")
        return 2

    components = result.get("component_scores") or {}
    component_total = sum(float(v) for v in components.values()) if isinstance(components, dict) else -1.0
    score = float(result.get("priority_score") or 0.0)

    print("\n[OK] Hybrid priority calculation verified.")
    print(f"trace_id: {result.get('trace_id')}")
    print(f"wazuh event_id: {result.get('wazuh_event_id')}")
    print(f"ioc_id: {result.get('ioc_id')}")
    print(f"normalized_value: {result.get('normalized_value')}")
    print(f"ioc_status: {result.get('ioc_status')}")
    print("\n--- Input signals ---")
    print(f"wazuh_rule_level: {result.get('wazuh_rule_level')}")
    print(f"rf_model_version: {result.get('rf_model_version')}")
    print(f"rf_predicted_class: {result.get('rf_predicted_class')}")
    print(f"rf_malicious_probability: {result.get('rf_probability')}")
    print(f"mbk_model_version: {result.get('mbk_model_version')}")
    print(f"cluster_id: {result.get('cluster_id')}")
    print(f"distance_to_centroid: {result.get('distance_to_centroid')}")
    print(f"mbk_anomaly_signal: {result.get('mbk_anomaly_signal')}")
    print(f"freshness_signal: {result.get('freshness_signal')}")
    print(f"frequency_signal: {result.get('frequency_signal')}")
    print(f"observation_count: {result.get('observation_count')}")
    print("\n--- Explainable priority ---")
    for name in ("wazuh", "random_forest", "mini_batch_kmeans", "freshness", "frequency"):
        if isinstance(components, dict) and name in components:
            print(f"{name}_points: {components[name]}")
    print(f"component_points_sum: {component_total:.4f}")
    print(f"priority_score: {result.get('priority_score')}")
    print(f"priority_level: {result.get('priority_level')}")
    print(f"policy_version: {result.get('policy_version')}")
    print(f"validation_status: {result.get('validation_status')}")
    print(f"calculation_latency_ms: {result.get('calculation_latency_ms')}")
    print(f"topic: {PRIORITIZED_TOPIC}")
    print(f"database: PostgreSQL / {POSTGRES_DB}")

    if abs(component_total - score) > 0.02:
        # A configured status override may cap the score; the generated test is ACTIVE,
        # so a mismatch here would be unexpected and should block acceptance.
        print("[FAIL] Priority score does not match the explainable component sum.")
        return 2
    print("[OK] Priority score is explainable as the sum of versioned components.")
    print("[OK] Same IoC/trace links Wazuh, Random Forest, MBK and the final priority decision.")
    print("[INFO] Weights and thresholds are an engineering policy and are NOT thesis validation results.")
    return 0


def priority_logs(args: argparse.Namespace) -> int:
    run(["docker", "logs", "--tail", str(args.tail), PRIORITY_ENGINE_CONTAINER], check=False)
    return 0


def priority_peek(args: argparse.Namespace) -> int:
    if container_state(POSTGRES_CONTAINER) != "running":
        print("PostgreSQL is not running. Run `python soclab.py platform-up` first.")
        return 1
    sql = f"""
    SELECT i.normalized_value || E'\\t' || p.priority_level || E'\\t' ||
           round(p.priority_score::numeric,2)::text || E'\\t' ||
           p.wazuh_rule_level::text || E'\\t' ||
           round(p.rf_probability::numeric,4)::text || E'\\t' ||
           round(p.mbk_anomaly_signal::numeric,4)::text || E'\\t' ||
           round(p.freshness_signal::numeric,4)::text || E'\\t' ||
           round(p.frequency_signal::numeric,4)::text || E'\\t' ||
           p.policy_version || E'\\t' ||
           to_char(p.prioritized_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS')
      FROM priority_results p
      JOIN iocs i ON i.ioc_id=p.ioc_id
     ORDER BY p.prioritized_at DESC
     LIMIT {max(1, min(args.limit, 100))};
    """
    cp = db_exec(sql, check=False)
    if cp.returncode != 0:
        print(cp.stdout)
        return cp.returncode
    print("ioc\tpriority\tscore\twazuh_level\trf_probability\tmbk_anomaly\tfreshness\tfrequency\tpolicy\tprioritized_at_utc")
    print(cp.stdout.strip() or "(no priority results persisted yet)")
    return 0


def priority_policy_info(_: argparse.Namespace) -> int:
    if container_state(PRIORITY_ENGINE_CONTAINER) != "running":
        print("Priority engine is not running. Run `python soclab.py platform-up` first.")
        return 1
    run(["docker", "exec", PRIORITY_ENGINE_CONTAINER, "cat", "/app/policy.json"], check=False)
    return 0


def test_priority(_: argparse.Namespace) -> int:
    service = ROOT / "services" / "priority_engine"
    env = os.environ.copy()
    current = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(service) + (os.pathsep + current if current else "")
    print("\n$ python -m unittest discover -s services/priority_engine/tests -v")
    cp = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", str(service / "tests"), "-v"],
        cwd=str(ROOT), env=env, text=True,
    )
    return cp.returncode



def console_base_url() -> str:
    return f"http://127.0.0.1:{ANALYST_CONSOLE_PORT}"


def console_request_json(path: str, method: str = "GET", payload: dict[str, object] | None = None, timeout: int = 8) -> dict[str, object]:
    body = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(console_base_url() + path, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Console API HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Console API unavailable: {exc}") from exc


def console_logs(args: argparse.Namespace) -> int:
    run(["docker", "logs", "--tail", str(args.tail), ANALYST_CONSOLE_CONTAINER], check=False)
    return 0


def console_open(_: argparse.Namespace) -> int:
    url = console_base_url()
    print(f"SOC Analyst Console: {url}")
    try:
        opened = webbrowser.open(url, new=2)
        if opened:
            print("[OK] Browser open request sent.")
        else:
            print("[INFO] Open the URL manually if the browser did not launch.")
    except Exception:
        print("[INFO] Open the URL manually in your browser.")
    return 0


def analyst_actions(args: argparse.Namespace) -> int:
    if container_state(POSTGRES_CONTAINER) != "running":
        print("PostgreSQL is not running. Run `python soclab.py platform-up` first.")
        return 1
    sql = f"""
    SELECT a.action_at AT TIME ZONE 'UTC', i.normalized_value, p.priority_level,
           a.analyst_alias, a.action_type, a.status_before || '->' || a.status_after,
           COALESCE(a.note,'')
      FROM analyst_actions a
      JOIN priority_results p ON p.result_id=a.priority_result_id
      JOIN iocs i ON i.ioc_id=p.ioc_id
     ORDER BY a.action_at DESC
     LIMIT {max(1, min(int(args.limit), 100))};
    """
    cp = db_exec(sql, check=False)
    if cp.returncode != 0:
        print(cp.stdout)
        return cp.returncode
    print("action_at_utc\tioc\tpriority\tanalyst\taction\ttransition\tnote")
    print(cp.stdout.strip() or "(no analyst actions persisted yet)")
    return 0


def preflight_console_pipeline() -> list[str]:
    problems = preflight_priority_pipeline()
    state = container_state(ANALYST_CONSOLE_CONTAINER)
    if state != "running":
        problems.append(f"Analyst Console state is {state!r}; expected 'running'.")
    elif container_health(ANALYST_CONSOLE_CONTAINER) != "healthy":
        problems.append(f"Analyst Console health is {container_health(ANALYST_CONSOLE_CONTAINER)!r}; expected 'healthy'.")
    try:
        h = console_request_json("/api/health", timeout=4)
        if h.get("status") != "ok":
            problems.append("Analyst Console /api/health did not return status=ok.")
    except Exception as exc:
        problems.append(str(exc))
    return problems


def _cus4_isolation() -> None:
    # Check the service labels as well as the canonical names, outside any single Compose project.
    for service, container in (("notification-gateway", "soclab-notification-gateway"),
                               ("soar-gateway", SOAR_GATEWAY_CONTAINER)):
        for selector in (f"label=com.docker.compose.service={service}", f"name=^/{container}$"):
            if _cus2_read(["ps", "--filter", selector, "--format", "{{.Names}}"], "Aislamiento CUS-4").strip():
                raise RuntimeError(f"Aislamiento no demostrado: {service} activo. No se inyectaron eventos.")


def _cus4_preflight(agent_name: str | None) -> tuple[str, Path]:
    _cus4_isolation()
    agent_id, log_dir = _cus3_preflight(agent_name)
    state = _cus2_read(["inspect", "--format", "{{.State.Health.Status}}", ANALYST_CONSOLE_CONTAINER],
                       "Analyst Console").strip()
    health = console_request_json("/api/health", method="GET", timeout=4)
    cus4.require(state == "healthy" and health.get("status") == "ok"
                 and health.get("security_mode") == cus4.SECURITY, "Analyst Console no disponible en modo de laboratorio")
    with urllib.request.urlopen(f"{console_base_url()}/static/app.js", timeout=4) as response:
        served = response.read(512000).decode("utf-8")
    expected = (ROOT / "services/analyst_console/static/app.js").read_text(encoding="utf-8")
    cus4.require(served.splitlines() == expected.splitlines(),
                 "Analyst Console sirve una UI distinta. Actualice solo la consola antes de iniciar CUS-4.")
    print("  Analyst Console / evidencia ... OK")
    for table in ("priority_results", "alert_cases", "analyst_actions", "response_requests",
                  "response_executions", "temporary_controls"):
        _cus2_postgres(f"SELECT 1 FROM {table} LIMIT 0")
    return agent_id, log_dir


def _cus4_target(marker: str, ip: str, agent_id: str, started: dt.datetime) -> dict | None:
    # The marker, IP and agent are generated or validated by the laboratory preflight.
    if not re.fullmatch(r"cus[45]-[a-f0-9]+", marker) or not agent_id.isdecimal():
        raise ValueError("Marcador o agente invalido")
    sql = f"""
        SELECT json_build_object('result_id', p.result_id, 'trace_id', p.trace_id,
                                 'ioc_id', p.ioc_id)
        FROM priority_results p
        JOIN soc_events e ON e.trace_id=p.trace_id
        JOIN ioc_observations o ON o.event_pk=e.event_pk AND o.ioc_id=p.ioc_id
        JOIN iocs i ON i.ioc_id=p.ioc_id
        WHERE split_part(split_part(e.full_log, 'invalid user ', 2), ' ', 1)='{marker}'
          AND i.normalized_value='{ip}' AND e.agent_id='{agent_id}'
          AND e.observed_at >= '{started.isoformat()}'::timestamptz
    """
    return _cus3_one(cus2.json_objects(_cus2_postgres(sql)), "Alerta priorizada CUS-4")


def _cus4_sql_detail(result_id: str) -> dict:
    identifier = str(uuid.UUID(result_id))
    sql = f"""
        SELECT json_build_object(
            'alert', to_jsonb(p) || jsonb_build_object(
                'normalized_value', i.normalized_value, 'case_id', c.case_id,
                'workflow_status', COALESCE(c.current_status, 'NEW'), 'closed_at', c.closed_at),
            'actions', COALESCE((SELECT jsonb_agg(to_jsonb(a)) FROM analyst_actions a
                WHERE a.priority_result_id=p.result_id), '[]'::jsonb),
            'response_requests', COALESCE((SELECT jsonb_agg(jsonb_build_object('request_id', r.request_id))
                FROM response_requests r WHERE r.priority_result_id=p.result_id), '[]'::jsonb),
            'response_executions', COALESCE((SELECT jsonb_agg(jsonb_build_object('execution_id', x.execution_id))
                FROM response_executions x JOIN response_requests r ON r.request_id=x.request_id
                WHERE r.priority_result_id=p.result_id), '[]'::jsonb),
            'temporary_controls', COALESCE((SELECT jsonb_agg(jsonb_build_object('control_id', t.control_id))
                FROM temporary_controls t JOIN response_requests r ON r.request_id=t.request_id
                WHERE r.priority_result_id=p.result_id), '[]'::jsonb))
        FROM priority_results p JOIN iocs i ON i.ioc_id=p.ioc_id
        LEFT JOIN alert_cases c ON c.priority_result_id=p.result_id
        WHERE p.result_id='{identifier}'::uuid
    """
    result = _cus3_one(cus2.json_objects(_cus2_postgres(sql)), "Detalle SQL CUS-4")
    if not result:
        raise ValueError("PostgreSQL: alerta ausente")
    return result


def cus4_demo(args: argparse.Namespace) -> int:
    run_id = uuid.uuid4().hex[:12]
    run_tag = f"cus4-{run_id}"
    ip = cus2.sources(run_id)[0]
    print("=" * 72)
    print("CUS-4 - PRIORIZAR Y REVISAR ALERTAS")
    print("=" * 72)
    print(f"{run_tag} | TEST-NET | {cus4.SCOPE} | {cus4.SECURITY}")
    stage = "Preflight"
    try:
        agent_id, log_dir = _cus4_preflight(args.agent_name)
        confirmation = input("Confirme que no hay rutas externas ni ejecutores fuera de Docker. Escriba AISLADO: ")
        cus4.require(confirmation.strip() == "AISLADO", "Aislamiento no confirmado. No se inyectaron eventos.")
        _cus4_isolation()
        stage = "[1/5] Alerta priorizada"
        started = dt.datetime.now(dt.timezone.utc)
        # The native Wazuh 5712 burst keeps the last marker exclusive to the reviewed target.
        for number in range(1, 9):
            marker = f"{run_tag}-e{number:02d}" if number < 8 else run_tag
            append_synthetic_event(username=marker, srcip=ip, log_dir=log_dir)
            if number < 8:
                time.sleep(0.60)
        target = cus2.wait_for(lambda: _cus4_target(run_tag, ip, agent_id, started), args.alert_timeout)
        result_id = cus4.ids(target)[0]
        url = f"/api/alerts/{result_id}"

        def detail():
            return console_request_json(url, method="GET", timeout=5)

        before = cus4.baseline(detail(), _cus4_sql_detail(result_id), target)
        initial = before["evidence"]
        priority = initial["priority"]
        print(stage)
        print(f"  priority ............... {priority['level']}")
        print(f"  score .................. {priority['score']}")
        print("  RESULT ................. PASS")
        print("[2/5] Evidencia para analista")
        print(json.dumps({"evidence": initial, "case_id": before["case_id"], "state": "NEW",
                          "initial_action_ids": sorted(before["action_ids"]),
                          "initial_soar_ids": {key: sorted(value) for key, value in before["effects"].items()}},
                         ensure_ascii=True, indent=2))
        print("  RESULT: PASS")

        stage = "[3/5] Revision humana"
        print(stage)
        review_started = cus4.time_of(_cus2_postgres("SELECT clock_timestamp()::text").strip())
        print("ALERTA LISTA PARA REVISION HUMANA")
        print(f"priority_result_id: {result_id} | trace_id: {initial['trace_id']} | ioc_id: {initial['ioc_id']}")
        print(f"Abra Analyst Console: {console_base_url()} | busque el IoC {initial['normalized_value']}")
        print("Compruebe los IDs; ingrese alias AUTODECLARADO y un motivo explicito.")
        if args.false_positive:
            print("Si considera la alerta un falso positivo, pulse manualmente Falso positivo.")
        else:
            print("Pulse manualmente Validar o Escalar segun su revision.")
        print("No use Solicitar respuesta. El comando solo espera y consulta.")

        def observe():
            current = detail()
            action = cus4.fresh_action(before, current, review_started, false_positive=args.false_positive)
            return (current, action) if action is not None else None

        current, action = cus2.wait_for(observe, args.timeout)
        print(f"  action: {action['action_type']} | analyst_alias AUTODECLARADO: "
              f"{json.dumps(action['analyst_alias'], ensure_ascii=True)}")
        print(f"  nota: {json.dumps(action['note'], ensure_ascii=True)} | timestamp: {action['action_at']}")
        check = input("Si hizo la revision y el clic manual en la consola, escriba MANUAL: ")
        cus4.require(check.strip() == "MANUAL", "No se confirmo la revision humana")
        print("  RESULT: PASS")

        stage = "[4/5] Persistencia HITL"
        latest = detail()
        latest_action = cus4.fresh_action(before, latest, review_started, false_positive=args.false_positive)
        cus4.require(latest_action == action and latest["alert"]["case_id"] == current["alert"]["case_id"],
                     "El registro de revision cambio antes del cotejo")
        cus4.compare_sql(before, latest, _cus4_sql_detail(result_id), action, review_started,
                         false_positive=args.false_positive)
        print(f"{stage}: action_id={action['action_id']} case_id={latest['alert']['case_id']}")
        print(f"  API + PostgreSQL: PASS | {action['status_before']} -> {action['status_after']}")
        if args.false_positive:
            print(f"  closed_at: {latest['alert']['closed_at']}")

        stage = "[5/5] Trazabilidad y aislamiento"
        _cus4_isolation()
        print(f"{stage}: mismos IDs de prioridad, RF y MBK | evidencia sin cambios")
        print("  SOAR requests=0 executions=0 controls=0 | RESULT: PASS")
        print(f"[OK] CUS-4 HUMAN REVIEW VERIFIED | {cus4.SCOPE} | {cus4.SECURITY}")
        return 0
    except (EOFError, OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
        print(f"[FAIL] {stage}: {exc}")
        return 2


def console_test(_: argparse.Namespace) -> int:
    problems = preflight_console_pipeline()
    if problems:
        print("[FAIL] Human-in-the-Loop console preflight found blocking conditions:")
        for problem in problems:
            print(f"  - {problem}")
        print("Run `python soclab.py platform-up`, then inspect `python soclab.py console-logs`.")
        return 2

    octet = 10 + (int(uuid.uuid4().hex[:4], 16) % 240)
    test_ip = f"203.0.113.{octet}"
    marker = f"soclabhitl-{uuid.uuid4().hex[:8]}"
    path, line = append_synthetic_event(username=marker, srcip=test_ip)
    print("Generated Human-in-the-Loop end-to-end test event:")
    print(line)
    print(f"Source file: {path}")
    print("Waiting for Wazuh -> RF + MBK -> Priority Engine -> Analyst Console...")

    result = wait_marker_priority(marker, test_ip, timeout=130)
    if not result:
        print("[FAIL] Prioritized alert was not persisted within the timeout.")
        return 2
    priority_result_id = str(result.get("priority_result_id"))

    try:
        detail = console_request_json(f"/api/alerts/{priority_result_id}")
    except Exception as exc:
        print(f"[FAIL] Analyst Console could not retrieve the prioritized alert: {exc}")
        return 2
    alert = detail.get("alert") or {}
    if str(alert.get("result_id")) != priority_result_id:
        print("[FAIL] Console API returned a different priority result.")
        return 2
    print("\n[OK] Analyst Console API retrieved the prioritized alert.")
    print(f"priority_result_id: {priority_result_id}")
    print(f"trace_id: {result.get('trace_id')}")
    print(f"ioc: {test_ip}")
    print(f"priority: {result.get('priority_level')} / {result.get('priority_score')}")
    print(f"workflow_status_before: {alert.get('workflow_status')}")

    analyst = f"soclab-test-{uuid.uuid4().hex[:6]}"
    payload = {
        "action_type": "VALIDATE",
        "analyst_alias": analyst,
        "note": "Automated MVP 0.7 smoke test; validates persistence/audit only, not a human operational judgment.",
    }
    try:
        action = console_request_json(f"/api/alerts/{priority_result_id}/actions", method="POST", payload=payload)
        after = console_request_json(f"/api/alerts/{priority_result_id}")
    except Exception as exc:
        print(f"[FAIL] Could not persist/retrieve analyst action: {exc}")
        return 2

    actions = after.get("actions") or []
    if action.get("status_after") != "VALIDATED" or not any(str(x.get("action_id")) == str(action.get("action_id")) for x in actions if isinstance(x, dict)):
        print("[FAIL] Analyst action did not round-trip through PostgreSQL/API audit history.")
        return 2

    print("\n[OK] Human-in-the-Loop decision persisted with audit trail.")
    print(f"action_id: {action.get('action_id')}")
    print(f"analyst_alias: {analyst}")
    print(f"action_type: {action.get('action_type')}")
    print(f"workflow_status: {action.get('status_before')} -> {action.get('status_after')}")
    print(f"workflow_version: {action.get('workflow_version')}")
    print(f"soar_executed: {str(action.get('soar_executed')).lower()}")
    print("[OK] Same priority_result_id links the analytical decision to the analyst audit event.")
    print("[INFO] This automated smoke action proves software behavior only; it is not a real analyst validation outcome.")
    print(f"Open the manual console: {console_base_url()}")
    return 0


def test_console(_: argparse.Namespace) -> int:
    service = ROOT / "services" / "analyst_console"
    env = os.environ.copy()
    current = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(service) + (os.pathsep + current if current else "")
    print("\n$ python -m unittest discover -s services/analyst_console/tests -v")
    cp = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", str(service / "tests"), "-v"],
        cwd=str(ROOT), env=env, text=True,
    )
    return cp.returncode



def soar_base_url() -> str:
    return f"http://127.0.0.1:{SOAR_GATEWAY_PORT}"


def soar_request_json(path: str, method: str = "GET", payload: dict[str, object] | None = None, timeout: int = 8) -> dict[str, object]:
    body = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(soar_base_url() + path, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"SOAR Gateway HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"SOAR Gateway unavailable: {exc}") from exc


def soar_logs(args: argparse.Namespace) -> int:
    run(["docker", "logs", "--tail", str(args.tail), SOAR_GATEWAY_CONTAINER], check=False)
    return 0


def soar_health(_: argparse.Namespace) -> int:
    try:
        info = soar_request_json("/api/health", timeout=5)
    except Exception as exc:
        print(f"[FAIL] {exc}")
        return 2
    print(json.dumps(info, indent=2, ensure_ascii=False))
    return 0


def soar_peek(args: argparse.Namespace) -> int:
    if container_state(POSTGRES_CONTAINER) != "running":
        print("PostgreSQL is not running. Run `python soclab.py platform-up` first.")
        return 1
    limit = max(1, min(int(args.limit), 100))
    sql = f"""
    SELECT created_at AT TIME ZONE 'UTC', normalized_value, priority_level, requested_action,
           requested_ttl_seconds, request_status, COALESCE(executor_mode,''),
           COALESCE(control_active::text,''), COALESCE(to_char(control_expires_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'),'')
      FROM v_soar_response_status
     ORDER BY created_at DESC
     LIMIT {limit};
    """
    cp = db_exec(sql, check=False)
    if cp.returncode != 0:
        print(cp.stdout)
        return cp.returncode
    print("created_at_utc\tioc\tpriority\taction\tttl_s\trequest_status\texecutor\tcontrol_active\texpires_at_utc")
    print(cp.stdout.strip() or "(no SOAR response requests persisted yet)")
    return 0


def _cus5_isolated() -> None:
    for service in ("notification-gateway", "ses-event-consumer"):
        for selector in (f"label=com.docker.compose.service={service}", f"name=^/soclab-{service}$"):
            active = _cus2_read(["ps", "--filter", selector, "--format", "{{.Names}}"], "Aislamiento CU-07")
            cus5.require(not active.strip(), "CU-07 activo: demo bloqueada")


def _cus5_check_backlog() -> None:
    backlog = json.loads(_cus2_postgres("""
        SELECT json_build_object(
            'by_status', COALESCE((
                SELECT json_object_agg(request_status, total) FROM (
                    SELECT request_status, count(*) AS total
                    FROM response_requests GROUP BY request_status
                ) counts
            ), '{}'::json),
            'claimable_existing', (
                SELECT count(*) FROM response_requests r
                WHERE r.request_status='APPROVED_PENDING_DISPATCH'
                  AND EXISTS (
                      SELECT 1 FROM response_approvals a
                      WHERE a.request_id=r.request_id AND a.decision='APPROVE_RESPONSE'
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM response_executions e WHERE e.request_id=r.request_id
                  )
            )
        )
    """))
    by_status = backlog["by_status"]
    historical = by_status.get("DISPATCHED", 0)
    claimable = backlog["claimable_existing"]
    print(f"  claimable_existing = {claimable}")
    print(f"  historical_dispatched_unresolved = {historical}")
    if historical:
        print("  WARNING: despacho historico registrado; desenlace final no confirmado")
    blocking = {status: by_status[status] for status in (
        "PENDING_APPROVAL", "APPROVED_PENDING_DISPATCH", "DISPATCHING", "OUTCOME_UNKNOWN",
    ) if by_status.get(status, 0)}
    cus5.require(not blocking and claimable == 0,
                 f"Backlog bloqueante: {blocking} | claimable_existing = {claimable}")


def _cus5_preflight(agent_name: str | None):
    _cus5_isolated()
    schema = _cus2_postgres("""
        SELECT CASE WHEN to_regclass('response_approvals') IS NOT NULL
          AND EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid=to_regclass('response_executions')
               AND pg_get_constraintdef(oid) LIKE '%OUTCOME_UNKNOWN%')
          AND EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid=to_regclass('response_requests')
               AND pg_get_constraintdef(oid) LIKE '%PENDING_APPROVAL%'
               AND pg_get_constraintdef(oid) LIKE '%REJECTED%')
        THEN 'ready' ELSE 'missing' END
    """).strip()
    cus5.require(schema == "ready", "Migraciones 011/012 requeridas antes de inyectar eventos")
    _cus5_check_backlog()
    agent_id, log_dir = _cus3_preflight(agent_name)
    console = console_request_json("/api/health", method="GET", timeout=4)
    soar = soar_request_json("/api/health", method="GET", timeout=4)
    cus5.require(console.get("status") == "ok" and console.get("security_mode") == cus4.SECURITY,
                 "Analyst Console no disponible en modo laboratorio")
    cus5.require(soar.get("status") == "ok" and soar.get("execution_mode") == "SHUFFLE_WEBHOOK"
                 and soar.get("shuffle_webhook_configured") is True, "SOAR Gateway sin Shuffle configurado")
    for container, service, paths in (
        (ANALYST_CONSOLE_CONTAINER, "analyst_console", ("app.py", "workflow.py", "static/app.js")),
        (SOAR_GATEWAY_CONTAINER, "soar_gateway", ("app.py", "soar_policy.py")),
    ):
        state = _cus2_read(["inspect", "--format", "{{.State.Health.Status}}", container], "Servicio").strip()
        cus5.require(state == "healthy", "Analyst Console o SOAR Gateway no saludable")
        for path in paths:
            deployed = _cus2_read(["exec", container, "cat", f"/app/{path}"], "Codigo desplegado")
            local = (ROOT / "services" / service / path).read_text(encoding="utf-8")
            cus5.require(deployed.splitlines() == local.splitlines(),
                         "Analyst Console o SOAR Gateway requiere reconstruccion")
    for container in ("soclab-shuffle-backend", "soclab-shuffle-orborus"):
        state = _cus2_read(["inspect", "--format", "{{.State.Status}}", container], "Shuffle").strip()
        cus5.require(state == "running", "Backend o worker manager de Shuffle no esta activo")
    # Check configured endpoint shape and configured token without outputting either.
    probe = (
        "import os,sys; from urllib.parse import urlsplit; "
        "u=urlsplit(os.environ.get('SHUFFLE_WEBHOOK_URL','')); "
        "t=os.environ.get('SOAR_CALLBACK_TOKEN','').strip(); "
        "sys.exit(not (u.scheme in ('http','https') and u.hostname and u.path.strip('/') "
        "and len(t)>=32 and t!='soclab-dev-callback-token'))"
    )
    response = subprocess.run(["docker", "exec", SOAR_GATEWAY_CONTAINER, "python", "-c", probe],
                              capture_output=True, timeout=10, cwd=ROOT)
    cus5.require(response.returncode == 0, "Webhook de laboratorio o token rotado sin verificar")
    cursors = {topic: _cus2_kafka_offsets(topic) for topic in (cus5.REQUESTED, cus5.RESULTS)}
    return agent_id, log_dir, cursors


def _cus5_private_scan(value) -> None:
    cus5.clean(value)
    # Compare with the configured secret inside the gateway. Emit no credential or payload.
    check = (
        "import json,os,sys; t=os.environ.get('SOAR_CALLBACK_TOKEN','').strip(); "
        "v=json.load(sys.stdin); "
        "sys.exit(not t or t in json.dumps(v, ensure_ascii=False) or t in str(v))"
    )
    scan = subprocess.run(["docker", "exec", "-i", SOAR_GATEWAY_CONTAINER, "python", "-c", check],
                          input=json.dumps(value).encode("ascii"), capture_output=True, timeout=10, cwd=ROOT)
    cus5.require(scan.returncode == 0, "EVIDENCIA_SENSIBLE o verificador privado no disponible")


def _cus5_sql_detail(result_id: str) -> dict:
    identifier = str(uuid.UUID(result_id))
    rows = cus2.json_objects(_cus2_postgres(f"""
        SELECT json_build_object(
            'alert', to_jsonb(p) || jsonb_build_object('normalized_value', i.normalized_value,
                'ioc_type', i.ioc_type, 'case_id', c.case_id,
                'workflow_status', COALESCE(c.current_status,'NEW')),
            'actions', COALESCE((SELECT jsonb_agg(to_jsonb(a) - ARRAY['case_id','priority_result_id','client_address','user_agent'])
                FROM analyst_actions a WHERE a.priority_result_id=p.result_id AND a.case_id=c.case_id), '[]'::jsonb),
            'response_requests', COALESCE((SELECT jsonb_agg(to_jsonb(r) || jsonb_build_object(
                  'requested_by_alias', a.analyst_alias, 'request_note', a.note, 'requested_at', a.action_at,
                  'decision_id', d.decision_id, 'decision', d.decision, 'decided_by_alias', d.analyst_alias,
                  'decision_note', d.note, 'decided_at', d.decided_at))
                FROM response_requests r JOIN analyst_actions a
                  ON a.action_id=r.requested_by_action_id AND a.case_id=r.case_id AND a.priority_result_id=r.priority_result_id
                LEFT JOIN response_approvals d ON d.request_id=r.request_id
                WHERE r.priority_result_id=p.result_id AND r.case_id=c.case_id), '[]'::jsonb),
            'response_executions', COALESCE((SELECT jsonb_agg(to_jsonb(e))
                FROM response_executions e JOIN response_requests r ON r.request_id=e.request_id
                WHERE r.priority_result_id=p.result_id AND r.case_id=c.case_id), '[]'::jsonb),
            'temporary_controls', COALESCE((SELECT jsonb_agg(to_jsonb(t))
                FROM temporary_controls t JOIN response_requests r ON r.request_id=t.request_id
                WHERE r.priority_result_id=p.result_id AND r.case_id=c.case_id), '[]'::jsonb))
        FROM priority_results p JOIN iocs i ON i.ioc_id=p.ioc_id
        LEFT JOIN alert_cases c ON c.priority_result_id=p.result_id
        WHERE p.result_id='{identifier}'::uuid
    """))
    return _cus3_one(rows, "Detalle SQL CUS-5")


def _cus5_wait_for_decision(check, request_id: str, timeout: int):
    next_notice = time.monotonic()

    def observe():
        nonlocal next_notice
        now = time.monotonic()
        if now >= next_notice:
            print(f"Esperando decisión humana para request_id {request_id}...", flush=True)
            next_notice = now + 30
        return check()

    return cus2.wait_for(observe, timeout)


def cus5_demo(args: argparse.Namespace) -> int:
    print("CUS-5 - ORQUESTAR RESPUESTA CON APROBACION HUMANA")
    print(cus5.LABELS)
    if not args.live:
        paths = ("infra/platform/postgres/011_soar_dispatch_hardening.sql",
                 "infra/platform/postgres/012_soar_human_approval.sql",
                 "docs/demo/TV2-CUS5-LIVE-DEMO.md")
        if not all((ROOT / path).is_file() for path in paths):
            print("[FAIL] Preparacion incompleta")
            return 2
        print("[OK] PREPARACION OFFLINE | --live requiere el preflight y confirmacion del operador")
        return 0

    stage = "Preflight"
    try:
        agent_id, log_dir, cursors = _cus5_preflight(args.agent_name)
        print("Confirme CU-07/bridges aislados, token rotado y workflow local LAB revisado.")
        cus5.require(input("Escriba LAB AISLADO: ").strip() == "LAB AISLADO",
                     "Precondiciones no confirmadas. No se inyectaron eventos")
        _cus5_isolated()
        suffix = uuid.uuid4().hex[:12]
        marker = f"cus5-{suffix}"
        ip = cus2.sources(suffix)[0]

        def clock():
            return cus5.time_of(_cus2_postgres("SELECT clock_timestamp()::text").strip())

        stage = "[1/7] Alerta revisada"
        started = clock()
        print(f"run_tag ................. {marker}")
        for number in range(1, 9):
            append_synthetic_event(username=f"{marker}-e{number:02d}" if number < 8 else marker,
                                   srcip=ip, log_dir=log_dir)
            if number < 8:
                time.sleep(0.60)
        target = cus2.wait_for(lambda: _cus4_target(marker, ip, agent_id, started), args.alert_timeout)
        result_id, trace_id, ioc_id = cus4.ids(target)
        case_id = None

        def snapshot():
            for _ in range(3):
                before = _cus5_sql_detail(result_id)
                api = console_request_json(f"/api/alerts/{result_id}", method="GET", timeout=5)
                sql = _cus5_sql_detail(result_id)
                # A worker transition can occur between independent reads.
                if before == sql:
                    current = cus5.pair(api, sql)
                    cus5.identity(target, current, case_id)
                    _cus5_private_scan(current)
                    return current
            raise cus5.EvidenceError("EVIDENCIA_PARCIAL: no se obtuvo una vista API/SQL estable")

        initial = snapshot()
        cus5.fresh_alert(target, initial, started, ip)
        print(f"priority_result_id ...... {result_id}\ntrace_id ................ {trace_id}\nioc_id .................. {ioc_id}")
        print(f"  priority ............... {initial['alert']['priority_level']}")
        print(f"  score .................. {float(initial['alert']['priority_score'])}")
        review_cut = clock()
        print(f"Abra Analyst Console ({console_base_url()}) y valide manualmente el IoC {ip}; use alias y nota.")
        validated = cus2.wait_for(lambda: cus5.validation(snapshot(), review_cut), args.timeout)
        case_id = str(uuid.UUID(snapshot()["alert"]["case_id"]))
        print(f"{stage} | case_id {case_id} | action_id {validated['action_id']} | VALIDATED | PASS")

        stage = "[2/7] Solicitud humana"
        request_cut = clock()
        print("Solicite respuesta manualmente desde Analyst Console con el mismo alias y una nota.")
        pending = cus2.wait_for(lambda: cus5.pending(snapshot(), validated, request_cut, ip), args.timeout)
        request_id = pending["request_id"]
        print(f"{stage} | {request_id} | TEMP_BLOCK_IP | {ip} | TTL {pending['requested_ttl_seconds']} s | PENDING_APPROVAL | PASS")
        print(f"  requester .............. {json.dumps(pending['requested_by_alias'])}")

        captured = {topic: [] for topic in cursors}

        def collect():
            for topic, cursor in cursors.items():
                for record in _cus3_kafka_since(topic, cursor):
                    payload = record.payload
                    if payload.get("request_id") == request_id or payload.get("priority_result_id") == result_id:
                        _cus5_private_scan(payload)
                        captured[topic].append(payload)

        def watch_no_dispatch(check):
            until = time.monotonic() + args.gate_seconds
            while True:
                check(snapshot())
                collect()
                cus5.require(not any(captured.values()), "Kafka muestra despacho antes de autorizacion o despues de rechazo")
                remaining = until - time.monotonic()
                if remaining <= 0:
                    return
                time.sleep(min(1, remaining))

        stage = "[3/7] Gate previo a aprobacion"
        watch_no_dispatch(lambda detail: cus5.gate(detail, pending))
        print(f"{stage} | executions=0 dispatch=0 Kafka=0 | PASS")

        stage = "[4/7] Decision humana"
        decision_cut = clock()
        if args.reject:
            print(f"Rechace manualmente la solicitud {request_id} con alias y nota.")
        else:
            print(f"SOLICITUD PENDIENTE DE APROBACION: {request_id}")
            print("Use otro alias autodeclarado, escriba una nota y pulse Aprobar respuesta manualmente.")
        decided = _cus5_wait_for_decision(
            lambda: cus5.decision(snapshot(), pending, decision_cut, args.reject),
            request_id, args.human_timeout_seconds,
        )
        print(f"{stage} | {decided['decision']} | {json.dumps(decided['decided_by_alias'])} | nota registrada | {decided['decided_at']} | PASS")
        print(f"  estado observado ........ {decided['request_status']}")
        if args.reject:
            watch_no_dispatch(lambda detail: cus5.require(
                cus5.decision(detail, pending, decision_cut, True) == decided, "Rechazo cambio"))
            _cus5_isolated()
            print("[OK] CUS-5 REJECTION VERIFIED | executions=0 dispatch=0 controls=0 Kafka=0")
            return 0

        stage = "[5/7] SOAR Gateway / Shuffle"

        last_state = -1
        observed_states = ("APPROVED_PENDING_DISPATCH", "DISPATCHING", "DISPATCHED", "SUCCEEDED")

        def observe_execution():
            nonlocal last_state
            current = snapshot()
            request = cus5.decision(current, pending, decision_cut)
            cus5.require(request is not None and request["decision_id"] == decided["decision_id"],
                         "La decision de aprobacion cambio")
            collect()
            run = cus5.execution(current, request)
            state = observed_states.index(request["request_status"])
            cus5.require(state >= last_state, "El estado de despacho retrocedio")
            last_state = state
            return (request, run) if run else None

        request, run = cus2.wait_for(observe_execution, args.timeout)
        print(f"{stage} | execution_id {run['execution_id']} | external_id {json.dumps(run['external_execution_id'])}")
        print(f"  dispatch {request['dispatched_at']} | callback {run['completed_at']} | SUCCEEDED")
        print("Coteje en Shuffle una sola ejecucion real para estos IDs y el callback exitoso, sin copiar el payload.")
        cus5.require(input("Si comprobo la ejecucion y los clics manuales, escriba VERIFICADO: ").strip() == "VERIFICADO",
                     "EVIDENCIA_PARCIAL: falta cotejo humano en Shuffle")

        stage = "[6/7] Kafka + PostgreSQL"

        def both_events():
            collect()
            return all(captured.values())

        try:
            cus2.wait_for(both_events, args.timeout)
        except TimeoutError as exc:
            raise cus5.EvidenceError("EVIDENCIA_PARCIAL: falta soc.actions.requested o soc.actions.results") from exc
        cus5.kafka_events(captured, target, request, run)
        print(f"{stage} | actions.requested OK | actions.results OK | PostgreSQL OK | PASS")

        stage = "[7/7] Trazabilidad e idempotencia"
        final = observe_execution()
        cus5.require(final == (request, run), "El resultado terminal cambio")
        cus5.kafka_events(captured, target, request, run)
        _cus5_isolated()
        print(f"{stage} | IDs SAME | execution count 1 | duplicate dispatch NO en la ventana | PASS")
        print("[OK] CUS-5 SOAR ORCHESTRATION VERIFIED")
        return 0
    except cus5.EvidenceError as exc:
        print(f"[FAIL] {stage}: {exc}")
        return 2
    except (EOFError, OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
        # Underlying command, database and transport exceptions can carry private payloads.
        qualifier = "EVIDENCIA_PARCIAL: timeout" if isinstance(exc, TimeoutError) else type(exc).__name__
        print(f"[FAIL] {stage}: {qualifier}")
        return 2


def preflight_soar_pipeline() -> list[str]:
    problems = preflight_console_pipeline()
    state = container_state(SOAR_GATEWAY_CONTAINER)
    if state != "running":
        problems.append(f"SOAR Gateway state is {state!r}; expected 'running'.")
    elif container_health(SOAR_GATEWAY_CONTAINER) != "healthy":
        problems.append(f"SOAR Gateway health is {container_health(SOAR_GATEWAY_CONTAINER)!r}; expected 'healthy'.")
    try:
        health = soar_request_json("/api/health", timeout=4)
        if health.get("status") != "ok":
            problems.append("SOAR Gateway /api/health did not return status=ok.")
    except Exception as exc:
        problems.append(str(exc))
    return problems


def soar_test(_: argparse.Namespace) -> int:
    problems = preflight_soar_pipeline()
    if problems:
        print("[FAIL] SOAR preflight found blocking conditions:")
        for problem in problems:
            print(f"  - {problem}")
        print("Run `python soclab.py platform-up`, then inspect `python soclab.py soar-logs`.")
        return 2

    health = soar_request_json("/api/health", timeout=5)
    mode = str(health.get("execution_mode") or "UNKNOWN")
    octet = 10 + (int(uuid.uuid4().hex[:4], 16) % 240)
    test_ip = f"203.0.113.{octet}"
    marker = f"soclabsoar-{uuid.uuid4().hex[:8]}"
    path, line = append_synthetic_event(username=marker, srcip=test_ip)
    print("Generated Human-approved SOAR end-to-end test event:")
    print(line)
    print(f"Source file: {path}")
    print("Waiting for Wazuh -> RF + MBK -> Priority -> Analyst approval -> SOAR Gateway...")

    result = wait_marker_priority(marker, test_ip, timeout=140)
    if not result:
        print("[FAIL] Prioritized alert was not persisted within the timeout.")
        return 2
    priority_result_id = str(result.get("priority_result_id"))
    analyst = f"soclab-soar-{uuid.uuid4().hex[:6]}"
    payload = {
        "action_type": "REQUEST_RESPONSE",
        "analyst_alias": analyst,
        "note": "Automated SOAR smoke request; separate manual approval required.",
        "response_action": "TEMP_BLOCK_IP",
        "ttl_seconds": 120,
    }
    try:
        endpoint = f"/api/alerts/{priority_result_id}/actions"
        console_request_json(endpoint, method="POST", payload={
            "action_type": "VALIDATE", "analyst_alias": analyst, "note": payload["note"],
        })
        action = console_request_json(endpoint, method="POST", payload=payload)
    except Exception as exc:
        print(f"[FAIL] Could not create pending response request through Analyst Console: {exc}")
        return 2
    request_id = str(action.get("response_request_id") or "")
    if not request_id or action.get("status_after") != "RESPONSE_REQUESTED":
        print("[FAIL] Analyst action did not create a SOAR response request.")
        return 2

    if action.get("request_status") != "PENDING_APPROVAL":
        print("[FAIL] Requested response did not enter PENDING_APPROVAL.")
        return 2
    print("\n[OK] SOAR request is pending. Approve it manually in Analyst Console with a different alias and a note.")
    print(f"priority_result_id: {priority_result_id}")
    print(f"trace_id: {result.get('trace_id')}")
    print(f"ioc: {test_ip}")
    print(f"analyst_alias: {analyst}")
    print(f"analyst_action_id: {action.get('action_id')}")
    print(f"response_request_id: {request_id}")
    print(f"response_action: {action.get('response_action')}")
    print(f"ttl_seconds: {action.get('ttl_seconds')}")
    print(f"soar_policy_version: {action.get('soar_policy_version')}")

    deadline = time.time() + (70 if mode == "LAB_SIMULATOR" else 90)
    matched_request = None
    matched_control = None
    matched_execution = None
    while time.time() < deadline:
        try:
            detail = console_request_json(f"/api/alerts/{priority_result_id}")
        except Exception:
            time.sleep(1)
            continue
        requests = detail.get("response_requests") or []
        executions = detail.get("response_executions") or []
        controls = detail.get("temporary_controls") or []
        matched_request = next((x for x in requests if str(x.get("request_id")) == request_id), None)
        matched_execution = next((x for x in executions if str(x.get("request_id")) == request_id), None)
        matched_control = next((x for x in controls if str(x.get("request_id")) == request_id), None)
        if matched_request:
            status = str(matched_request.get("request_status"))
            if mode == "LAB_SIMULATOR" and status == "SUCCEEDED" and matched_control and matched_control.get("active") is True:
                break
            if mode == "SHUFFLE_WEBHOOK" and status == "SUCCEEDED":
                break
            if status in {"FAILED", "REJECTED", "OUTCOME_UNKNOWN"}:
                break
        time.sleep(1)

    if not matched_request:
        print("[FAIL] Response request could not be read back from the Analyst Console API.")
        return 2
    status = str(matched_request.get("request_status"))
    if status in {"FAILED", "REJECTED", "OUTCOME_UNKNOWN"}:
        print(f"[FAIL] SOAR response request ended in {status}: {matched_request.get('last_error')}")
        return 2

    if mode == "LAB_SIMULATOR":
        if status != "SUCCEEDED" or not matched_control or matched_control.get("active") is not True:
            print(f"[FAIL] LAB_SIMULATOR did not produce an active temporary control. status={status}")
            return 2
        print("\n[OK] SOAR LAB_SIMULATOR executed the approved temporary response.")
        print(f"execution_id: {matched_execution.get('execution_id') if matched_execution else None}")
        print(f"executor_mode: {matched_request.get('executor_mode')}")
        print(f"request_status: {status}")
        print(f"control_id: {matched_control.get('control_id')}")
        print(f"control_active: {str(matched_control.get('active')).lower()}")
        print(f"control_expires_at: {matched_control.get('expires_at')}")
        print("real_firewall_or_endpoint_modified: false")
        print("[OK] Same trace links priority_result -> analyst approval -> response_request -> simulated execution.")
        print("[INFO] This proves orchestration and audit behavior only; it is not a real containment action.")
    else:
        if status != "SUCCEEDED":
            print(f"[FAIL] Shuffle callback did not complete within the test window. status={status}")
            print("[INFO] The request may still complete asynchronously in Shuffle; inspect `python soclab.py soar-peek`.")
            return 2
        print("\n[OK] Human-approved response was dispatched to the configured Shuffle webhook.")
        print(f"request_status: {status}")
        print(f"external_execution_id: {matched_request.get('external_execution_id')}")
        print("[OK] Shuffle callback completed the response request.")
    return 0


def soar_expire(_: argparse.Namespace) -> int:
    try:
        result = soar_request_json("/api/v1/maintenance/expire", method="POST", payload={}, timeout=8)
    except Exception as exc:
        print(f"[FAIL] {exc}")
        return 2
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


def test_soar(_: argparse.Namespace) -> int:
    service = ROOT / "services" / "soar_gateway"
    env = os.environ.copy()
    current = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(service) + (os.pathsep + current if current else "")
    print("\n$ python -m unittest discover -s services/soar_gateway/tests -v")
    cp = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", str(service / "tests"), "-v"],
        cwd=str(ROOT), env=env, text=True,
    )
    return cp.returncode


def shuffle_compose_base() -> list[str]:
    return ["docker", "compose", "--env-file", str(SHUFFLE_RUNTIME_ENV), "-p", "soclab-shuffle"]


def shuffle_init(_: argparse.Namespace) -> int:
    if SHUFFLE_RUNTIME_ENV.exists():
        print(f"[OK] Existing Shuffle runtime env preserved: {SHUFFLE_RUNTIME_ENV}")
        return 0
    SHUFFLE.mkdir(parents=True, exist_ok=True)
    (SHUFFLE / "data" / "apps").mkdir(parents=True, exist_ok=True)
    (SHUFFLE / "data" / "files").mkdir(parents=True, exist_ok=True)
    opensearch_password = "S0cLab!" + secrets.token_hex(14)
    admin_password = "Adm1n!" + secrets.token_hex(14)
    encryption_modifier = secrets.token_urlsafe(48)
    api_key = str(uuid.uuid4())
    lines = [
        "# Generated locally by soclab.py; do not commit this file.",
        f"SHUFFLE_VERSION={SHUFFLE_VERSION}",
        "SHUFFLE_FRONTEND_PORT=3001",
        "SHUFFLE_BACKEND_PORT=5001",
        "SHUFFLE_OPENSEARCH_HOST_PORT=9201",
        f"SHUFFLE_OPENSEARCH_PASSWORD={opensearch_password}",
        f"OPENSEARCH_INITIAL_ADMIN_PASSWORD={opensearch_password}",
        f"SHUFFLE_ENCRYPTION_MODIFIER={encryption_modifier}",
        "SHUFFLE_DEFAULT_USERNAME=admin",
        f"SHUFFLE_DEFAULT_PASSWORD={admin_password}",
        f"SHUFFLE_DEFAULT_APIKEY={api_key}",
        "OUTER_HOSTNAME=host.docker.internal",
        "BACKEND_HOSTNAME=shuffle-backend",
        "HTTP_PROXY=",
        "HTTPS_PROXY=",
        "SHUFFLE_PASS_WORKER_PROXY=true",
        "SHUFFLE_PASS_APP_PROXY=false",
        "",
    ]
    SHUFFLE_RUNTIME_ENV.write_text("\n".join(lines), encoding="utf-8")
    print(f"[OK] Generated Shuffle lab secrets: {SHUFFLE_RUNTIME_ENV}")
    print("[INFO] Shuffle default username: admin")
    print(f"[INFO] Shuffle generated lab password: {admin_password}")
    print("[WARN] Store these credentials securely; they are for the local lab only.")
    return 0


def shuffle_up(_: argparse.Namespace) -> int:
    if not SHUFFLE_RUNTIME_ENV.exists():
        shuffle_init(argparse.Namespace())
    print("[WARN] Shuffle on-prem is resource intensive. Official guidance recommends at least 8 GB RAM and >100 GB SSD for the full stack.")
    run(shuffle_compose_base() + ["up", "-d"], cwd=SHUFFLE)
    print("[INFO] Shuffle is starting. Open http://127.0.0.1:3001 when the frontend/backend are ready.")
    print("[INFO] Create a Webhook-triggered workflow, then configure SHUFFLE_WEBHOOK_URL and SOAR_EXECUTION_MODE=SHUFFLE_WEBHOOK in infra/platform/pin.env.")
    return 0


def shuffle_status(_: argparse.Namespace) -> int:
    if not SHUFFLE_RUNTIME_ENV.exists():
        print("Shuffle runtime env not found. Run `python soclab.py shuffle-init` first.")
        return 1
    run(shuffle_compose_base() + ["ps"], cwd=SHUFFLE, check=False)
    return 0


def shuffle_open(_: argparse.Namespace) -> int:
    url = "http://127.0.0.1:3001"
    print(f"Shuffle SOAR: {url}")
    try:
        webbrowser.open(url, new=2)
    except Exception:
        pass
    return 0


def shuffle_down(_: argparse.Namespace) -> int:
    if not SHUFFLE_RUNTIME_ENV.exists():
        print("Shuffle runtime env not found; nothing managed from this folder.")
        return 0
    run(shuffle_compose_base() + ["down"], cwd=SHUFFLE, check=False)
    return 0


def normalizer_logs(args: argparse.Namespace) -> int:
    run(["docker", "logs", "--tail", str(args.tail), NORMALIZER_CONTAINER], check=False)
    return 0


def postgres_logs(args: argparse.Namespace) -> int:
    run(["docker", "logs", "--tail", str(args.tail), POSTGRES_CONTAINER], check=False)
    return 0


def preflight_ioc_pipeline() -> list[str]:
    problems = preflight_pipeline()
    if container_state(POSTGRES_CONTAINER) != "running":
        problems.append(f"PostgreSQL state is {container_state(POSTGRES_CONTAINER)!r}; expected 'running'.")
    elif container_health(POSTGRES_CONTAINER) not in {"healthy", "running"}:
        problems.append(f"PostgreSQL health is {container_health(POSTGRES_CONTAINER)!r}.")
    if container_state(NORMALIZER_CONTAINER) != "running":
        problems.append(f"Normalizer state is {container_state(NORMALIZER_CONTAINER)!r}; expected 'running'.")
    elif not wait_container_stable(NORMALIZER_CONTAINER, seconds=3):
        problems.append("Normalizer is restarting or unstable.")
    return problems


def find_marker_ioc(marker: str, normalized_value: str) -> dict[str, object] | None:
    # marker is generated internally as [a-z0-9-], so interpolation is safe here.
    sql = f"""
    SELECT json_build_object(
        'trace_id', e.trace_id::text,
        'wazuh_event_id', e.wazuh_event_id,
        'ioc_id', i.ioc_id::text,
        'ioc_type', i.ioc_type,
        'normalized_value', i.normalized_value,
        'status', i.status,
        'first_seen', i.first_seen,
        'last_seen', i.last_seen,
        'valid_until', i.valid_until,
        'observation_count', (SELECT count(*) FROM ioc_observations x WHERE x.ioc_id=i.ioc_id)
    )::text
      FROM soc_events e
      JOIN ioc_observations o ON o.event_pk=e.event_pk
      JOIN iocs i ON i.ioc_id=o.ioc_id
     WHERE e.full_log LIKE '%{marker}%' AND i.normalized_value='{normalized_value}'
     ORDER BY e.created_at DESC
     LIMIT 1;
    """
    raw = db_scalar(sql)
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


def wait_marker_ioc(marker: str, normalized_value: str, timeout: int = 75) -> dict[str, object] | None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            result = find_marker_ioc(marker, normalized_value)
        except RuntimeError:
            result = None
        if result:
            return result
        time.sleep(2)
    return None


def ioc_test(_: argparse.Namespace) -> int:
    problems = preflight_ioc_pipeline()
    if problems:
        print("[FAIL] IoC pipeline preflight found blocking conditions:")
        for problem in problems:
            print(f"  - {problem}")
        print("Run `python soclab.py platform-up`, then inspect status/logs.")
        return 2

    test_ip = "203.0.113.10"
    before_raw = db_scalar(f"SELECT COALESCE((SELECT observation_count FROM v_ioc_summary WHERE ioc_type='ipv4' AND normalized_value='{test_ip}'),0);")
    before = int(before_raw or "0")
    print(f"Existing observations for {test_ip}: {before}")

    results: list[dict[str, object]] = []
    for idx in (1, 2):
        marker = f"soclabioc-{idx}-{uuid.uuid4().hex[:8]}"
        path, line = append_synthetic_event(username=marker, srcip=test_ip)
        print(f"\nGenerated IoC test event #{idx}:")
        print(line)
        print(f"Source file: {path}")
        print("Waiting for Wazuh -> Kafka -> normalizer -> PostgreSQL...")
        result = wait_marker_ioc(marker, test_ip, timeout=75)
        if not result:
            print(f"[FAIL] Event #{idx} was not persisted as a normalized IoC within the timeout.")
            print("Inspect `python soclab.py normalizer-logs` and `python soclab.py bridge-logs`.")
            return 2
        results.append(result)
        print(f"[OK] Event #{idx} persisted. trace_id={result.get('trace_id')}")

    after = int(db_scalar(f"SELECT COALESCE((SELECT observation_count FROM v_ioc_summary WHERE ioc_type='ipv4' AND normalized_value='{test_ip}'),0);") or "0")
    ioc_rows = int(db_scalar(f"SELECT count(*) FROM iocs WHERE ioc_type='ipv4' AND normalized_value='{test_ip}';") or "0")

    print("\n--- Idempotency result ---")
    print(f"IoC rows for {test_ip}: {ioc_rows}")
    print(f"Observations before: {before}")
    print(f"Observations after:  {after}")
    print(f"Observations added:  {after - before}")

    if ioc_rows != 1 or after < before + 2:
        print("[FAIL] Expected one IoC row and at least two new observations.")
        return 2

    last = results[-1]
    print("\n[OK] End-to-end IoC persistence verified.")
    print(f"trace_id: {last.get('trace_id')}")
    print(f"wazuh event_id: {last.get('wazuh_event_id')}")
    print(f"ioc_id: {last.get('ioc_id')}")
    print(f"ioc_type: {last.get('ioc_type')}")
    print(f"normalized_value: {last.get('normalized_value')}")
    print(f"status: {last.get('status')}")
    print(f"valid_until: {last.get('valid_until')}")
    print(f"topic: {NORMALIZED_TOPIC}")
    print(f"database: PostgreSQL / {POSTGRES_DB}")
    return 0


def ioc_expire(_: argparse.Namespace) -> int:
    if container_state(POSTGRES_CONTAINER) != "running":
        print("PostgreSQL is not running.")
        return 1
    sql = "UPDATE iocs SET status='EXPIRED', updated_at=NOW() WHERE status IN ('ACTIVE','WATCH') AND valid_until <= NOW(); SELECT count(*) FROM iocs WHERE status='EXPIRED';"
    cp = db_exec(sql, check=False)
    print(cp.stdout.strip())
    return cp.returncode


def test_normalizer(_: argparse.Namespace) -> int:
    service = ROOT / "services" / "normalizer"
    env = os.environ.copy()
    current = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(service) + (os.pathsep + current if current else "")
    print("\n$ python -m unittest discover -s services/normalizer/tests -v")
    cp = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", str(service / "tests"), "-v"],
        cwd=str(ROOT),
        env=env,
        text=True,
    )
    return cp.returncode

def resume(_: argparse.Namespace) -> int:
    resumed = 0
    for project, title in (
        (WAZUH_PROJECT, "Wazuh central"),
        (AGENT_PROJECT, "Wazuh lab agent"),
        (PLATFORM_PROJECT, "SOC platform"),
    ):
        resumed += unpause_project(project, title)
    if resumed:
        print(f"[OK] Resumed {resumed} container(s).")
    return 0


def status(_: argparse.Namespace) -> int:
    print_project_status(WAZUH_PROJECT, "Wazuh central")
    print_project_status(AGENT_PROJECT, "Wazuh lab agent")
    print_project_status(PLATFORM_PROJECT, "SOC platform")
    paused_wazuh = project_paused_containers(WAZUH_PROJECT) + project_paused_containers(AGENT_PROJECT)
    paused_platform = project_paused_containers(PLATFORM_PROJECT)
    if paused_wazuh:
        print("\n[WARN] Paused Wazuh containers detected. Run `python soclab.py resume` before end-to-end tests.")
    if paused_platform:
        print(f"[WARN] Paused platform containers detected: {', '.join(paused_platform)}. `kafka-up` 0.2.3 will unpause them automatically, or run `python soclab.py resume`.")
    if container_state(BRIDGE_CONTAINER) not in {"running", "missing"}:
        print("[WARN] Ingest bridge is not stable. Run `python soclab.py bridge-logs`.")
    if container_state(POSTGRES_CONTAINER) not in {"running", "missing"}:
        print("[WARN] PostgreSQL is not stable. Run `python soclab.py postgres-logs`.")
    if container_state(NORMALIZER_CONTAINER) not in {"running", "missing"}:
        print("[WARN] Normalizer is not stable. Run `python soclab.py normalizer-logs`.")
    if container_state(ML_SCORER_CONTAINER) not in {"running", "missing"}:
        print("[WARN] ML scorer is not stable. Run `python soclab.py ml-logs`.")
    if container_state(MBK_CLUSTERER_CONTAINER) not in {"running", "missing"}:
        print("[WARN] MBK clusterer is not stable. Run `python soclab.py cluster-logs`.")
    if container_state(PRIORITY_ENGINE_CONTAINER) not in {"running", "missing"}:
        print("[WARN] Priority engine is not stable. Run `python soclab.py priority-logs`.")
    if container_state(ANALYST_CONSOLE_CONTAINER) not in {"running", "missing"}:
        print("[WARN] Analyst Console is not stable. Run `python soclab.py console-logs`.")
    if container_state(SOAR_GATEWAY_CONTAINER) not in {"running", "missing"}:
        print("[WARN] SOAR Gateway is not stable. Run `python soclab.py soar-logs`.")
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
        run(platform_compose_base() + ["--profile", "data", "--profile", "ml", "--profile", "cluster", "--profile", "priority", "--profile", "console", "--profile", "soar", "down", "-v", "--remove-orphans"], cwd=PLATFORM, check=False)
        PLATFORM_RUNTIME_ENV.unlink(missing_ok=True)
    if AGENT.exists():
        run(["docker", "compose", "-p", AGENT_PROJECT, "down", "-v"], cwd=AGENT, check=False)
    if SINGLE.exists():
        run(["docker", "compose", "-p", WAZUH_PROJECT, "down", "-v"], cwd=SINGLE, check=False)
    if VENDOR.exists():
        shutil.rmtree(VENDOR)
    if SYNTHETIC_LOG.exists():
        SYNTHETIC_LOG.unlink()
    print("[OK] Local MVP 0.9 runtime state reset. External Wazuh volumes are not removed by the platform stack.")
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



def _sql_text(value: object) -> str:
    if value is None:
        return "NULL"
    return "'" + str(value).replace("'", "''") + "'"


def metrics_peek(args: argparse.Namespace) -> int:
    if container_state(POSTGRES_CONTAINER) != "running":
        print("PostgreSQL is not running. Run `python soclab.py platform-up` first.")
        return 1
    limit = max(1, min(int(args.limit), 200))
    sql = f"""
    SELECT trace_id, priority_level, COALESCE(request_status,''),
           COALESCE(mttd_lab_ms::text,''), COALESCE(analyst_decision_ms::text,''),
           COALESCE(mttr_lab_ms::text,''), COALESCE(event_to_response_ms::text,''),
           COALESCE(rf_inference_latency_ms::text,''), COALESCE(mbk_inference_latency_ms::text,''),
           COALESCE(priority_calculation_latency_ms::text,'')
      FROM v_trace_metrics
     WHERE priority_result_id IS NOT NULL
     ORDER BY prioritized_at DESC
     LIMIT {limit};
    """
    cp = db_exec(sql, check=False)
    if cp.returncode != 0:
        print(cp.stdout)
        return cp.returncode
    print("trace_id|priority|response_status|mttd_lab_ms|analyst_decision_ms|mttr_lab_ms|e2e_ms|rf_infer_ms|mbk_infer_ms|priority_calc_ms")
    print(cp.stdout.strip() or "(no instrumented traces yet)")
    return 0


def _latest_experiment_run_id() -> str:
    return db_scalar("SELECT run_id::text FROM experiment_runs ORDER BY started_at DESC LIMIT 1;").strip()


def experiment_summary(args: argparse.Namespace) -> int:
    if container_state(POSTGRES_CONTAINER) != "running":
        print("PostgreSQL is not running. Run `python soclab.py platform-up` first.")
        return 1
    run_id = str(getattr(args, "run_id", "") or "").strip() or _latest_experiment_run_id()
    if not run_id:
        print("No experiment runs exist yet. Run `python soclab.py experiment-run --events 5`.")
        return 1
    sql = f"""
    WITH x AS (
      SELECT * FROM v_experiment_metrics WHERE run_id={_sql_text(run_id)}::uuid
    )
    SELECT
      COUNT(*)::text,
      COUNT(*) FILTER (WHERE experiment_outcome='SUCCEEDED')::text,
      COUNT(*) FILTER (WHERE experiment_outcome<>'SUCCEEDED')::text,
      COALESCE(ROUND((percentile_cont(0.50) WITHIN GROUP (ORDER BY mttd_lab_ms))::numeric,3)::text,''),
      COALESCE(ROUND((percentile_cont(0.95) WITHIN GROUP (ORDER BY mttd_lab_ms))::numeric,3)::text,''),
      COALESCE(ROUND((percentile_cont(0.99) WITHIN GROUP (ORDER BY mttd_lab_ms))::numeric,3)::text,''),
      COALESCE(ROUND((percentile_cont(0.50) WITHIN GROUP (ORDER BY mttr_lab_ms))::numeric,3)::text,''),
      COALESCE(ROUND((percentile_cont(0.95) WITHIN GROUP (ORDER BY mttr_lab_ms))::numeric,3)::text,''),
      COALESCE(ROUND((percentile_cont(0.99) WITHIN GROUP (ORDER BY mttr_lab_ms))::numeric,3)::text,''),
      COALESCE(ROUND((percentile_cont(0.95) WITHIN GROUP (ORDER BY event_to_response_ms))::numeric,3)::text,''),
      COALESCE(ROUND(AVG(rf_inference_latency_ms)::numeric,3)::text,''),
      COALESCE(ROUND(AVG(mbk_inference_latency_ms)::numeric,3)::text,''),
      COALESCE(ROUND(AVG(priority_calculation_latency_ms)::numeric,3)::text,'')
    FROM x;
    """
    cp = db_exec(sql, check=False)
    if cp.returncode != 0 or not cp.stdout.strip():
        print(cp.stdout)
        return cp.returncode or 1
    vals = cp.stdout.strip().split("|")
    keys = ["events", "succeeded", "failed", "mttd_p50_ms", "mttd_p95_ms", "mttd_p99_ms",
            "mttr_p50_ms", "mttr_p95_ms", "mttr_p99_ms", "e2e_p95_ms",
            "rf_inference_avg_ms", "mbk_inference_avg_ms", "priority_calc_avg_ms"]
    data = dict(zip(keys, vals))
    run_meta = db_exec(f"SELECT run_label, scenario, measurement_scope, COALESCE(execution_mode,''), started_at AT TIME ZONE 'UTC', completed_at AT TIME ZONE 'UTC' FROM experiment_runs WHERE run_id={_sql_text(run_id)}::uuid;", check=False).stdout.strip().split("|")
    print(f"Experiment run: {run_id}")
    if len(run_meta) >= 6:
        print(f"label: {run_meta[0]}")
        print(f"scenario: {run_meta[1]}")
        print(f"measurement_scope: {run_meta[2]}")
        print(f"execution_mode: {run_meta[3]}")
        print(f"started_at_utc: {run_meta[4]}")
        print(f"completed_at_utc: {run_meta[5]}")
    print("\n--- Experimental timing summary ---")
    for key in keys:
        print(f"{key}: {data.get(key,'')}")
    print("\n[CAUTION] MTTD_lab = event observed -> prioritized alert.")
    print("[CAUTION] MTTR_lab = prioritized alert -> response completion under the laboratory scenario.")
    print("[CAUTION] Automated REQUEST_RESPONSE smoke tests do NOT measure real human analyst decision time.")
    return 0


def experiment_run(args: argparse.Namespace) -> int:
    problems = preflight_soar_pipeline()
    if problems:
        print("[FAIL] Experiment preflight found blocking conditions:")
        for problem in problems:
            print(f"  - {problem}")
        return 2
    events = max(1, min(int(args.events), 100))
    interval = max(0.0, min(float(args.interval), 30.0))
    run_id = str(uuid.uuid4())
    run_label = str(args.label or f"exp-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}")
    mode = str(soar_request_json("/api/health", timeout=5).get("execution_mode") or "UNKNOWN")
    meta = {"cli_version": "0.9.0", "automated_hitl_contract": True, "scientific_model_validation": False}
    db_exec(f"INSERT INTO experiment_runs(run_id,run_label,execution_mode,requested_events,metadata) VALUES ({_sql_text(run_id)}::uuid,{_sql_text(run_label)},{_sql_text(mode)},{events},{_sql_text(json.dumps(meta))}::jsonb);", check=False)
    succeeded = 0
    failed = 0
    print(f"Experiment run_id: {run_id}")
    print(f"events: {events}; execution_mode: {mode}; interval_s: {interval}")
    for i in range(1, events + 1):
        print(f"\n===== experiment event {i}/{events} =====")
        cp = subprocess.run([sys.executable, str(ROOT / "soclab.py"), "soar-test"], cwd=str(ROOT), text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        print(cp.stdout.rstrip())
        m = re.search(r"^trace_id:\s*([0-9a-fA-F-]{36})\s*$", cp.stdout, flags=re.MULTILINE)
        trace_id = m.group(1) if m else None
        outcome = "SUCCEEDED" if cp.returncode == 0 else "FAILED"
        error = "" if cp.returncode == 0 else cp.stdout[-1200:]
        if outcome == "SUCCEEDED":
            succeeded += 1
        else:
            failed += 1
        trace_sql = f"{_sql_text(trace_id)}::uuid" if trace_id else "NULL"
        db_exec(f"INSERT INTO experiment_members(run_id,ordinal,trace_id,outcome,error_text) VALUES ({_sql_text(run_id)}::uuid,{i},{trace_sql},{_sql_text(outcome)},{_sql_text(error)}) ON CONFLICT (run_id,ordinal) DO UPDATE SET trace_id=EXCLUDED.trace_id,outcome=EXCLUDED.outcome,error_text=EXCLUDED.error_text,recorded_at=NOW();", check=False)
        if interval and i < events:
            time.sleep(interval)
    db_exec(f"UPDATE experiment_runs SET completed_events={succeeded}, failed_events={failed}, completed_at=NOW() WHERE run_id={_sql_text(run_id)}::uuid;", check=False)
    print(f"\n[OK] Experiment completed. succeeded={succeeded} failed={failed} run_id={run_id}")
    return experiment_summary(argparse.Namespace(run_id=run_id))


def metrics_export(args: argparse.Namespace) -> int:
    run_id = str(getattr(args, "run_id", "") or "").strip() or _latest_experiment_run_id()
    if not run_id:
        print("No experiment run to export.")
        return 1
    out = Path(args.out).resolve()
    sql = f"""
    SELECT ordinal, experiment_outcome, COALESCE(trace_id::text,''), COALESCE(wazuh_event_id,''),
           COALESCE(priority_level,''), COALESCE(request_status,''), COALESCE(executor_mode,''),
           COALESCE(mttd_lab_ms::text,''), COALESCE(analyst_decision_ms::text,''),
           COALESCE(soar_dispatch_ms::text,''), COALESCE(soar_completion_ms::text,''),
           COALESCE(mttr_lab_ms::text,''), COALESCE(event_to_response_ms::text,''),
           COALESCE(rf_inference_latency_ms::text,''), COALESCE(mbk_inference_latency_ms::text,''),
           COALESCE(priority_calculation_latency_ms::text,'')
      FROM v_experiment_metrics WHERE run_id={_sql_text(run_id)}::uuid ORDER BY ordinal;
    """
    cp = db_exec(sql, check=False)
    if cp.returncode != 0:
        print(cp.stdout)
        return cp.returncode
    headers = ["ordinal","experiment_outcome","trace_id","wazuh_event_id","priority_level","request_status","executor_mode",
               "mttd_lab_ms","analyst_decision_ms","soar_dispatch_ms","soar_completion_ms","mttr_lab_ms","event_to_response_ms",
               "rf_inference_latency_ms","mbk_inference_latency_ms","priority_calculation_latency_ms"]
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(headers)
        for line in cp.stdout.splitlines():
            if line.strip():
                w.writerow(line.split("|"))
    print(f"[OK] Exported experiment metrics: {out}")
    return 0


def dataset_curate_cmd(args: argparse.Namespace) -> int:
    tool = ROOT / "tools" / "dataset_curator.py"
    output_dir = Path(args.output_dir).resolve()
    cmd = [sys.executable, str(tool), "--excel", str(Path(args.excel).resolve()), "--csv", str(Path(args.csv).resolve()), "--output-dir", str(output_dir)]
    if args.as_of:
        cmd += ["--as-of", args.as_of]
    return subprocess.run(cmd, cwd=str(ROOT), text=True).returncode


def dataset_metadata(args: argparse.Namespace) -> int:
    path = Path(args.path).resolve()
    if not path.exists():
        print(f"Metadata file not found: {path}")
        return 1
    print(path.read_text(encoding="utf-8"))
    return 0


def test_research(_: argparse.Namespace) -> int:
    print("\n$ python -m unittest discover -s tools/tests -v")
    cp = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", str(ROOT / "tools" / "tests"), "-v"], cwd=str(ROOT), text=True)
    return cp.returncode

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="SOC Lab incremental sandbox — MVP 0.9.1-hotfix1")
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

    sub.add_parser("kafka-up", help="Start/repair Kafka + Wazuh ingest bridge only").set_defaults(func=kafka_up)
    sub.add_parser("platform-up", help="Start cumulative MVP 0.9.1: TV2 demo + analytics + HITL + SOAR + metrics").set_defaults(func=platform_up)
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
    sub.add_parser("ioc-test", help="Prove two events become one persisted IoC with two observations").set_defaults(func=ioc_test)
    sub.add_parser("ioc-expire", help="Apply the local valid_until lifecycle rule now").set_defaults(func=ioc_expire)
    sub.add_parser("ml-test", help="Generate an event and prove end-to-end Random Forest scoring").set_defaults(func=ml_test)
    mlp = sub.add_parser("ml-peek", help="Show recent persisted Random Forest scoring results")
    mlp.add_argument("--limit", type=int, default=10)
    mlp.set_defaults(func=ml_peek)
    mll = sub.add_parser("ml-logs", help="Show Random Forest scorer logs")
    mll.add_argument("--tail", type=int, default=140)
    mll.set_defaults(func=ml_logs)
    sub.add_parser("model-info", help="Show metadata for the engineering seed Random Forest model").set_defaults(func=model_info)
    sub.add_parser("cluster-test", help="Generate an event and prove end-to-end Mini-Batch K-Means clustering").set_defaults(func=cluster_test)
    cp = sub.add_parser("cluster-peek", help="Show recent MBK clustering results with matching RF signal")
    cp.add_argument("--limit", type=int, default=10)
    cp.set_defaults(func=cluster_peek)
    cl = sub.add_parser("cluster-logs", help="Show Mini-Batch K-Means clusterer logs")
    cl.add_argument("--tail", type=int, default=160)
    cl.set_defaults(func=cluster_logs)
    sub.add_parser("cluster-model-info", help="Show metadata for the engineering seed Mini-Batch K-Means model").set_defaults(func=cluster_model_info)
    sub.add_parser("priority-test", help="Generate an event and prove explainable hybrid prioritization end to end").set_defaults(func=priority_test)
    pp = sub.add_parser("priority-peek", help="Show recent hybrid priority decisions and input signals")
    pp.add_argument("--limit", type=int, default=10)
    pp.set_defaults(func=priority_peek)
    plog = sub.add_parser("priority-logs", help="Show hybrid priority engine logs")
    plog.add_argument("--tail", type=int, default=180)
    plog.set_defaults(func=priority_logs)
    sub.add_parser("priority-policy-info", help="Show the active explainable priority policy").set_defaults(func=priority_policy_info)
    sub.add_parser("console-test", help="Prove prioritized alert retrieval plus audited Human-in-the-Loop decision persistence").set_defaults(func=console_test)
    sub.add_parser("console-open", help="Open the localhost SOC Analyst Console in the default browser").set_defaults(func=console_open)
    clog = sub.add_parser("console-logs", help="Show SOC Analyst Console logs")
    clog.add_argument("--tail", type=int, default=160)
    clog.set_defaults(func=console_logs)
    aa = sub.add_parser("analyst-actions", help="Show recent persisted Human-in-the-Loop audit actions")
    aa.add_argument("--limit", type=int, default=20)
    aa.set_defaults(func=analyst_actions)
    sub.add_parser("soar-test", help="Prove human approval -> SOAR request -> safe execution end to end").set_defaults(func=soar_test)
    sp = sub.add_parser("soar-peek", help="Show recent approved response requests and execution state")
    sp.add_argument("--limit", type=int, default=20)
    sp.set_defaults(func=soar_peek)
    sl = sub.add_parser("soar-logs", help="Show SOAR Gateway logs")
    sl.add_argument("--tail", type=int, default=180)
    sl.set_defaults(func=soar_logs)
    sub.add_parser("soar-health", help="Show SOAR Gateway mode and health").set_defaults(func=soar_health)
    sub.add_parser("soar-expire", help="Run temporary-control expiry maintenance now").set_defaults(func=soar_expire)
    sub.add_parser("shuffle-init", help="Generate local secrets/config for optional Shuffle 2.2.1 stack").set_defaults(func=shuffle_init)
    sub.add_parser("shuffle-up", help="Start optional local Shuffle SOAR stack (resource intensive)").set_defaults(func=shuffle_up)
    sub.add_parser("shuffle-status", help="Show optional Shuffle stack status").set_defaults(func=shuffle_status)
    sub.add_parser("shuffle-open", help="Open optional local Shuffle UI").set_defaults(func=shuffle_open)
    sub.add_parser("shuffle-down", help="Stop optional local Shuffle stack without deleting data").set_defaults(func=shuffle_down)

    dp = sub.add_parser("db-peek", help="Show the most recently observed normalized IoCs")
    dp.add_argument("--limit", type=int, default=10)
    dp.set_defaults(func=db_peek)
    sub.add_parser("db-counts", help="Show event/IoC/observation row counts").set_defaults(func=db_counts)

    nl = sub.add_parser("normalizer-logs", help="Show IoC normalizer logs")
    nl.add_argument("--tail", type=int, default=120)
    nl.set_defaults(func=normalizer_logs)
    pl = sub.add_parser("postgres-logs", help="Show PostgreSQL logs")
    pl.add_argument("--tail", type=int, default=120)
    pl.set_defaults(func=postgres_logs)

    sub.add_parser("kafka-down", help="Stop the SOC platform while preserving volumes").set_defaults(func=kafka_down)
    sub.add_parser("test-bridge", help="Run local envelope unit tests").set_defaults(func=test_bridge)
    sub.add_parser("test-normalizer", help="Run local IoC normalization unit tests").set_defaults(func=test_normalizer)
    sub.add_parser("test-ml", help="Run local ML feature extraction unit tests").set_defaults(func=test_ml)
    sub.add_parser("test-cluster", help="Run local MBK math/schema regression tests").set_defaults(func=test_cluster)
    sub.add_parser("test-priority", help="Run local explainable priority-policy regression tests").set_defaults(func=test_priority)
    sub.add_parser("test-console", help="Run local Human-in-the-Loop workflow regression tests").set_defaults(func=test_console)
    sub.add_parser("test-soar", help="Run local SOAR request/policy regression tests").set_defaults(func=test_soar)
    sub.add_parser("feature-check", help="Print the hardened feature semantics for representative IoCs").set_defaults(func=feature_check)
    dburst = sub.add_parser("demo-burst", help="Generate a controlled multi-source SSH-failure burst for the TV2 live monitor")
    dburst.add_argument("--attackers", type=int, default=5)
    dburst.add_argument("--events-per-attacker", type=int, default=2)
    dburst.add_argument("--interval", type=float, default=0.25)
    dburst.set_defaults(func=demo_burst)

    cwatch = sub.add_parser("cus1-watch", help="Wait for a previously generated TV2 burst to be normalized and persisted")
    cwatch.add_argument("--run-tag", required=True)
    cwatch.add_argument("--expected", type=int, required=True)
    cwatch.add_argument("--timeout", type=int, default=90)
    cwatch.set_defaults(func=cus1_watch)

    cdemo = sub.add_parser("cus1-demo", help="Run and verify the complete TV2 CUS-1 multi-source live demonstration")
    cdemo.add_argument("--attackers", type=int, default=4)
    cdemo.add_argument("--events-per-attacker", type=int, default=2)
    cdemo.add_argument("--interval", type=float, default=0.60)
    cdemo.add_argument("--timeout", type=int, default=90)
    cdemo.set_defaults(func=cus1_demo)

    c2demo = sub.add_parser("cus2-demo", help="Verify native Wazuh SSH correlation (laboratory)")
    c2demo.add_argument("--agent-name", help="Registered agent name when it differs from its container hostname")
    c2demo.add_argument("--timeout", type=int, default=90, choices=range(1, 301), metavar="1..300",
                        help="Seconds to wait for evidence per stage, before the fixed negative observation window")
    c2demo.set_defaults(func=cus2_demo)

    c3demo = sub.add_parser("cus3-demo", help="Verify the RF, MBK and priority pipeline (laboratory)")
    c3demo.add_argument("--agent-name", help="Registered Wazuh agent name")
    c3demo.add_argument("--timeout", type=int, default=90, choices=range(1, 301), metavar="1..300",
                        help="Seconds to wait for evidence per stage")
    c3demo.add_argument("--show-features", action="store_true", help="Show all 28 feature pairs")
    c3demo.set_defaults(func=cus3_demo)

    c4demo = sub.add_parser("cus4-demo", help="Observe manual analyst review of a new alert with minimum priority HIGH")
    c4demo.add_argument("--agent-name", help="Registered Wazuh agent name")
    c4demo.add_argument("--alert-timeout", type=int, default=90, choices=range(1, 301), metavar="1..300")
    c4demo.add_argument("--timeout", type=int, default=300, choices=range(1, 1801), metavar="1..1800",
                        help="Seconds to wait for the analyst decision")
    c4demo.add_argument("--false-positive", action="store_true", help="Optional manual false-positive scenario")
    c4demo.set_defaults(func=cus4_demo)

    c5demo = sub.add_parser("cus5-demo", help="Prepare or observe a manual lab SOAR run")
    c5demo.add_argument("--live", action="store_true", help="Require live lab preflight before injecting an event")
    c5demo.add_argument("--reject", action="store_true", help="Observe manual rejection instead of approval")
    c5demo.add_argument("--agent-name", help="Registered Wazuh agent name")
    c5demo.add_argument("--alert-timeout", type=int, default=90, choices=range(1, 301), metavar="1..300")
    c5demo.add_argument("--timeout", type=int, default=300, choices=range(1, 1801), metavar="1..1800",
                        help="Timeout for other phases, in seconds")
    c5demo.add_argument("--human-timeout-seconds", type=int, default=600, choices=range(60, 1801),
                        metavar="60..1800", help="Time to wait for manual approval or rejection (default: 600)")
    c5demo.add_argument("--gate-seconds", type=int, default=8, choices=range(3, 31), metavar="3..30")
    c5demo.set_defaults(func=cus5_demo)

    tshow = sub.add_parser("trace-show", help="Show Wazuh -> IoC -> PostgreSQL traceability for one trace_id")
    tshow.add_argument("trace_id")
    tshow.set_defaults(func=trace_show)

    sub.add_parser("test-tv2-demo", help="Run TV2/CUS-1 demo helper regression tests").set_defaults(func=test_tv2_demo)
    sub.add_parser("metrics-peek", help="Show recent per-trace laboratory timing metrics").set_defaults(func=metrics_peek)
    mp = sub.choices["metrics-peek"]
    mp.add_argument("--limit", type=int, default=20)

    er = sub.add_parser("experiment-run", help="Run repeated end-to-end SOAR laboratory scenarios and persist timing membership")
    er.add_argument("--events", type=int, default=5)
    er.add_argument("--interval", type=float, default=0.5)
    er.add_argument("--label", default="")
    er.set_defaults(func=experiment_run)

    es = sub.add_parser("experiment-summary", help="Calculate p50/p95/p99 for the latest or selected experiment run")
    es.add_argument("--run-id", default="")
    es.set_defaults(func=experiment_summary)

    me = sub.add_parser("metrics-export", help="Export the latest or selected experiment run to CSV")
    me.add_argument("--run-id", default="")
    me.add_argument("--out", default="data/research/generated/experiment_metrics.csv")
    me.set_defaults(func=metrics_export)

    dc = sub.add_parser("dataset-curate", help="Curate historical IoC XLSX/CSV into candidate, quarantine and conflict sets")
    dc.add_argument("--excel", required=True)
    dc.add_argument("--csv", required=True)
    dc.add_argument("--output-dir", default="data/research/generated")
    dc.add_argument("--as-of", default="")
    dc.set_defaults(func=dataset_curate_cmd)

    dm = sub.add_parser("dataset-metadata", help="Print research dataset curation metadata JSON")
    dm.add_argument("--path", default="data/research/generated/dataset_metadata_v1.json")
    dm.set_defaults(func=dataset_metadata)

    sub.add_parser("test-research", help="Run dataset-curation regression tests").set_defaults(func=test_research)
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
