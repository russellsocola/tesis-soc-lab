#!/usr/bin/env python3
"""SOC Lab bootstrap CLI — MVP 0.1.

Standard-library-only helper for a reproducible Wazuh laboratory baseline.
It deliberately does not bundle Wazuh source/configuration; the official repository
is cloned at a pinned tag.
"""
from __future__ import annotations

import argparse
import datetime as dt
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
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PIN_FILE = ROOT / "infra" / "wazuh" / "pin.env"
VENDOR = ROOT / "vendor" / "wazuh-docker"
SINGLE = VENDOR / "single-node"
AGENT = VENDOR / "wazuh-agent"
LAB_LOG_DIR = ROOT / "lab" / "logs"
SYNTHETIC_LOG = LAB_LOG_DIR / "synthetic.log"


def load_pin() -> dict[str, str]:
    data: dict[str, str] = {}
    for raw in PIN_FILE.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        data[k.strip()] = v.strip()
    return data


PIN = load_pin()
REPO = PIN["WAZUH_DOCKER_REPO"]
VERSION = PIN["WAZUH_VERSION"]
WAZUH_PROJECT = PIN.get("WAZUH_COMPOSE_PROJECT", "soclab-wazuh")
AGENT_PROJECT = PIN.get("WAZUH_AGENT_PROJECT", "soclab-agent")


def run(cmd: list[str], cwd: Path | None = None, check: bool = True) -> subprocess.CompletedProcess:
    pretty = " ".join(cmd)
    print(f"\n$ {pretty}")
    return subprocess.run(cmd, cwd=str(cwd) if cwd else None, check=check, text=True)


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


def doctor(_: argparse.Namespace) -> int:
    print("SOC Lab doctor — MVP 0.1")
    print(f"OS: {platform.platform()}")
    print(f"Python: {sys.version.split()[0]}")
    print(f"Pinned Wazuh: {VERSION}")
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
            run(["docker", "info"], check=True)
            print("[OK] Docker daemon reachable")
        except Exception:
            print("[FAIL] Docker daemon is not reachable. Start Docker Engine/Desktop.")
            failures += 1

    required_ports = [443, 1514, 1515, 55000, 9200]
    busy = [p for p in required_ports if not port_free(p)]
    if busy:
        print(f"[WARN] Ports already in use: {busy}. This is expected if Wazuh is already running.")
    else:
        print("[OK] Wazuh TCP ports appear free")

    free_gb = shutil.disk_usage(ROOT).free / (1024 ** 3)
    print(f"[{'OK' if free_gb >= 50 else 'WARN'}] Free disk: {free_gb:.1f} GB (Wazuh recommends >= 50 GB)")

    if platform.system() == "Linux" and have("sysctl"):
        try:
            value = capture(["sysctl", "-n", "vm.max_map_count"])
            ivalue = int(value)
            print(f"[{'OK' if ivalue >= 262144 else 'WARN'}] vm.max_map_count={ivalue} (target >= 262144)")
        except Exception as exc:
            print(f"[WARN] Could not inspect vm.max_map_count: {exc}")
    elif platform.system() == "Windows":
        print("[INFO] Docker Desktop/WSL2 users: ensure vm.max_map_count >= 262144 inside the Linux Docker host.")

    if failures:
        print(f"\nDoctor found {failures} blocking prerequisite(s).")
        return 1
    print("\nEnvironment is ready for bootstrap.")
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
        print("[WARN] Dashboard did not respond within the wait window. Use `python soclab.py status` and inspect logs.")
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
    # Fallback for future upstream layout changes.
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
  <!-- SOC-LAB-MVP-0.1: controlled synthetic log source -->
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


def generate(_: argparse.Namespace) -> int:
    LAB_LOG_DIR.mkdir(parents=True, exist_ok=True)
    now = dt.datetime.now().astimezone()
    stamp = now.strftime("%b %d %H:%M:%S")
    line = f"{stamp} soclab sshd[4242]: Failed password for invalid user soclab from 203.0.113.10 port 4242 ssh2"
    with SYNTHETIC_LOG.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(line + "\n")
    print("Synthetic event appended:")
    print(line)
    print(f"File: {SYNTHETIC_LOG}")
    print("Search Wazuh for 203.0.113.10 or 'invalid user soclab'.")
    return 0


def status(_: argparse.Namespace) -> int:
    if SINGLE.exists():
        run(["docker", "compose", "-p", WAZUH_PROJECT, "ps"], cwd=SINGLE, check=False)
    else:
        print("Wazuh central stack not bootstrapped.")
    if AGENT.exists():
        run(["docker", "compose", "-p", AGENT_PROJECT, "ps"], cwd=AGENT, check=False)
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
    if AGENT.exists():
        run(["docker", "compose", "-p", AGENT_PROJECT, "down"], cwd=AGENT, check=False)
    if SINGLE.exists():
        run(["docker", "compose", "-p", WAZUH_PROJECT, "down"], cwd=SINGLE, check=False)
    return 0


def reset(args: argparse.Namespace) -> int:
    if not args.yes:
        raise SystemExit("Reset deletes Docker volumes and the vendor checkout. Re-run with --yes if that is intended.")
    if AGENT.exists():
        run(["docker", "compose", "-p", AGENT_PROJECT, "down", "-v"], cwd=AGENT, check=False)
    if SINGLE.exists():
        run(["docker", "compose", "-p", WAZUH_PROJECT, "down", "-v"], cwd=SINGLE, check=False)
    if VENDOR.exists():
        shutil.rmtree(VENDOR)
    if SYNTHETIC_LOG.exists():
        SYNTHETIC_LOG.unlink()
    print("[OK] MVP 0.1 runtime state reset.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="SOC Lab incremental sandbox — MVP 0.1")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("doctor", help="Check local prerequisites").set_defaults(func=doctor)
    sub.add_parser("bootstrap", help="Clone/check out pinned Wazuh Docker").set_defaults(func=bootstrap)
    sub.add_parser("up", help="Generate certificates if needed and start Wazuh single-node").set_defaults(func=up)
    sub.add_parser("agent", help="Patch/start the Wazuh lab agent").set_defaults(func=agent)
    sub.add_parser("generate", help="Append a controlled synthetic SSH failure log").set_defaults(func=generate)
    sub.add_parser("status", help="Show Wazuh and agent container status").set_defaults(func=status)

    lp = sub.add_parser("logs", help="Show central Wazuh compose logs")
    lp.add_argument("service", nargs="?", help="Optional compose service name")
    lp.add_argument("--tail", type=int, default=100)
    lp.set_defaults(func=logs)

    sub.add_parser("down", help="Stop containers without deleting volumes").set_defaults(func=down)
    rp = sub.add_parser("reset", help="Delete runtime volumes and vendor checkout")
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
