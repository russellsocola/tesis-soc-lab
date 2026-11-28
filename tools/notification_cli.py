from __future__ import annotations

import argparse
import csv
import io
import json
import os
import http.client
import pathlib
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[1]
PLATFORM = ROOT / "infra" / "platform"
BASE_COMPOSE = PLATFORM / "docker-compose.yml"
NOTIFY_COMPOSE = PLATFORM / "docker-compose.notification.yml"
RUNTIME_ENV = PLATFORM / ".env.runtime"
PIN_ENV = PLATFORM / "pin.env"
MIGRATIONS = [
    PLATFORM / "postgres" / "init" / "008_notification_schema.sql",
    PLATFORM / "postgres" / "init" / "009_notification_delivery_sli_slo.sql",
    PLATFORM / "postgres" / "init" / "010_notification_delivery_facts.sql",
]
BRIDGE = ROOT / "tools" / "priority_notification_bridge.py"
API = "http://127.0.0.1:8092"

SCENARIOS = {
    "success": ("success@simulator.amazonses.com", "DELIVERY"),
    "bounce": ("bounce@simulator.amazonses.com", "BOUNCE"),
    "complaint": ("complaint@simulator.amazonses.com", "COMPLAINT"),
}


def parse_env(path: pathlib.Path) -> dict[str, str]:
    result: dict[str, str] = {}
    if not path.exists():
        return result
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        result[key.strip()] = value.strip().strip('"').strip("'")
    return result


def merged_env() -> dict[str, str]:
    env = dict(os.environ)
    for path in (RUNTIME_ENV, PIN_ENV):
        env.update(parse_env(path))
    return env


def run(cmd: list[str], *, check: bool = True, input_text: str | None = None, capture: bool = False) -> subprocess.CompletedProcess:
    print("$", " ".join(cmd))
    return subprocess.run(
        cmd,
        cwd=ROOT,
        env=merged_env(),
        text=True,
        input=input_text,
        check=check,
        capture_output=capture,
    )


def compose_args(*, events: bool = False) -> list[str]:
    args = ["docker", "compose"]
    if RUNTIME_ENV.exists():
        args += ["--env-file", str(RUNTIME_ENV)]
    args += [
        "-p", "soclab-platform",
        "-f", str(BASE_COMPOSE),
        "-f", str(NOTIFY_COMPOSE),
        "--profile", "data",
        "--profile", "notification",
    ]
    if events:
        args += ["--profile", "notification-events"]
    return args


def ensure_core() -> None:
    for name in ("soclab-kafka", "soclab-postgres"):
        proc = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", name],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0 or proc.stdout.strip().lower() != "true":
            raise SystemExit(f"[FAIL] {name} is not running. Run `python soclab.py platform-up` first.")


def ensure_topics() -> None:
    ensure_core()
    for topic in ("soc.notifications.requested", "soc.notifications.results"):
        run([
            "docker", "exec", "soclab-kafka",
            "/opt/kafka/bin/kafka-topics.sh",
            "--bootstrap-server", "localhost:9092",
            "--create", "--if-not-exists",
            "--topic", topic,
            "--partitions", "1",
            "--replication-factor", "1",
            "--config", "retention.ms=604800000",
        ])


def apply_migrations() -> None:
    ensure_core()
    for migration in MIGRATIONS:
        if not migration.exists():
            raise SystemExit(f"[FAIL] Missing migration: {migration}")
        sql = migration.read_text(encoding="utf-8")
        run([
            "docker", "exec", "-i", "soclab-postgres", "sh", "-lc",
            'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
        ], input_text=sql)
        print(f"[OK] Applied {migration.name}")


def psql_csv(query: str) -> list[dict[str, str]]:
    proc = run([
        "docker", "exec", "-i", "soclab-postgres", "sh", "-lc",
        'psql --csv -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
    ], input_text=query, capture=True)
    text = proc.stdout.strip()
    if not text:
        return []
    return list(csv.DictReader(io.StringIO(text)))


def sql_literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def http_json(method: str, path: str, payload: dict | None = None) -> dict:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        API + path,
        data=data,
        method=method,
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise SystemExit(f"HTTP {exc.code}: {body}") from exc
    except (urllib.error.URLError, http.client.RemoteDisconnected, ConnectionResetError, TimeoutError, OSError) as exc:
        raise SystemExit(f"[FAIL] Notification Gateway unavailable at {API}: {exc}") from exc


def cmd_up(_: argparse.Namespace) -> None:
    ensure_core()
    apply_migrations()
    ensure_topics()
    run(compose_args() + ["up", "-d", "--build", "notification-gateway"])
    print("Waiting for Notification Gateway health...")
    for _ in range(30):
        try:
            h = http_json("GET", "/api/health")
            if h.get("database"):
                print(json.dumps(h, indent=2, default=str))
                print("[OK] Notification Gateway is healthy")
                return
        except SystemExit:
            pass
        time.sleep(1)
    raise SystemExit("[FAIL] Notification Gateway did not become healthy")


def cmd_down(_: argparse.Namespace) -> None:
    run(compose_args(events=True) + ["stop", "ses-event-consumer", "notification-gateway"], check=False)
    run(compose_args(events=True) + ["rm", "-f", "ses-event-consumer", "notification-gateway"], check=False)


def cmd_health(_: argparse.Namespace) -> None:
    print(json.dumps(http_json("GET", "/api/health"), indent=2, default=str))


def cmd_events_up(_: argparse.Namespace) -> None:
    env = merged_env()
    queue_url = env.get("SES_EVENT_QUEUE_URL", "").strip()
    config_set = env.get("SES_CONFIGURATION_SET", "").strip()
    if not config_set:
        raise SystemExit("[FAIL] SES_CONFIGURATION_SET is empty in pin.env")
    if not queue_url:
        raise SystemExit("[FAIL] SES_EVENT_QUEUE_URL is empty in pin.env")
    apply_migrations()
    run(compose_args(events=True) + ["up", "-d", "--build", "ses-event-consumer"])
    time.sleep(2)
    proc = subprocess.run(
        ["docker", "inspect", "-f", "{{.State.Running}}", "soclab-ses-event-consumer"],
        capture_output=True, text=True,
    )
    if proc.returncode != 0 or proc.stdout.strip().lower() != "true":
        raise SystemExit("[FAIL] SES event consumer is not running; inspect `python tools\\notification_cli.py events-logs`")
    print(f"[OK] SES event consumer running for configuration set {config_set}")
    print(f"[OK] Queue: {queue_url}")


def cmd_events_down(_: argparse.Namespace) -> None:
    run(compose_args(events=True) + ["stop", "ses-event-consumer"], check=False)
    run(compose_args(events=True) + ["rm", "-f", "ses-event-consumer"], check=False)


def cmd_events_logs(_: argparse.Namespace) -> None:
    run(["docker", "logs", "--tail", "200", "soclab-ses-event-consumer"], check=False)


def sample_payload(priority: str, recipient: str | None, force: bool) -> dict:
    return {
        "trace_id": str(uuid.uuid4()),
        "priority_result_id": str(uuid.uuid4()),
        "priority": priority.upper(),
        "priority_score": 78.8645,
        "ioc": "203.0.113.77",
        "observed_at": "LAB_TEST",
        "wazuh_rule_id": "5710",
        "wazuh_rule_description": "sshd: Attempt to login using a non-existent user",
        "rf_probability": 0.81,
        "mbk_cluster": 2,
        "mbk_distance": 1.42,
        "recipient": recipient,
        "recipient_alias": "SOC_LAB_TEST",
        "channel": "EMAIL",
        "force": force,
        "metadata": {"scope": "LAB_ENGINEERING", "not_for_operational_claims": True},
    }


def cmd_test(args: argparse.Namespace) -> None:
    payload = sample_payload(args.priority, args.recipient, True)
    result = http_json("POST", "/api/v1/notifications/test", payload)
    print(json.dumps(result, indent=2, default=str))
    if result.get("status") != "PROVIDER_ACCEPTED":
        raise SystemExit("[FAIL] Provider did not accept the test notification")
    print("[OK] Notification provider accepted the test message")


def cmd_policy_test(args: argparse.Namespace) -> None:
    payload = sample_payload(args.priority, args.recipient, False)
    result = http_json("POST", "/api/v1/notifications", payload)
    print(json.dumps(result, indent=2, default=str))


def cmd_peek(args: argparse.Namespace) -> None:
    result = http_json("GET", f"/api/v1/notifications/recent?limit={args.limit}")
    items = result.get("items", [])
    print("requested_at | priority | status | provider | dispatch_ms | delivery_status | delivery_ms | trace_id")
    for item in items:
        print(
            f"{item.get('requested_at')} | {item.get('priority')} | {item.get('status')} | "
            f"{item.get('provider')} | {item.get('dispatch_latency_ms')} | {item.get('delivery_status')} | "
            f"{item.get('delivery_latency_ms')} | {item.get('trace_id')}"
        )


def percentile(values: list[float], p: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    idx = (len(ordered) - 1) * p
    lo = int(idx)
    hi = min(lo + 1, len(ordered) - 1)
    frac = idx - lo
    return ordered[lo] * (1 - frac) + ordered[hi] * frac


def cmd_experiment(args: argparse.Namespace) -> None:
    latencies: list[float] = []
    accepted = 0
    failed = 0
    for n in range(1, args.runs + 1):
        payload = sample_payload("HIGH", args.recipient, True)
        result = http_json("POST", "/api/v1/notifications/test", payload)
        status = result.get("status")
        print(f"[{n}/{args.runs}] {status} latency_ms={result.get('dispatch_latency_ms')}")
        if status == "PROVIDER_ACCEPTED":
            accepted += 1
            if result.get("dispatch_latency_ms") is not None:
                latencies.append(float(result["dispatch_latency_ms"]))
        else:
            failed += 1
        if n < args.runs:
            time.sleep(args.interval)
    attempted = accepted + failed
    rate = (100.0 * accepted / attempted) if attempted else 0.0
    summary = {
        "runs": args.runs,
        "provider_accepted": accepted,
        "failed": failed,
        "acceptance_rate_pct": round(rate, 3),
        "dispatch_p50_ms": round(percentile(latencies, 0.50), 3) if latencies else None,
        "dispatch_p95_ms": round(percentile(latencies, 0.95), 3) if latencies else None,
        "dispatch_p99_ms": round(percentile(latencies, 0.99), 3) if latencies else None,
        "dispatch_avg_ms": round(statistics.mean(latencies), 3) if latencies else None,
        "measurement_scope": "LAB_ENGINEERING_PROVIDER_ACCEPTANCE_NOT_DELIVERY",
    }
    print("\n--- Notification experiment summary ---")
    print(json.dumps(summary, indent=2))


def cmd_bridge_once(args: argparse.Namespace) -> None:
    cmd = [
        sys.executable, str(BRIDGE),
        "--once", "--until-accepted",
        "--timeout", str(args.timeout),
        "--gateway", API,
    ]
    if args.from_beginning:
        cmd.append("--from-beginning")
    run(cmd)


def cmd_bridge_run(args: argparse.Namespace) -> None:
    cmd = [sys.executable, str(BRIDGE), "--gateway", API]
    if args.from_beginning:
        cmd.append("--from-beginning")
    run(cmd)


def cmd_auto_demo(args: argparse.Namespace) -> None:
    bridge_cmd = [
        sys.executable, str(BRIDGE),
        "--once", "--until-accepted",
        "--timeout", str(args.timeout),
        "--gateway", API,
    ]
    print("$", " ".join(bridge_cmd))
    bridge = subprocess.Popen(bridge_cmd, cwd=ROOT, env=merged_env(), text=True)
    try:
        time.sleep(2)
        demo_cmd = [
            sys.executable, str(ROOT / "soclab.py"),
            "cus1-demo",
            "--attackers", str(args.attackers),
            "--events-per-attacker", str(args.events_per_attacker),
        ]
        run(demo_cmd)
        rc = bridge.wait(timeout=args.timeout + 15)
        if rc != 0:
            raise SystemExit(f"[FAIL] Automatic CU-07 bridge exited with code {rc}")
        print("[OK] CU-04/CU-07 automatic notification path verified")
    finally:
        if bridge.poll() is None:
            bridge.terminate()


def _find_event(message_id: str, expected: str) -> dict[str, str] | None:
    rows = psql_csv(
        "SELECT event_type, event_timestamp, received_at, notification_id, trace_id "
        "FROM v_notification_delivery_events "
        f"WHERE provider_message_id={sql_literal(message_id)} AND event_type={sql_literal(expected)} "
        "ORDER BY event_timestamp DESC LIMIT 1;"
    )
    return rows[0] if rows else None


def _wait_for_event(message_id: str, expected: str, timeout: float) -> dict[str, str] | None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        event = _find_event(message_id, expected)
        if event:
            return event
        time.sleep(2)
    return None


def cmd_delivery_test(args: argparse.Namespace) -> None:
    recipient, expected = SCENARIOS[args.scenario]
    result = http_json("POST", "/api/v1/notifications/test", sample_payload("HIGH", recipient, True))
    print("--- Provider response ---")
    print(json.dumps(result, indent=2, default=str))
    if result.get("status") != "PROVIDER_ACCEPTED" or not result.get("provider_message_id"):
        raise SystemExit("[FAIL] SES did not accept the scenario message")
    message_id = str(result["provider_message_id"])
    print(f"[INFO] Waiting for SES event {expected} for MessageId={message_id}")
    event = _wait_for_event(message_id, expected, args.timeout)
    if not event or event["trace_id"] != result.get("trace_id"):
        raise SystemExit(f"[FAIL] Correlated {expected} was not observed within {args.timeout:.0f}s")
    print("--- Observed SES event ---")
    print(json.dumps(event, indent=2, default=str))
    print(f"[OK] SES {expected} event correlated to the notification")


def cmd_events_peek(args: argparse.Namespace) -> None:
    rows = psql_csv(
        "SELECT received_at,event_type,provider_message_id,notification_id,trace_id,recipient_address "
        "FROM v_notification_delivery_events ORDER BY received_at DESC "
        f"LIMIT {max(1, min(args.limit, 100))};"
    )
    print("received_at | event_type | message_id | notification_id | trace_id | recipient")
    for row in rows:
        print(
            f"{row.get('received_at')} | {row.get('event_type')} | {row.get('provider_message_id')} | "
            f"{row.get('notification_id')} | {row.get('trace_id')} | {row.get('recipient_address')}"
        )


def _observation_settings() -> tuple[int, int]:
    env = merged_env()
    grace = int(env.get("NOTIFICATION_SLO_OBSERVATION_GRACE_SECONDS", "120"))
    minimum = int(env.get("NOTIFICATION_SLO_MIN_SAMPLE_SIZE", "5"))
    if grace < 0 or minimum < 1:
        raise ValueError("Observation grace must be nonnegative and minimum sample size must be positive")
    return grace, minimum


def _cohort_snapshot(selection: str) -> tuple[str, list[dict]]:
    # A single statement gives requests and events the same PostgreSQL snapshot.
    records = psql_csv(f"""
        SELECT NOW() AS as_of, COALESCE(json_agg(cohort), '[]'::json) AS records
        FROM (
            SELECT status, dispatch_latency_ms, delivery_latency_ms,
                   delivered_at, bounced_at, complained_at, delivery_delayed_at,
                   EXTRACT(EPOCH FROM (NOW() - completed_at)) AS age_seconds
              FROM v_notification_delivery_facts
             WHERE provider = 'AWS_SES' AND ({selection})
        ) AS cohort;
    """)
    return records[0]["as_of"], json.loads(records[0]["records"])


def _cohort_metrics(rows: list[dict], grace_seconds: int) -> dict:
    attempted = [row for row in rows if not row["status"].startswith("SUPPRESSED")]
    accepted = [row for row in attempted if row["status"] == "PROVIDER_ACCEPTED"]
    eligible = [row for row in accepted if row["age_seconds"] is not None and row["age_seconds"] >= grace_seconds]
    observed = [row for row in eligible if any(row[field] is not None for field in (
        "delivered_at", "bounced_at", "complained_at",
    ))]
    delivered = sum(row["delivered_at"] is not None for row in eligible)
    bounced = sum(row["bounced_at"] is not None for row in eligible)
    complained = sum(row["complained_at"] is not None for row in eligible)
    dispatch_ms = [row["dispatch_latency_ms"] for row in accepted if row["dispatch_latency_ms"] is not None]
    delivery_ms = [row["delivery_latency_ms"] for row in eligible if row["delivery_latency_ms"] is not None]

    def rate(count: int, total: int) -> float | None:
        return 100.0 * count / total if total else None

    return {
        "attempted": len(attempted),
        "provider_accepted": len(accepted),
        "failed_controlled": sum(row["status"] == "FAILED_CONTROLLED" for row in attempted),
        "dispatch_unresolved_count": sum(row["status"] in {"RESERVED", "DISPATCHING", "OUTCOME_UNKNOWN"}
                                         for row in attempted),
        "pending_count": len(accepted) - len(eligible),
        "eligible_count": len(eligible),
        "observed_count": len(observed),
        "delivered": delivered,
        "bounced": bounced,
        "complained": complained,
        "delayed": sum(row["delivery_delayed_at"] is not None for row in eligible),
        "acceptance_rate_pct": rate(len(accepted), len(attempted)),
        "delivery_observed_rate_pct": rate(delivered, len(eligible)) if observed else None,
        "bounce_observed_rate_pct": rate(bounced, len(observed)),
        "complaint_observed_rate_pct": rate(complained, len(observed)),
        "dispatch_sample_count": len(dispatch_ms),
        "delivery_sample_count": len(delivery_ms),
        "dispatch_p50_ms": percentile(dispatch_ms, 0.50),
        "dispatch_p95_ms": percentile(dispatch_ms, 0.95),
        "delivery_p50_ms": percentile(delivery_ms, 0.50),
        "delivery_p95_ms": percentile(delivery_ms, 0.95),
    }


def _window_metrics(minutes: int, grace: int) -> dict:
    minutes = max(1, min(minutes, 1440))
    as_of, rows = _cohort_snapshot(
        f"requested_at BETWEEN NOW() - INTERVAL '{minutes} minutes' AND NOW()"
    )
    return {"window_minutes": minutes, "as_of": as_of, "observation_grace_seconds": grace,
            **_cohort_metrics(rows, grace)}


def _slo_thresholds() -> dict[str, float | str]:
    env = merged_env()
    return {
        "slo_version": env.get("NOTIFICATION_SLO_VERSION", "notify-slo-0.1.0-lab"),
        "acceptance_min_pct": float(env.get("NOTIFICATION_SLO_ACCEPTANCE_MIN_PCT", "95")),
        "delivery_min_pct": float(env.get("NOTIFICATION_SLO_DELIVERY_MIN_PCT", "95")),
        "dispatch_p95_max_ms": float(env.get("NOTIFICATION_SLO_DISPATCH_P95_MAX_MS", "1000")),
        "delivery_p95_max_ms": float(env.get("NOTIFICATION_SLO_DELIVERY_P95_MAX_MS", "30000")),
        "bounce_max_pct": float(env.get("NOTIFICATION_SLO_BOUNCE_MAX_PCT", "5")),
        "complaint_max_pct": float(env.get("NOTIFICATION_SLO_COMPLAINT_MAX_PCT", "0")),
    }


def evaluate_slo(metrics: dict, minimum: int) -> dict:
    t = _slo_thresholds()
    checks = {
        "provider_acceptance": ("acceptance_rate_pct", ">=", "acceptance_min_pct", "attempted"),
        "delivery_observed": ("delivery_observed_rate_pct", ">=", "delivery_min_pct", "observed_count"),
        "dispatch_p95": ("dispatch_p95_ms", "<=", "dispatch_p95_max_ms", "dispatch_sample_count"),
        "delivery_p95": ("delivery_p95_ms", "<=", "delivery_p95_max_ms", "delivery_sample_count"),
        "bounce_rate": ("bounce_observed_rate_pct", "<=", "bounce_max_pct", "observed_count"),
        "complaint_rate": ("complaint_observed_rate_pct", "<=", "complaint_max_pct", "observed_count"),
    }
    rendered = {}
    for name, (metric, op, target, sample_key) in checks.items():
        actual = metrics.get(metric)
        threshold = t[target]
        sample_count = metrics.get(sample_key, 0)
        if actual is None or sample_count < minimum:
            state = "INSUFFICIENT_DATA"
        else:
            passed = actual >= threshold if op == ">=" else actual <= threshold
            state = "PASS" if passed else "FAIL"
        rendered[name] = {"actual": actual, "operator": op, "threshold": threshold,
                          "sample_count": sample_count, "state": state}
    states = {check["state"] for check in rendered.values()}
    return {
        "slo_version": t["slo_version"],
        "scope": "LAB_ENGINEERING_PROVISIONAL_NOT_CECOCI_OPERATIONAL_SLO",
        "minimum_sample_size": minimum,
        "overall": "FAIL" if "FAIL" in states else "INSUFFICIENT_DATA" if "INSUFFICIENT_DATA" in states else "PASS",
        "checks": rendered,
    }


def cmd_metrics(args: argparse.Namespace) -> None:
    grace, _ = _observation_settings()
    payload = {
        "measurement_scope": "LAB_ENGINEERING_SES_EVENT_OBSERVABILITY",
        **_window_metrics(args.window_minutes, grace),
    }
    print(json.dumps(payload, indent=2, default=str))


def cmd_slo(args: argparse.Namespace) -> None:
    grace, minimum = _observation_settings()
    metrics = _window_metrics(args.window_minutes, grace)
    print(json.dumps({"metrics": metrics, "evaluation": evaluate_slo(metrics, minimum)}, indent=2, default=str))


def cmd_delivery_experiment(args: argparse.Namespace) -> None:
    grace, minimum = _observation_settings()
    recipient = "success@simulator.amazonses.com"
    notification_ids = []
    for n in range(1, args.runs + 1):
        result = http_json("POST", "/api/v1/notifications/test", sample_payload("HIGH", recipient, True))
        status = result.get("status")
        print(f"[{n}/{args.runs}] {status} message_id={result.get('provider_message_id')} dispatch_ms={result.get('dispatch_latency_ms')}")
        if result.get("notification_id"):
            notification_ids.append(str(result["notification_id"]))
        if n < args.runs:
            time.sleep(args.interval)

    ids = ",".join(sql_literal(value) for value in notification_ids)
    selection = f"notification_id IN ({ids})" if ids else "FALSE"
    deadline = time.monotonic() + args.timeout
    while True:
        as_of, rows = _cohort_snapshot(selection)
        metrics = _cohort_metrics(rows, grace)
        if not metrics["pending_count"] or time.monotonic() >= deadline:
            break
        time.sleep(min(2, max(0, deadline - time.monotonic())))

    summary = {
        "runs": args.runs,
        "as_of": as_of,
        "observation_grace_seconds": grace,
        "measurement_scope": "LAB_ENGINEERING_SES_PROVIDER_ACCEPTANCE_AND_DELIVERY_EVENT",
        **metrics,
    }
    print("--- SES delivery experiment summary ---")
    print(json.dumps(summary, indent=2, default=str))
    print("--- Provisional laboratory SLO evaluation ---")
    print(json.dumps(evaluate_slo(metrics, minimum), indent=2, default=str))


def cmd_logs(_: argparse.Namespace) -> None:
    run(["docker", "logs", "--tail", "200", "soclab-notification-gateway"], check=False)


def cmd_unit(_: argparse.Namespace) -> None:
    run([sys.executable, "-m", "unittest", "discover", "-s", str(ROOT / "tools" / "tests"), "-p", "test_*notification*.py", "-v"])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="MVP 0.10.x Notification Gateway helper")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("up").set_defaults(func=cmd_up)
    sub.add_parser("down").set_defaults(func=cmd_down)
    sub.add_parser("health").set_defaults(func=cmd_health)
    sub.add_parser("logs").set_defaults(func=cmd_logs)
    sub.add_parser("unit").set_defaults(func=cmd_unit)
    sub.add_parser("events-up").set_defaults(func=cmd_events_up)
    sub.add_parser("events-down").set_defaults(func=cmd_events_down)
    sub.add_parser("events-logs").set_defaults(func=cmd_events_logs)

    p = sub.add_parser("test")
    p.add_argument("--priority", default="HIGH")
    p.add_argument("--recipient")
    p.set_defaults(func=cmd_test)

    p = sub.add_parser("policy-test")
    p.add_argument("--priority", default="MEDIUM")
    p.add_argument("--recipient")
    p.set_defaults(func=cmd_policy_test)

    p = sub.add_parser("peek")
    p.add_argument("--limit", type=int, default=20)
    p.set_defaults(func=cmd_peek)

    p = sub.add_parser("experiment")
    p.add_argument("--runs", type=int, default=20)
    p.add_argument("--interval", type=float, default=1.1)
    p.add_argument("--recipient")
    p.set_defaults(func=cmd_experiment)

    p = sub.add_parser("bridge-once", help="Wait for one fresh HIGH/CRITICAL prioritized alert and notify")
    p.add_argument("--timeout", type=float, default=120.0)
    p.add_argument("--from-beginning", action="store_true")
    p.set_defaults(func=cmd_bridge_once)

    p = sub.add_parser("bridge-run", help="Continuously bridge prioritized alerts to CU-07")
    p.add_argument("--from-beginning", action="store_true")
    p.set_defaults(func=cmd_bridge_run)

    p = sub.add_parser("auto-demo", help="Generate controlled CUS-1 events and verify automatic CU-07 notification")
    p.add_argument("--timeout", type=float, default=120.0)
    p.add_argument("--attackers", type=int, default=4)
    p.add_argument("--events-per-attacker", type=int, default=2)
    p.set_defaults(func=cmd_auto_demo)

    p = sub.add_parser("delivery-test", help="Send to SES mailbox simulator and wait for a delivery/bounce/complaint event")
    p.add_argument("--scenario", choices=sorted(SCENARIOS), default="success")
    p.add_argument("--timeout", type=float, default=120.0)
    p.set_defaults(func=cmd_delivery_test)

    p = sub.add_parser("events-peek")
    p.add_argument("--limit", type=int, default=20)
    p.set_defaults(func=cmd_events_peek)

    p = sub.add_parser("metrics")
    p.add_argument("--window-minutes", type=int, default=60)
    p.set_defaults(func=cmd_metrics)

    p = sub.add_parser("slo")
    p.add_argument("--window-minutes", type=int, default=60)
    p.set_defaults(func=cmd_slo)

    p = sub.add_parser("delivery-experiment")
    p.add_argument("--runs", type=int, default=20)
    p.add_argument("--interval", type=float, default=1.1)
    p.add_argument("--timeout", type=float, default=180.0)
    p.set_defaults(func=cmd_delivery_experiment)
    return parser


def main() -> None:
    args = build_parser().parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
