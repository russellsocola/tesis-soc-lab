from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Iterable

ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_TOPIC = "soc.alerts.prioritized"
DEFAULT_GROUP = "soclab-notification-bridge-v0.10.1"
DEFAULT_GATEWAY = "http://127.0.0.1:8092"


def _key(value: str) -> str:
    return "".join(ch for ch in value.lower() if ch.isalnum())


def walk_items(value: Any) -> Iterable[tuple[str, Any]]:
    if isinstance(value, dict):
        for key, item in value.items():
            yield str(key), item
            yield from walk_items(item)
    elif isinstance(value, list):
        for item in value:
            yield from walk_items(item)


def find_first(payload: dict[str, Any], candidates: Iterable[str]) -> Any:
    wanted = {_key(item) for item in candidates}
    for key, value in walk_items(payload):
        if _key(key) in wanted and value not in (None, "", [], {}):
            return value
    return None


def find_ioc(payload: dict[str, Any]) -> str | None:
    direct = find_first(payload, ["ioc_value", "normalized_ioc", "normalized_value", "indicator_value"])
    if isinstance(direct, (str, int, float)):
        return str(direct)
    for key, value in walk_items(payload):
        if _key(key) in {"ioc", "indicator", "indicatorofcompromise"}:
            if isinstance(value, (str, int, float)):
                return str(value)
            if isinstance(value, dict):
                for nested_key in ("normalized_value", "value", "original_value", "ioc"):
                    if value.get(nested_key) not in (None, ""):
                        return str(value[nested_key])
    return None


def coerce_float(value: Any) -> float | None:
    if value in (None, ""):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def coerce_int(value: Any) -> int | None:
    if value in (None, ""):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def extract_priority_level(event: dict[str, Any]) -> str | None:
    """Return the canonical priority label from the real priority-engine contract.

    The 0.6 priority-engine publishes ``priority`` as an object containing
    ``score``/``level``/policy metadata. Older fixtures may expose a flat
    ``priority_level`` or string ``priority``. Never stringify the whole
    priority object because the Notification Gateway policy expects a label
    such as HIGH or CRITICAL.
    """
    direct = find_first(event, ["priority_level", "priority_label", "severity_label"])
    if isinstance(direct, (str, int, float)) and str(direct).strip():
        return str(direct).strip().upper()

    priority_value = find_first(event, ["priority"])
    if isinstance(priority_value, dict):
        for key in ("level", "priority_level", "label", "severity"):
            value = priority_value.get(key)
            if value not in (None, ""):
                return str(value).strip().upper()
    elif isinstance(priority_value, (str, int, float)) and str(priority_value).strip():
        return str(priority_value).strip().upper()

    # Last-resort nested lookup for contracts that place the label elsewhere.
    nested = find_first(event, ["level"])
    if isinstance(nested, (str, int, float)) and str(nested).strip():
        return str(nested).strip().upper()
    return None


def map_priority_event(event: dict[str, Any]) -> dict[str, Any]:
    trace_id = find_first(event, ["trace_id", "traceId"])
    priority = extract_priority_level(event)
    if trace_id in (None, ""):
        raise ValueError("prioritized event does not contain trace_id")
    if priority in (None, ""):
        raise ValueError("prioritized event does not contain priority/priority_level")

    priority_result_id = find_first(event, ["priority_result_id", "priorityResultId", "result_id"])
    priority_score = find_first(event, ["priority_score", "final_score", "risk_score", "score"])
    observed_at = find_first(event, ["observed_at", "event_observed_at", "first_seen", "event_timestamp"])
    rule_id = find_first(event, ["wazuh_rule_id", "rule_id", "ruleId"])
    rule_desc = find_first(event, ["wazuh_rule_description", "rule_description", "ruleDescription"])
    rf_probability = find_first(event, ["rf_probability", "malicious_probability", "rf_score", "probability_malicious"])
    mbk_cluster = find_first(event, ["mbk_cluster", "cluster_id", "clusterId"])
    mbk_distance = find_first(event, ["mbk_distance", "distance_to_centroid", "centroid_distance"])
    ioc = find_ioc(event)

    return {
        "trace_id": str(trace_id),
        "priority_result_id": str(priority_result_id) if priority_result_id not in (None, "") else None,
        "priority": priority,
        "priority_score": coerce_float(priority_score),
        "ioc": ioc,
        "observed_at": str(observed_at) if observed_at not in (None, "") else None,
        "wazuh_rule_id": str(rule_id) if rule_id not in (None, "") else None,
        "wazuh_rule_description": str(rule_desc) if rule_desc not in (None, "") else None,
        "rf_probability": coerce_float(rf_probability),
        "mbk_cluster": coerce_int(mbk_cluster),
        "mbk_distance": coerce_float(mbk_distance),
        "recipient": None,
        "recipient_alias": "SOC_LAB_AUTO",
        "channel": "EMAIL",
        "force": False,
        "metadata": {
            "scope": "LAB_ENGINEERING",
            "source": DEFAULT_TOPIC,
            "bridge_version": "0.10.1",
            "not_for_operational_claims": True,
        },
    }


def post_json(base_url: str, path: str, payload: dict[str, Any], timeout: float = 30.0) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        base_url.rstrip("/") + path,
        data=data,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"gateway HTTP {exc.code}: {body}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"gateway unavailable: {exc}") from exc


def consumer_command(topic: str, group: str, from_beginning: bool, timeout_ms: int | None = None) -> list[str]:
    cmd = [
        "docker", "exec", "soclab-kafka",
        "/opt/kafka/bin/kafka-console-consumer.sh",
        "--bootstrap-server", "localhost:9092",
        "--topic", topic,
        "--group", group,
        "--consumer-property", "enable.auto.commit=false",
    ]
    if from_beginning:
        cmd.append("--from-beginning")
    if timeout_ms is not None:
        cmd += ["--timeout-ms", str(timeout_ms)]
    return cmd


def decode_line(raw: str) -> dict[str, Any] | None:
    text = raw.strip()
    if not text or text.startswith("Processed a total of"):
        return None
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        return None
    return value if isinstance(value, dict) else None


def handle_event(event: dict[str, Any], gateway: str, dry_run: bool) -> dict[str, Any]:
    mapped = map_priority_event(event)
    print("\n[EVENT] prioritized alert mapped")
    print(json.dumps(mapped, indent=2, default=str))
    if dry_run:
        return {"status": "DRY_RUN", "mapped": mapped}
    result = post_json(gateway, "/api/v1/notifications", mapped)
    print("[GATEWAY]")
    print(json.dumps(result, indent=2, default=str))
    return result


def run_bridge(args: argparse.Namespace) -> int:
    cmd = consumer_command(
        topic=args.topic,
        group=args.group,
        from_beginning=args.from_beginning,
        timeout_ms=int(args.timeout * 1000) if args.once else None,
    )
    print("$", " ".join(cmd))
    print(f"[INFO] Listening for prioritized alerts on {args.topic}")
    print(f"[INFO] Notification Gateway: {args.gateway}")
    if args.once:
        print(f"[INFO] Waiting up to {args.timeout:.0f}s for a notifiable event")

    proc = subprocess.Popen(
        cmd,
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    processed = 0
    accepted = 0
    try:
        assert proc.stdout is not None
        for raw in proc.stdout:
            event = decode_line(raw)
            if event is None:
                stripped = raw.strip()
                if stripped and "Processed a total of" not in stripped:
                    print(f"[KAFKA] {stripped}")
                continue
            try:
                result = handle_event(event, args.gateway, args.dry_run)
            except ValueError as exc:
                print(f"[SKIP] {exc}")
                continue
            except Exception as exc:
                print(f"[ERROR] notification dispatch failed: {exc}", file=sys.stderr)
                if args.once:
                    return 2
                time.sleep(1)
                continue

            processed += 1
            status = result.get("status")
            provider_accepted = status == "PROVIDER_ACCEPTED" or (
                status == "SUPPRESSED_DUPLICATE" and result.get("original_status") == "PROVIDER_ACCEPTED"
            )
            if provider_accepted:
                accepted += 1
            if args.once and (not args.until_accepted or provider_accepted):
                print(f"[INFO] Automatic notification path returned status={status}")
                return 0
            if args.max_events and processed >= args.max_events:
                break
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()

    if args.once:
        print("[FAIL] No matching prioritized event was processed before timeout", file=sys.stderr)
        return 3
    print(f"[INFO] bridge stopped processed={processed} accepted={accepted}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="MVP 0.10.1 bridge: soc.alerts.prioritized -> Notification Gateway"
    )
    parser.add_argument("--topic", default=DEFAULT_TOPIC)
    parser.add_argument("--group", default=DEFAULT_GROUP)
    parser.add_argument("--gateway", default=DEFAULT_GATEWAY)
    parser.add_argument("--from-beginning", action="store_true", help="Replay historical prioritized messages; use only in lab")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--once", action="store_true", help="Exit after one matching event")
    parser.add_argument("--until-accepted", action="store_true", help="With --once, ignore policy-suppressed events until one is accepted")
    parser.add_argument("--timeout", type=float, default=120.0, help="Idle timeout used with --once")
    parser.add_argument("--max-events", type=int, default=0)
    return parser


def main() -> None:
    args = build_parser().parse_args()
    raise SystemExit(run_bridge(args))


if __name__ == "__main__":
    main()
