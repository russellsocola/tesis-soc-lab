from __future__ import annotations

import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Any

from kafka import KafkaProducer
from kafka.errors import KafkaError

from envelope import build_envelope

BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "kafka:29092")
TOPIC = os.getenv("KAFKA_TOPIC", "soc.alerts.raw")
DLQ = os.getenv("KAFKA_DLQ_TOPIC", "soc.dlq")
ALERTS = Path(os.getenv("WAZUH_ALERTS_PATH", "/wazuh-logs/alerts/alerts.json"))
STATE = Path(os.getenv("BRIDGE_STATE_PATH", "/state/offset.json"))
START_AT_END = os.getenv("START_AT_END", "true").strip().lower() in {"1", "true", "yes", "on"}
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s %(levelname)s %(message)s",
)
LOG = logging.getLogger("soclab.ingest_bridge")


def connect_producer() -> KafkaProducer:
    delay = 2.0
    while True:
        try:
            producer = KafkaProducer(
                bootstrap_servers=BOOTSTRAP,
                value_serializer=lambda v: json.dumps(v, ensure_ascii=False, separators=(",", ":")).encode("utf-8"),
                key_serializer=lambda v: v.encode("utf-8") if isinstance(v, str) else v,
                acks="all",
                retries=8,
                request_timeout_ms=15000,
                bootstrap_timeout_ms=10000,
            )
            LOG.info("connected_to_kafka bootstrap=%s", BOOTSTRAP)
            return producer
        except (KafkaError, OSError) as exc:
            LOG.warning(
                "kafka_unavailable error=%s retry_in=%.1fs",
                exc.__class__.__name__,
                delay,
            )
            time.sleep(delay)
            delay = min(delay * 1.5, 15.0)


def read_state() -> dict[str, Any]:
    try:
        return json.loads(STATE.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return {}


def write_state(inode: int, offset: int) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps({"inode": inode, "offset": offset}), encoding="utf-8")
    tmp.replace(STATE)


def publish_dlq(producer: KafkaProducer, raw_line: str, error: str) -> None:
    payload = {
        "schema_version": "0.2.0",
        "source": "wazuh",
        "error": error,
        "raw_line": raw_line[:65536],
    }
    try:
        producer.send(DLQ, key="wazuh-bridge-dlq", value=payload).get(timeout=15)
    except Exception:
        LOG.exception("dlq_publish_failed")


def wait_for_alert_file() -> None:
    while not ALERTS.exists():
        LOG.info("waiting_for_wazuh_alert_file path=%s", ALERTS)
        time.sleep(3)


def follow(producer: KafkaProducer) -> None:
    state = read_state()
    first_open = True

    while True:
        wait_for_alert_file()
        try:
            st = ALERTS.stat()
            inode = int(getattr(st, "st_ino", 0))
            saved_inode = int(state.get("inode", -1)) if state else -1
            saved_offset = int(state.get("offset", 0)) if state else 0

            with ALERTS.open("r", encoding="utf-8", errors="replace") as fh:
                if state and saved_inode == inode and 0 <= saved_offset <= st.st_size:
                    fh.seek(saved_offset)
                    LOG.info("resume_alert_stream offset=%s inode=%s", saved_offset, inode)
                elif first_open and START_AT_END:
                    fh.seek(0, os.SEEK_END)
                    LOG.info("initial_seek_end offset=%s", fh.tell())
                else:
                    fh.seek(0)
                    LOG.info("alert_file_rotated_or_reset start=0 inode=%s", inode)

                first_open = False
                current_inode = inode

                while True:
                    raw = fh.readline()
                    if raw:
                        offset = fh.tell()
                        line = raw.strip()
                        if not line:
                            write_state(current_inode, offset)
                            state = {"inode": current_inode, "offset": offset}
                            continue
                        try:
                            alert = json.loads(line)
                            envelope = build_envelope(alert)
                            trace_id = envelope["trace_id"]
                            producer.send(TOPIC, key=trace_id, value=envelope).get(timeout=15)
                            rule = envelope.get("rule") or {}
                            agent = envelope.get("agent") or {}
                            LOG.info(
                                "published topic=%s trace_id=%s wazuh_event_id=%s rule_id=%s level=%s agent_id=%s",
                                TOPIC,
                                trace_id,
                                envelope.get("event_id"),
                                rule.get("id"),
                                rule.get("level"),
                                agent.get("id"),
                            )
                        except (json.JSONDecodeError, KafkaError, TimeoutError, ValueError) as exc:
                            LOG.exception("record_failed offset=%s", offset)
                            publish_dlq(producer, line, repr(exc))
                        write_state(current_inode, offset)
                        state = {"inode": current_inode, "offset": offset}
                        continue

                    time.sleep(0.5)
                    try:
                        latest = ALERTS.stat()
                    except FileNotFoundError:
                        LOG.info("alert_file_missing_after_rotation")
                        break
                    latest_inode = int(getattr(latest, "st_ino", 0))
                    if latest_inode != current_inode or latest.st_size < fh.tell():
                        LOG.info("detected_alert_rotation old_inode=%s new_inode=%s", current_inode, latest_inode)
                        state = {}
                        break
        except OSError:
            LOG.exception("wazuh_alert_read_error")
            time.sleep(3)


def main() -> int:
    LOG.info(
        "bridge_start alerts=%s kafka=%s topic=%s start_at_end=%s",
        ALERTS,
        BOOTSTRAP,
        TOPIC,
        START_AT_END,
    )
    producer = connect_producer()
    try:
        follow(producer)
    finally:
        producer.flush(timeout=10)
        producer.close(timeout=10)
    return 0


if __name__ == "__main__":
    sys.exit(main())
