from __future__ import annotations

import datetime as dt
import json
import logging
import os
import threading
import time
import urllib.error
import urllib.request
import uuid
from contextlib import asynccontextmanager
from typing import Any

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException
from kafka import KafkaProducer
from pydantic import BaseModel, Field

from soar_policy import SOAR_POLICY_VERSION, build_shuffle_payload, normalize_mode

APP_VERSION = "0.8.0"
DATABASE_URL = os.environ.get("DATABASE_URL", "postgresql://soclab:soclab_dev_only@postgres:5432/soclab")
KAFKA_BOOTSTRAP_SERVERS = os.environ.get("KAFKA_BOOTSTRAP_SERVERS", "kafka:29092")
REQUEST_TOPIC = os.environ.get("KAFKA_REQUEST_TOPIC", "soc.actions.requested")
RESULT_TOPIC = os.environ.get("KAFKA_RESULT_TOPIC", "soc.actions.results")
SOAR_MODE = normalize_mode(os.environ.get("SOAR_EXECUTION_MODE", "LAB_SIMULATOR"))
SHUFFLE_WEBHOOK_URL = os.environ.get("SHUFFLE_WEBHOOK_URL", "").strip()
SHUFFLE_AUTH_HEADER = os.environ.get("SHUFFLE_WEBHOOK_AUTH_HEADER", "").strip()
SHUFFLE_AUTH_VALUE = os.environ.get("SHUFFLE_WEBHOOK_AUTH_VALUE", "").strip()
CALLBACK_TOKEN = os.environ.get("SOAR_CALLBACK_TOKEN", "soclab-dev-callback-token")
GATEWAY_PUBLIC_URL = os.environ.get("SOAR_GATEWAY_PUBLIC_URL", "http://host.docker.internal:8091").rstrip("/")
POLL_INTERVAL_SECONDS = max(0.2, float(os.environ.get("SOAR_POLL_INTERVAL_SECONDS", "1.0")))
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()

logging.basicConfig(level=getattr(logging, LOG_LEVEL, logging.INFO), format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("soclab-soar")

stop_event = threading.Event()
worker_thread: threading.Thread | None = None
producer: KafkaProducer | None = None


def connect_db():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def json_default(value: Any):
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, (dt.datetime, dt.date)):
        return value.isoformat()
    raise TypeError(type(value).__name__)


def get_producer() -> KafkaProducer:
    global producer
    if producer is None:
        producer = KafkaProducer(
            bootstrap_servers=[x.strip() for x in KAFKA_BOOTSTRAP_SERVERS.split(",") if x.strip()],
            key_serializer=lambda v: v.encode("utf-8") if isinstance(v, str) else v,
            value_serializer=lambda v: json.dumps(v, default=json_default, separators=(",", ":")).encode("utf-8"),
            acks="all",
            enable_idempotence=True,
            retries=10,
            request_timeout_ms=15000,
            bootstrap_timeout_ms=10000,
        )
    return producer


def publish(topic: str, key: str, payload: dict[str, Any]) -> None:
    try:
        future = get_producer().send(topic, key=key, value=payload)
        future.get(timeout=15)
    except Exception as exc:
        log.warning("Kafka publish failed topic=%s key=%s error=%s", topic, key, exc)


def request_payload(row: dict[str, Any]) -> dict[str, Any]:
    callback_url = f"{GATEWAY_PUBLIC_URL}/api/v1/shuffle/callback"
    if SOAR_MODE == "SHUFFLE_WEBHOOK":
        return build_shuffle_payload(row, callback_url, CALLBACK_TOKEN)
    return {
        "schema_version": "0.8.0",
        "soar_policy_version": SOAR_POLICY_VERSION,
        "request_id": str(row["request_id"]),
        "priority_result_id": str(row["priority_result_id"]),
        "trace_id": str(row["trace_id"]),
        "ioc_id": str(row["ioc_id"]),
        "approval": {
            "source": "HUMAN_IN_THE_LOOP",
            "analyst_alias": row.get("analyst_alias"),
            "action_id": str(row["requested_by_action_id"]),
            "workflow_version": row.get("approval_workflow_version"),
        },
        "response": {
            "action": row["requested_action"],
            "target_type": row["target_type"],
            "target_value": row["target_value"],
            "ttl_seconds": int(row["requested_ttl_seconds"]),
            "temporary": True,
            "lab_scope": True,
        },
        "executor_mode": "LAB_SIMULATOR",
    }


def fetch_claimable() -> dict[str, Any] | None:
    with connect_db() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT r.*, p.trace_id, p.ioc_id, a.analyst_alias
                  FROM response_requests r
                  JOIN priority_results p ON p.result_id=r.priority_result_id
                  JOIN analyst_actions a ON a.action_id=r.requested_by_action_id
                 WHERE r.request_status='APPROVED_PENDING_DISPATCH'
                 ORDER BY r.created_at
                 FOR UPDATE OF r SKIP LOCKED
                 LIMIT 1
                """
            )
            row = cur.fetchone()
            if not row:
                return None
            cur.execute(
                """
                UPDATE response_requests
                   SET request_status='DISPATCHING', executor_mode=%s,
                       dispatch_attempts=dispatch_attempts+1, updated_at=NOW()
                 WHERE request_id=%s
                """,
                (SOAR_MODE, row["request_id"]),
            )
        conn.commit()
    row["executor_mode"] = SOAR_MODE
    return row


def execute_lab_simulator(row: dict[str, Any], payload: dict[str, Any]) -> None:
    execution_id = uuid.uuid4()
    control_id = uuid.uuid4()
    now = dt.datetime.now(dt.timezone.utc)
    expires_at = now + dt.timedelta(seconds=int(row["requested_ttl_seconds"]))
    result = {
        "schema_version": "0.8.0",
        "soar_policy_version": SOAR_POLICY_VERSION,
        "request_id": str(row["request_id"]),
        "execution_id": str(execution_id),
        "status": "SUCCEEDED",
        "executor_mode": "LAB_SIMULATOR",
        "control": {
            "control_id": str(control_id),
            "type": row["requested_action"],
            "target_type": row["target_type"],
            "target_value": row["target_value"],
            "temporary": True,
            "activated_at": now.isoformat(),
            "expires_at": expires_at.isoformat(),
        },
        "warning": "LAB_SIMULATOR changes project state only; it does not modify host firewall, endpoint or network controls.",
    }
    with connect_db() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO response_executions(
                    execution_id, request_id, executor_mode, execution_status,
                    request_payload, result_payload, started_at, completed_at
                ) VALUES (%s,%s,'LAB_SIMULATOR','SUCCEEDED',%s::jsonb,%s::jsonb,%s,%s)
                """,
                (execution_id, row["request_id"], json.dumps(payload, default=json_default), json.dumps(result), now, now),
            )
            cur.execute(
                """
                INSERT INTO temporary_controls(
                    control_id,request_id,execution_id,control_type,target_type,target_value,
                    active,activated_at,expires_at,metadata
                ) VALUES (%s,%s,%s,%s,%s,%s,TRUE,%s,%s,%s::jsonb)
                ON CONFLICT (request_id) DO NOTHING
                """,
                (
                    control_id, row["request_id"], execution_id, row["requested_action"], row["target_type"],
                    row["target_value"], now, expires_at,
                    json.dumps({"scope": "LAB_ONLY", "real_control_modified": False}),
                ),
            )
            cur.execute(
                """
                UPDATE response_requests
                   SET request_status='SUCCEEDED', dispatched_at=%s, completed_at=%s,
                       expires_at=%s, external_execution_id=%s, last_error=NULL, updated_at=NOW()
                 WHERE request_id=%s
                """,
                (now, now, expires_at, str(execution_id), row["request_id"]),
            )
        conn.commit()
    publish(RESULT_TOPIC, str(row["request_id"]), result)
    log.info("lab_response_succeeded request_id=%s target=%s expires_at=%s", row["request_id"], row["target_value"], expires_at.isoformat())


def execute_shuffle_webhook(row: dict[str, Any], payload: dict[str, Any]) -> None:
    if not SHUFFLE_WEBHOOK_URL:
        raise RuntimeError("SHUFFLE_WEBHOOK_URL is empty while SOAR_EXECUTION_MODE=SHUFFLE_WEBHOOK")
    body = json.dumps(payload, default=json_default).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if SHUFFLE_AUTH_HEADER and SHUFFLE_AUTH_VALUE:
        headers[SHUFFLE_AUTH_HEADER] = SHUFFLE_AUTH_VALUE
    req = urllib.request.Request(SHUFFLE_WEBHOOK_URL, data=body, headers=headers, method="POST")
    started = dt.datetime.now(dt.timezone.utc)
    execution_id = uuid.uuid4()
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            response_text = resp.read().decode("utf-8", errors="replace")
            if resp.status < 200 or resp.status >= 300:
                raise RuntimeError(f"Shuffle webhook returned HTTP {resp.status}")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Shuffle webhook HTTP {exc.code}: {detail[:500]}") from exc
    external_id = None
    try:
        parsed = json.loads(response_text) if response_text else {}
        if isinstance(parsed, dict):
            external_id = parsed.get("execution_id") or parsed.get("executionId") or parsed.get("id")
    except json.JSONDecodeError:
        parsed = {"raw": response_text[:2000]}
    with connect_db() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO response_executions(
                    execution_id,request_id,executor_mode,execution_status,external_execution_id,
                    request_payload,result_payload,started_at
                ) VALUES (%s,%s,'SHUFFLE_WEBHOOK','DISPATCHED',%s,%s::jsonb,%s::jsonb,%s)
                """,
                (execution_id, row["request_id"], external_id, json.dumps(payload, default=json_default), json.dumps(parsed), started),
            )
            cur.execute(
                """
                UPDATE response_requests
                   SET request_status='DISPATCHED', executor_mode='SHUFFLE_WEBHOOK', dispatched_at=%s,
                       external_execution_id=%s, last_error=NULL, updated_at=NOW()
                 WHERE request_id=%s
                """,
                (started, external_id or str(execution_id), row["request_id"]),
            )
        conn.commit()
    log.info("shuffle_dispatched request_id=%s webhook=%s", row["request_id"], SHUFFLE_WEBHOOK_URL)


def fail_request(row: dict[str, Any], error: Exception) -> None:
    text = f"{type(error).__name__}: {error}"[:2000]
    execution_id = uuid.uuid4()
    with connect_db() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO response_executions(
                    execution_id,request_id,executor_mode,execution_status,error_text,started_at,completed_at
                ) VALUES (%s,%s,%s,'FAILED',%s,NOW(),NOW())
                """,
                (execution_id, row["request_id"], SOAR_MODE, text),
            )
            cur.execute(
                """
                UPDATE response_requests
                   SET request_status='FAILED', last_error=%s, completed_at=NOW(), updated_at=NOW()
                 WHERE request_id=%s
                """,
                (text, row["request_id"]),
            )
        conn.commit()
    publish(
        RESULT_TOPIC,
        str(row["request_id"]),
        {"schema_version": "0.8.0", "request_id": str(row["request_id"]), "status": "FAILED", "executor_mode": SOAR_MODE, "error": text},
    )
    log.exception("response_failed request_id=%s", row["request_id"])


def expire_lab_controls() -> int:
    now = dt.datetime.now(dt.timezone.utc)
    with connect_db() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE temporary_controls
                   SET active=FALSE, deactivated_at=%s,
                       metadata=metadata || '{"expired_automatically":true}'::jsonb
                 WHERE active=TRUE AND expires_at<=%s
                 RETURNING request_id,control_id,target_value,expires_at
                """,
                (now, now),
            )
            rows = cur.fetchall()
            for item in rows:
                cur.execute(
                    """
                    UPDATE response_requests
                       SET request_status='EXPIRED', updated_at=NOW()
                     WHERE request_id=%s AND executor_mode='LAB_SIMULATOR'
                    """,
                    (item["request_id"],),
                )
        conn.commit()
    for item in rows:
        publish(
            RESULT_TOPIC,
            str(item["request_id"]),
            {
                "schema_version": "0.8.0",
                "request_id": str(item["request_id"]),
                "status": "EXPIRED",
                "executor_mode": "LAB_SIMULATOR",
                "control_id": str(item["control_id"]),
                "target_value": item["target_value"],
                "expires_at": item["expires_at"].isoformat(),
            },
        )
    return len(rows)



def recover_stale_dispatches() -> int:
    """Return interrupted DISPATCHING rows to the approved queue after 2 minutes."""
    with connect_db() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE response_requests
                   SET request_status='APPROVED_PENDING_DISPATCH',
                       last_error='Recovered stale DISPATCHING state after gateway restart',
                       updated_at=NOW()
                 WHERE request_status='DISPATCHING'
                   AND updated_at < NOW() - INTERVAL '2 minutes'
                 RETURNING request_id
                """
            )
            rows = cur.fetchall()
        conn.commit()
    return len(rows)

def worker_loop() -> None:
    recovered = recover_stale_dispatches()
    log.info("soar_worker_start mode=%s request_topic=%s result_topic=%s recovered=%s", SOAR_MODE, REQUEST_TOPIC, RESULT_TOPIC, recovered)
    while not stop_event.is_set():
        row = None
        try:
            expire_lab_controls()
            row = fetch_claimable()
            if row:
                payload = request_payload(row)
                publish(REQUEST_TOPIC, str(row["request_id"]), payload)
                if SOAR_MODE == "LAB_SIMULATOR":
                    execute_lab_simulator(row, payload)
                else:
                    execute_shuffle_webhook(row, payload)
                continue
        except Exception as exc:
            if row:
                try:
                    fail_request(row, exc)
                except Exception:
                    log.exception("failed_to_record_request_failure")
            else:
                log.exception("soar_worker_iteration_failed")
        stop_event.wait(POLL_INTERVAL_SECONDS)


class ShuffleCallback(BaseModel):
    request_id: uuid.UUID
    status: str = Field(pattern="^(SUCCEEDED|FAILED)$")
    external_execution_id: str | None = Field(default=None, max_length=250)
    result: dict[str, Any] = Field(default_factory=dict)
    expires_at: dt.datetime | None = None


@asynccontextmanager
async def lifespan(_: FastAPI):
    global worker_thread
    stop_event.clear()
    worker_thread = threading.Thread(target=worker_loop, name="soclab-soar-worker", daemon=True)
    worker_thread.start()
    yield
    stop_event.set()
    if worker_thread:
        worker_thread.join(timeout=5)
    global producer
    if producer is not None:
        try:
            producer.flush(timeout=5)
            producer.close(timeout=5)
        except Exception:
            pass
        producer = None


app = FastAPI(
    title="SOC Lab SOAR Gateway",
    version=APP_VERSION,
    description="Human-approved response dispatcher. LAB_SIMULATOR by default; optional Shuffle webhook mode.",
    lifespan=lifespan,
)


@app.get("/api/health")
def health():
    try:
        with connect_db() as conn, conn.cursor() as cur:
            cur.execute("SELECT 1")
            cur.fetchone()
    except Exception as exc:
        raise HTTPException(503, f"database unavailable: {type(exc).__name__}") from exc
    return {
        "status": "ok",
        "version": APP_VERSION,
        "soar_policy_version": SOAR_POLICY_VERSION,
        "execution_mode": SOAR_MODE,
        "shuffle_webhook_configured": bool(SHUFFLE_WEBHOOK_URL),
        "safety_scope": "LAB_ONLY_TEMPORARY_RESPONSE",
    }


@app.post("/api/v1/shuffle/callback")
def shuffle_callback(body: ShuffleCallback, x_soc_lab_callback_token: str | None = Header(default=None)):
    if x_soc_lab_callback_token != CALLBACK_TOKEN:
        raise HTTPException(401, "invalid callback token")
    completed = dt.datetime.now(dt.timezone.utc)
    with connect_db() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT request_id,requested_ttl_seconds,request_status FROM response_requests WHERE request_id=%s FOR UPDATE",
                (body.request_id,),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(404, "response request not found")
            if row["request_status"] not in {"DISPATCHED", "DISPATCHING"}:
                raise HTTPException(409, f"request is in state {row['request_status']}")
            expires_at = body.expires_at
            if body.status == "SUCCEEDED" and expires_at is None:
                expires_at = completed + dt.timedelta(seconds=int(row["requested_ttl_seconds"]))
            cur.execute(
                """
                UPDATE response_executions
                   SET execution_status=%s, external_execution_id=COALESCE(%s,external_execution_id),
                       result_payload=%s::jsonb, completed_at=%s
                 WHERE request_id=%s AND executor_mode='SHUFFLE_WEBHOOK' AND execution_status='DISPATCHED'
                """,
                (body.status, body.external_execution_id, json.dumps(body.result), completed, body.request_id),
            )
            last_error = None
            if body.status == "FAILED":
                last_error = str(body.result.get("error") or "Shuffle workflow reported failure")[:2000]
            cur.execute(
                """
                UPDATE response_requests
                   SET request_status=%s, external_execution_id=COALESCE(%s,external_execution_id),
                       completed_at=%s, expires_at=%s, last_error=%s, updated_at=NOW()
                 WHERE request_id=%s
                """,
                (body.status, body.external_execution_id, completed, expires_at, last_error, body.request_id),
            )
        conn.commit()
    result = {
        "schema_version": "0.8.0",
        "request_id": str(body.request_id),
        "status": body.status,
        "executor_mode": "SHUFFLE_WEBHOOK",
        "external_execution_id": body.external_execution_id,
        "expires_at": expires_at.isoformat() if expires_at else None,
        "result": body.result,
    }
    publish(RESULT_TOPIC, str(body.request_id), result)
    return {"accepted": True, **result}


@app.post("/api/v1/maintenance/expire")
def expire_now():
    return {"expired_controls": expire_lab_controls()}
