from __future__ import annotations

import os
import time
from contextlib import contextmanager
from typing import Any, Iterator

import psycopg
from psycopg.rows import dict_row


def _conninfo() -> str:
    host = os.getenv("POSTGRES_HOST", "postgres")
    port = os.getenv("POSTGRES_PORT", "5432")
    db = os.getenv("POSTGRES_DB", "soclab")
    user = os.getenv("POSTGRES_USER", "soclab")
    password = os.getenv("POSTGRES_PASSWORD", "soclab_dev_only")
    return f"host={host} port={port} dbname={db} user={user} password={password}"


@contextmanager
def connection(retries: int = 20, delay_s: float = 1.0) -> Iterator[psycopg.Connection]:
    last: Exception | None = None
    for _ in range(retries):
        try:
            conn = psycopg.connect(_conninfo(), row_factory=dict_row)
            break
        except psycopg.OperationalError as exc:
            last = exc
            time.sleep(delay_s)
    else:
        assert last is not None
        raise last
    with conn:
        yield conn


def recent(limit: int = 20) -> list[dict[str, Any]]:
    limit = max(1, min(int(limit), 100))
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT notification_id, trace_id, priority, channel, provider, recipient_alias,
                       status, requested_at, completed_at, dispatch_latency_ms, provider_message_id,
                       error_code, delivery_status, delivery_latency_ms, last_provider_event,
                       last_provider_event_at, sent_at, delivered_at, bounced_at, complained_at,
                       delivery_delayed_at, acceptance_source, reconciled_event_id, reconciled_at
                  FROM v_notification_delivery_facts
              ORDER BY requested_at DESC
                 LIMIT %s
                """,
                (limit,),
            )
            return list(cur.fetchall())
