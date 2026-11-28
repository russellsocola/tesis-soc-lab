import importlib.util
import sqlite3
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from uuid import uuid4

from tools.tests import test_notification_ses_configuration_set  # Provides offline SDK stubs.


ROOT = Path(__file__).resolve().parents[2]
GATEWAY = ROOT / "services" / "notification_gateway"


class TestApp:
    def __init__(self, **kwargs):
        pass

    def route(self, *args, **kwargs):
        return lambda handler: handler

    get = post = on_event = route


def load_gateway():
    spec = importlib.util.spec_from_file_location("notification_gateway_under_test", GATEWAY / "app.py")
    gateway = importlib.util.module_from_spec(spec)
    modules = {
        "fastapi": SimpleNamespace(FastAPI=TestApp, HTTPException=RuntimeError, Query=lambda *a, **k: None),
        "kafka": SimpleNamespace(KafkaConsumer=Mock, KafkaProducer=Mock),
        "pydantic": SimpleNamespace(BaseModel=object, Field=lambda **kwargs: None),
        "storage": SimpleNamespace(connection=None, recent=None),
    }
    with patch.dict(sys.modules, modules):
        spec.loader.exec_module(gateway)
    return gateway


class Cursor:
    def __init__(self, connection):
        self.connection = connection

    @contextmanager
    def cursor(self):
        yield self

    def execute(self, sql, params):
        values = [value.isoformat() if isinstance(value, datetime) else value for value in params]
        self.result = self.connection.execute(sql.replace("%s", "?").replace("::jsonb", ""), values)

    def fetchone(self):
        return self.result.fetchone()


class NotificationDispatchTests(unittest.TestCase):
    def setUp(self):
        self.uri = f"file:{uuid4()}?mode=memory&cache=shared"
        self.anchor = sqlite3.connect(self.uri, uri=True)
        self.addCleanup(self.anchor.close)
        schema = (ROOT / "infra/platform/postgres/init/008_notification_schema.sql").read_text(encoding="utf-8")
        tables = schema[schema.index("CREATE TABLE IF NOT EXISTS notification_requests"):schema.index("CREATE INDEX")]
        self.anchor.executescript(tables.replace("'{}'::jsonb", "'{}'"))
        self.anchor.execute("ALTER TABLE notification_requests ADD COLUMN acceptance_source TEXT")
        self.gateway = load_gateway()
        self.gateway.connection = self.connection
        self.gateway.EXECUTION_MODE = "LAB_SIMULATOR"
        self.gateway.KAFKA_ENABLED = False

    @contextmanager
    def connection(self):
        conn = sqlite3.connect(self.uri, uri=True)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield Cursor(conn)
        finally:
            conn.close()

    def item(self):
        fields = dict(trace_id="trace", priority_result_id="priority", channel="EMAIL",
                      recipient="test@example.invalid", recipient_alias="TEST",
                      priority="HIGH", priority_score=0.9, force=False)
        return SimpleNamespace(**fields, model_dump=lambda: fields)

    def test_two_concurrent_requests_dispatch_once(self):
        entered = threading.Event()
        release = threading.Event()

        def send(**kwargs):
            entered.set()
            if not release.wait(5):
                raise AssertionError("test did not release provider")
            return self.gateway.ProviderResult(True, "LAB_SIMULATOR", "lab-single")

        provider = Mock()
        provider.send_email.side_effect = send
        self.gateway._provider = lambda: provider
        with ThreadPoolExecutor(max_workers=2) as executor:
            first = executor.submit(self.gateway.dispatch, self.item())
            try:
                self.assertTrue(entered.wait(5))
                second = executor.submit(self.gateway.dispatch, self.item()).result(timeout=5)
                self.assertEqual(second["status"], "SUPPRESSED_DUPLICATE")
                self.assertEqual(second["original_status"], "DISPATCHING")
            finally:
                release.set()
            result = first.result(timeout=5)
        self.assertEqual(result["status"], "PROVIDER_ACCEPTED")
        self.assertEqual(result["notification_id"], second["dedupe_of"])
        self.assertEqual(provider.send_email.call_count, 1)
        self.assertEqual(self.anchor.execute("SELECT COUNT(*) FROM notification_attempts").fetchone()[0], 1)

    def test_uncertain_outcome_is_persisted_and_never_auto_retried(self):
        provider = Mock()
        provider.send_email.side_effect = TimeoutError()
        self.gateway._provider = lambda: provider
        with self.assertLogs("notification-gateway", level="ERROR"):
            first = self.gateway.dispatch(self.item())
        second = self.gateway.dispatch(self.item())
        self.assertEqual(first["status"], "OUTCOME_UNKNOWN")
        self.assertEqual(second["original_status"], "OUTCOME_UNKNOWN")
        self.assertEqual(provider.send_email.call_count, 1)
        self.assertEqual(self.anchor.execute("SELECT status FROM notification_attempts").fetchone()[0], "OUTCOME_UNKNOWN")

    def test_explicit_provider_failure_remains_controlled(self):
        provider = Mock()
        provider.send_email.return_value = self.gateway.ProviderResult(
            False, "LAB_SIMULATOR", None, "REJECTED"
        )
        self.gateway._provider = lambda: provider
        result = self.gateway.dispatch(self.item())
        self.assertEqual(result["status"], "FAILED_CONTROLLED")
        self.assertEqual(result["error_code"], "REJECTED")


    def test_accepted_duplicate_replays_durable_result(self):
        provider = Mock()
        provider.send_email.return_value = self.gateway.ProviderResult(True, "LAB_SIMULATOR", "lab-original")
        self.gateway._provider = lambda: provider
        first = self.gateway.dispatch(self.item())
        replay = self.gateway.dispatch(self.item())
        self.assertEqual(replay["status"], "SUPPRESSED_DUPLICATE")
        self.assertEqual(replay["original_status"], first["status"])
        for field in ("notification_id", "trace_id", "priority", "channel", "provider",
                      "provider_message_id", "policy_version", "dispatch_latency_ms", "error_code"):
            self.assertEqual(replay[field], first[field], field)
        self.assertEqual(provider.send_email.call_count, 1)

    def test_provider_accepts_but_result_commit_is_lost(self):
        provider = Mock()
        provider.send_email.return_value = self.gateway.ProviderResult(True, "AWS_SES", "lost-message")
        self.gateway._provider = lambda: provider
        self.gateway.EXECUTION_MODE = "AWS_SES"
        self.gateway.FROM_EMAIL = "test@example.invalid"

        @contextmanager
        def lose_final_commit():
            with self.connection() as cursor:
                yield cursor
                if provider.send_email.called:
                    raise RuntimeError("database lost")
        self.gateway.connection = lose_final_commit
        with self.assertRaisesRegex(RuntimeError, "database lost"):
            self.gateway.dispatch(self.item())

        self.gateway.connection = self.connection
        replay = self.gateway.dispatch(self.item())
        self.assertEqual(replay["original_status"], "DISPATCHING")
        self.assertIsNone(replay["provider_message_id"])
        self.assertEqual(provider.send_email.call_count, 1)
        self.assertEqual(provider.send_email.call_args.kwargs["notification_id"], replay["notification_id"])
