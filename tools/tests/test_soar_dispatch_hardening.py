import datetime as dt
import importlib.util
import json
import re
import sqlite3
import sys
import tempfile
import unittest
import urllib.error
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

SERVICE = Path(__file__).resolve().parents[2] / "services" / "soar_gateway"
TOKEN = "synthetic-callback-value"


class HttpError(Exception):
    def __init__(self, status_code, detail):
        self.status_code = status_code
        super().__init__(detail)


def load_gateway():
    spec = importlib.util.spec_from_file_location("soar_under_test", SERVICE / "app.py")
    module = importlib.util.module_from_spec(spec)
    api = Mock()
    api.return_value.get.side_effect = lambda *a: lambda f: f
    api.return_value.post.side_effect = lambda *a: lambda f: f
    stubs = {
        "fastapi": SimpleNamespace(FastAPI=api, HTTPException=HttpError, Header=lambda default: default),
        "pydantic": SimpleNamespace(BaseModel=object, Field=lambda **kw: kw.get("default")),
        "psycopg": Mock(), "psycopg.rows": Mock(), "kafka": Mock(),
    }
    with patch.dict(sys.modules, stubs), patch.object(sys, "path", [str(SERVICE), *sys.path]):
        spec.loader.exec_module(module)
    return module


class Cursor:
    # SQLite exercises handler persistence and ordering. PostgreSQL SQL has a separate test.
    def __init__(self, db):
        self.cursor = db.cursor()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.cursor.close()

    def execute(self, sql, args=()):
        sql = re.sub(r" FOR UPDATE(?: OF r SKIP LOCKED)?", "", sql)
        sql = sql.replace("NOW() - INTERVAL '2 minutes'", "'2026-01-01'")
        sql = sql.replace("NOW()", "CURRENT_TIMESTAMP").replace("::jsonb", "").replace("%s", "?")
        self.cursor.execute(sql, tuple(
            v.isoformat() if isinstance(v, dt.datetime) else str(v) if isinstance(v, uuid.UUID) else v
            for v in args
        ))

    @property
    def rowcount(self):
        return self.cursor.rowcount

    @staticmethod
    def decode(row):
        if row is None:
            return None
        item = dict(row)
        for key in ("created_at", "requested_at", "approved_at", "expires_at"):
            if item.get(key):
                item[key] = dt.datetime.fromisoformat(item[key])
        for key in ("request_payload", "result_payload"):
            if item.get(key):
                item[key] = json.loads(item[key])
        return item

    def fetchone(self):
        return self.decode(self.cursor.fetchone())

    def fetchall(self):
        return [self.decode(row) for row in self.cursor.fetchall()]


class SoarDispatchTests(unittest.TestCase):
    def setUp(self):
        self.app = load_gateway()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "soar.db"
        self.request_id = uuid.uuid4()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript("""
                CREATE TABLE response_requests (
                    request_id,priority_result_id,case_id,requested_by_action_id,requested_action,
                    target_type,target_value,requested_ttl_seconds,approval_workflow_version,
                    request_status,executor_mode,dispatch_attempts,created_at,updated_at,
                    external_execution_id,completed_at,dispatched_at,last_error,expires_at
                );
                CREATE TABLE response_executions (
                    execution_id PRIMARY KEY,request_id,executor_mode,execution_status,
                    request_payload,result_payload DEFAULT '{}',external_execution_id,error_text,
                    started_at,completed_at
                );
                CREATE TABLE temporary_controls (
                    control_id,request_id UNIQUE,execution_id,control_type,target_type,target_value,
                    active,activated_at,expires_at,deactivated_at,metadata
                );
                CREATE TABLE priority_results (result_id,trace_id,ioc_id);
                CREATE TABLE analyst_actions (action_id,analyst_alias,action_at);
                CREATE TABLE response_approvals (decision_id,request_id,decision,analyst_alias,decided_at);
                INSERT INTO priority_results VALUES ('priority','trace','ioc');
                INSERT INTO analyst_actions VALUES ('action','analyst','2026-01-01T00:00:00+00:00');
            """)
            db.execute("""
                INSERT INTO response_requests VALUES (?,'priority','case','action','TEMP_BLOCK_IP',
                    'ipv4','203.0.113.9',30,'lab','APPROVED_PENDING_DISPATCH',NULL,0,
                    '2026-01-01T00:00:00+00:00','2026-01-01',NULL,NULL,NULL,NULL,NULL)
            """, (str(self.request_id),))
            db.execute("INSERT INTO response_approvals VALUES ('decision',?,'APPROVE_RESPONSE','approver','2026-01-01T00:00:01+00:00')",
                       (str(self.request_id),))
        self.producer = MagicMock()
        self.http = MagicMock()
        self.http.return_value.__enter__.return_value.status = 200
        self.http.return_value.__enter__.return_value.read.return_value = b'{"execution_id":"shuffle-1"}'
        for obj, values in ((self.app, dict(connect_db=self.connect, callback_token=lambda: TOKEN,
                                            SOAR_MODE="SHUFFLE_WEBHOOK", get_producer=lambda: self.producer,
                                            SHUFFLE_WEBHOOK_URL="http://example.invalid/workflow")),
                            (self.app.urllib.request, dict(urlopen=self.http))):
            patcher = patch.multiple(obj, **values)
            patcher.start()
            self.addCleanup(patcher.stop)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path)
        try:
            with db:
                db.row_factory = sqlite3.Row
                db.execute("BEGIN IMMEDIATE")
                yield SimpleNamespace(cursor=lambda: Cursor(db), commit=db.commit)
        finally:
            db.close()

    def dispatch(self, row):
        self.app.execute_shuffle_webhook(row, self.app.audit_payload(row))

    def callback(self, status="SUCCEEDED", result=None, **fields):
        body = dict(request_id=self.request_id, status=status,
                    result={"lab_only": True} if result is None else result,
                    external_execution_id=None, expires_at=None)
        return self.app.shuffle_callback(SimpleNamespace(**(body | fields)), TOKEN)

    def snapshot(self):
        with self.connect() as db, db.cursor() as cur:
            cur.execute("SELECT * FROM response_requests")
            request = cur.fetchone()
            cur.execute("SELECT * FROM response_executions")
            return request, cur.fetchall()

    def state(self, status):
        request, executions = self.snapshot()
        self.assertEqual(request["request_status"], status)
        self.assertEqual([e["execution_status"] for e in executions], [status])
        return request, executions[0]

    def recover(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE response_requests SET updated_at='2025-01-01'")
        self.assertEqual(self.app.recover_stale_dispatches(), 1)
        self.state("OUTCOME_UNKNOWN")
        self.assertIsNone(self.app.fetch_claimable())

    def test_two_workers_claim_once(self):
        with ThreadPoolExecutor(2) as pool:
            claims = list(pool.map(lambda _: self.app.fetch_claimable(), range(2)))
        self.assertEqual(sum(row is not None for row in claims), 1)
        self.state("DISPATCHING")

    def test_normal_callback_and_ttl(self):
        row = self.app.fetch_claimable()
        self.dispatch(row)
        self.state("DISPATCHED")
        result = self.callback(external_execution_id="shuffle-1")
        request, execution = self.state("SUCCEEDED")
        self.assertEqual(result["execution_id"], str(row["execution_id"]))
        self.assertEqual(result["case_id"], "case")
        self.assertEqual(result["approval"]["action_id"], "action")
        self.assertEqual(request["external_execution_id"], "shuffle-1")
        self.assertEqual(request["expires_at"] - dt.datetime.fromisoformat(execution["completed_at"]),
                         dt.timedelta(seconds=30))

    def assert_early_callback_wins(self, status):
        response = self.http.return_value

        def early(*args, **kwargs):
            self.state("DISPATCHING")
            self.callback(status)
            return response

        self.http.side_effect = early
        self.dispatch(self.app.fetch_claimable())
        self.state(status)
        self.assertEqual(self.producer.send.call_count, 1)

    def test_early_success(self):
        self.assert_early_callback_wins("SUCCEEDED")

    def test_early_failure(self):
        self.assert_early_callback_wins("FAILED")

    def test_duplicate_and_incompatible_terminal_callback(self):
        self.dispatch(self.app.fetch_claimable())
        self.callback()
        before = self.snapshot()
        self.assertTrue(self.callback()["duplicate"])
        with self.assertRaises(HttpError) as caught:
            self.callback("FAILED")
        self.assertEqual(caught.exception.status_code, 409)
        self.assertEqual(before, self.snapshot())
        self.assertEqual(self.producer.send.call_count, 1)

    def test_crash_before_http(self):
        self.app.fetch_claimable()
        self.recover()
        self.http.assert_not_called()

    def test_crash_after_acceptance_and_late_reconciliation(self):
        row = self.app.fetch_claimable()
        with patch.object(self.app, "record_dispatch", side_effect=RuntimeError("database offline")):
            with self.assertRaises(RuntimeError):
                self.dispatch(row)
        self.recover()
        self.callback()
        self.state("SUCCEEDED")
        self.http.assert_called_once()

    def test_timeout_is_uncertain(self):
        self.http.side_effect = TimeoutError(TOKEN)
        self.dispatch(self.app.fetch_claimable())
        self.state("OUTCOME_UNKNOWN")
        self.assertIsNone(self.app.fetch_claimable())

    def test_explicit_http_rejection(self):
        self.http.side_effect = urllib.error.HTTPError("http://example.invalid", 401, TOKEN, None, None)
        self.dispatch(self.app.fetch_claimable())
        request, _ = self.state("FAILED")
        self.assertEqual(request["last_error"], "Shuffle HTTP 401")

    def test_kafka_failures_do_not_undo_dispatch_or_callback(self):
        row = self.app.fetch_claimable()
        self.producer.send.side_effect = RuntimeError(TOKEN)
        with self.assertLogs(self.app.log, level="WARNING") as logs:
            self.app.publish(self.app.REQUEST_TOPIC, str(self.request_id), self.app.audit_payload(row))
            self.dispatch(row)
            self.callback()
        self.state("SUCCEEDED")
        self.assertEqual(self.producer.send.call_count, 2)
        self.assertNotIn(TOKEN, "\n".join(logs.output))

    def test_only_private_http_payload_contains_token(self):
        row = self.app.fetch_claimable()
        self.app.publish(self.app.REQUEST_TOPIC, str(self.request_id), self.app.audit_payload(row))
        self.dispatch(row)
        self.assertEqual(json.loads(self.http.call_args.args[0].data)["callback"]["token"], TOKEN)
        result = self.callback(result={"token": TOKEN, "echo": [TOKEN]})
        kafka = [call.kwargs["value"] for call in self.producer.send.call_args_list]
        self.assertNotIn(TOKEN, json.dumps([result, self.snapshot(), kafka], default=str))
        self.assertNotIn("callback", kafka[0])

    def test_simulator_still_creates_exactly_one_temporary_control(self):
        self.app.SOAR_MODE = "LAB_SIMULATOR"
        row = self.app.fetch_claimable()
        for _ in range(2):
            self.app.execute_lab_simulator(row, self.app.audit_payload(row))
        self.state("SUCCEEDED")
        with self.connect() as db, db.cursor() as cur:
            cur.execute("SELECT * FROM temporary_controls")
            control, = cur.fetchall()
        self.assertEqual(control["active"], 1)
        self.assertEqual(control["expires_at"] - dt.datetime.fromisoformat(control["activated_at"]),
                         dt.timedelta(seconds=30))
        self.http.assert_not_called()
