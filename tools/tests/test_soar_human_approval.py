import datetime as dt
import importlib.util
import sys
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

DIRECTORY = Path(__file__).resolve().parents[2] / "services" / "analyst_console"
ALERT, CASE, REQUEST = (uuid.uuid4() for _ in range(3))
STAMP = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)


class HttpError(Exception):
    def __init__(self, status_code, detail):
        self.status_code = status_code
        super().__init__(detail)


class ResponseApprovalTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("console_approval_test", DIRECTORY / "app.py")
        self.app = importlib.util.module_from_spec(spec)
        api = Mock()
        for method in ("get", "post"):
            getattr(api.return_value, method).side_effect = lambda *a: lambda f: f
        stubs = {
            "fastapi": SimpleNamespace(FastAPI=api, HTTPException=HttpError, Request=object,
                                       Query=lambda **kw: kw.get("default")),
            "fastapi.responses": Mock(), "fastapi.staticfiles": Mock(), "psycopg": Mock(),
            "psycopg.rows": Mock(), "pydantic": SimpleNamespace(BaseModel=object, Field=lambda **kw: None),
        }
        with patch.dict(sys.modules, stubs), patch.object(sys, "path", [str(DIRECTORY), *sys.path]):
            spec.loader.exec_module(self.app)
        self.db, self.cursor = MagicMock(), MagicMock()
        self.db.__enter__.return_value = self.db
        self.db.cursor.return_value.__enter__.return_value = self.cursor
        self.cursor.rowcount = 1
        patcher = patch.object(self.app, "connect", return_value=self.db)
        patcher.start()
        self.addCleanup(patcher.stop)

    def decide(self, action, current="PENDING_APPROVAL", alias="approver", note="Lab evidence reviewed"):
        row = {"request_status": current, "requested_by_alias": "requester"} if current else None
        self.cursor.fetchone.side_effect = [{"case_id": CASE}, row, {"decided_at": STAMP}]
        return self.app.decide_response(ALERT, REQUEST, SimpleNamespace(
            action_type=action, analyst_alias=alias, note=note,
        ))

    def assert_error(self, code, fn):
        with self.assertRaises(HttpError) as caught:
            fn()
        self.assertEqual(caught.exception.status_code, code)
        self.db.commit.assert_not_called()
        self.assertTrue(all(call.args[0].strip().startswith("SELECT") for call in self.cursor.execute.call_args_list))

    def request(self, status):
        self.cursor.fetchone.side_effect = [
            {"ioc_type": "ipv4", "normalized_value": "203.0.113.9"},
            {"case_id": CASE, "current_status": status},
            None,
        ]
        body = SimpleNamespace(action_type="REQUEST_RESPONSE", analyst_alias="requester",
                               note="Lab request", response_action="TEMP_BLOCK_IP", ttl_seconds=30)
        return self.app.create_action(ALERT, body, SimpleNamespace(client=None, headers={}))

    def test_request_from_validated_is_pending_only(self):
        result = self.request("VALIDATED")
        self.assertEqual(result["request_status"], "PENDING_APPROVAL")
        self.assertEqual(result["status_before"], "VALIDATED")
        self.assertEqual(result["status_after"], "RESPONSE_REQUESTED")
        insert = next(call.args[0] for call in self.cursor.execute.call_args_list
                      if "INSERT INTO response_requests" in call.args[0])
        self.assertIn("'PENDING_APPROVAL'", insert)
        self.assertNotIn("APPROVED_PENDING_DISPATCH", insert)

    def test_new_case_cannot_request_response(self):
        self.assert_error(409, lambda: self.request("NEW"))

    def test_approved_audit_is_linked_and_committed(self):
        result = self.decide("APPROVE_RESPONSE")
        self.assertEqual(result["request_status"], "APPROVED_PENDING_DISPATCH")
        self.assertEqual(result["request_id"], str(REQUEST))
        self.assertEqual(result["decided_by_alias"], "approver")
        self.assertEqual(result["decision_note"], "Lab evidence reviewed")
        self.assertEqual(result["decided_at"], STAMP.isoformat())
        self.assertIn("INSERT INTO response_approvals", self.cursor.execute.call_args_list[2].args[0])
        self.db.commit.assert_called_once()

    def test_rejection_is_terminal_and_audited(self):
        result = self.decide("REJECT_RESPONSE")
        self.assertEqual(result["decision"], "REJECT_RESPONSE")
        self.assertEqual(result["request_status"], "REJECTED")
        self.db.commit.assert_called_once()

    def test_duplicate_approval(self):
        self.assert_error(409, lambda: self.decide("APPROVE_RESPONSE", "APPROVED_PENDING_DISPATCH"))

    def test_duplicate_rejection(self):
        self.assert_error(409, lambda: self.decide("REJECT_RESPONSE", "REJECTED"))

    def test_approval_after_rejection(self):
        self.assert_error(409, lambda: self.decide("APPROVE_RESPONSE", "REJECTED"))

    def test_rejection_after_approval(self):
        self.assert_error(409, lambda: self.decide("REJECT_RESPONSE", "APPROVED_PENDING_DISPATCH"))

    def test_unknown_request(self):
        self.assert_error(404, lambda: self.decide("APPROVE_RESPONSE", None))

    def test_request_lookup_is_scoped_to_alert_and_case(self):
        self.assert_error(404, lambda: self.decide("APPROVE_RESPONSE", None))
        sql, params = self.cursor.execute.call_args.args
        self.assertIn("r.priority_result_id=%s AND r.case_id=%s", sql)
        self.assertEqual(params, (REQUEST, ALERT, CASE))

    def test_same_alias_cannot_approve(self):
        self.assert_error(400, lambda: self.decide("APPROVE_RESPONSE", alias=" REQUESTER "))

    def test_decision_requires_note(self):
        self.assert_error(400, lambda: self.decide("APPROVE_RESPONSE", note="   "))

    def test_rejection_requires_explicit_alias(self):
        self.assert_error(400, lambda: self.decide("REJECT_RESPONSE", alias=" "))
