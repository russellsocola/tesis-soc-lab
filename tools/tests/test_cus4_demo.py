from copy import deepcopy
from datetime import datetime
import importlib.util
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

from tools import cus4_demo as demo


RESULT = "11111111-1111-4111-8111-111111111111"
TRACE = "22222222-2222-4222-8222-222222222222"
IOC = "33333333-3333-4333-8333-333333333333"
OTHER = "44444444-4444-4444-8444-444444444444"
CASE = "55555555-5555-4555-8555-555555555555"
STARTED = datetime.fromisoformat("2026-11-28T12:00:00+00:00")
AFTER = "2026-11-28T12:00:02+00:00"


def initial_detail():
    ids = {"result_id": RESULT, "trace_id": TRACE, "ioc_id": IOC}
    priority = {"score": 65.1, "level": "HIGH", "policy_version": "lab",
                "component_points": {"wazuh": 10, "random_forest": 24, "mini_batch_kmeans": 17,
                                     "freshness": 10, "frequency": 4.1}}
    payload = {**ids, "wazuh_event_id": "123.456", "normalized_value": "203.0.113.51",
               "priority": priority, "inputs": {
                   "wazuh": {"rule_id": "5712", "rule_level": 10, "rule_description": "sshd correlated"},
                   "random_forest": {"result_id": "rf-result", "predicted_class": "malicious",
                                     "malicious_probability": 0.75, "model_version": "rf-seed"},
                   "mini_batch_kmeans": {"result_id": "mbk-result", "cluster_id": 0,
                                         "distance_to_centroid": 1.25, "anomaly_signal": 0.5, "model_version": "mbk-seed"},
                }}
    return {"alert": {**ids, "normalized_value": "203.0.113.51", "result_payload": payload,
                      "priority_level": "HIGH", "priority_score": 65.1, "policy_version": "lab",
                      "rf_result_id": "rf-result", "cluster_result_id": "mbk-result", "wazuh_rule_level": 10,
                      "rf_probability": 0.75, "mbk_anomaly_signal": 0.5,
                      "workflow_status": "NEW", "case_id": None, "closed_at": None},
            "actions": [], "response_requests": [], "response_executions": [], "temporary_controls": []}


def recorded(before, action="VALIDATE"):
    after = deepcopy(before)
    status = demo.TARGETS[action]
    after["alert"].update(case_id=CASE, workflow_status=status,
                          closed_at=AFTER if status == "FALSE_POSITIVE" else None)
    after["actions"].append({"action_id": "new-action", "analyst_alias": "n1-laboratorio",
                             "action_type": action, "status_before": "NEW", "status_after": status,
                             "note": "Se revisaron las senales de laboratorio", "action_at": AFTER,
                             "workflow_version": "hitl-0.1.0-lab", "source": "SOC_ANALYST_CONSOLE",
                             "metadata": {"soar_executed": False, "soar_request_created": False}})
    return after


def sql_detail(detail):
    sql = deepcopy(detail)
    for item in sql["actions"]:
        item.update(case_id=sql["alert"]["case_id"], priority_result_id=sql["alert"]["result_id"])
    return sql


class Cus4DemoTests(unittest.TestCase):
    def setUp(self):
        self.initial = initial_detail()
        self.before = demo.baseline(self.initial, self.initial, self.initial["alert"])

    def test_high_alert_can_be_used(self):
        self.assertEqual(self.before["evidence"]["priority"]["level"], "HIGH")
        self.assertEqual(self.before["action_ids"], set())

    def test_high_and_critical_preserve_real_level_and_score(self):
        for level, score in (("HIGH", 65.1), ("CRITICAL", 86.10)):
            with self.subTest(level=level):
                detail = initial_detail()
                alert = detail["alert"]
                alert.update(priority_level=level, priority_score=score)
                alert["result_payload"]["priority"].update(level=level, score=score)
                original = deepcopy(detail)
                priority = demo.baseline(detail, deepcopy(detail), alert)["evidence"]["priority"]
                self.assertEqual((priority["level"], priority["score"]), (level, score))
                self.assertEqual(detail, original)

    def test_medium_and_low_alerts_are_no_go(self):
        for level in ("MEDIUM", "LOW"):
            with self.subTest(level=level):
                detail = initial_detail()
                alert = detail["alert"]
                alert["priority_level"] = alert["result_payload"]["priority"]["level"] = level
                original = deepcopy(detail)
                with self.assertRaisesRegex(ValueError, f"prioridad minima requerida: HIGH.*{level}"):
                    demo.baseline(detail, detail, alert)
                self.assertEqual(detail, original)

    def test_target_query_is_run_scoped_and_does_not_filter_by_priority(self):
        import soclab

        with patch.object(soclab, "_cus2_postgres", return_value="") as query:
            self.assertIsNone(soclab._cus4_target("cus4-acde", "203.0.113.51", "001", STARTED))
        sql = query.call_args.args[0]
        self.assertIn(")='cus4-acde'", sql)
        self.assertIn("i.normalized_value='203.0.113.51'", sql)
        self.assertIn("e.agent_id='001'", sql)
        self.assertIn(f"e.observed_at >= '{STARTED.isoformat()}'", sql)
        self.assertNotIn("priority_level", sql)

    def test_fresh_validate_matches_api_and_sql(self):
        after = recorded(self.initial)
        action = demo.fresh_action(self.before, after, STARTED)
        self.assertEqual(action["status_after"], "VALIDATED")
        demo.compare_sql(self.before, after, sql_detail(after), action, STARTED)

    def test_fresh_escalate(self):
        after = recorded(self.initial, "ESCALATE")
        action = demo.fresh_action(self.before, after, STARTED)
        self.assertEqual(action["status_after"], "ESCALATED")
        demo.compare_sql(self.before, after, sql_detail(after), action, STARTED)

    def test_manual_false_positive_requires_close_and_is_optional(self):
        after = recorded(self.initial, "MARK_FALSE_POSITIVE")
        with self.assertRaisesRegex(ValueError, "fuera del escenario"):
            demo.fresh_action(self.before, after, STARTED)
        action = demo.fresh_action(self.before, after, STARTED, false_positive=True)
        self.assertEqual(action["status_after"], "FALSE_POSITIVE")
        demo.compare_sql(self.before, after, sql_detail(after), action, STARTED, false_positive=True)
        after["alert"]["closed_at"] = None
        with self.assertRaisesRegex(ValueError, "Timestamp ausente"):
            demo.fresh_action(self.before, after, STARTED, false_positive=True)

    def test_historical_action_cannot_pass(self):
        after = recorded(self.initial)
        after["actions"][0]["action_at"] = STARTED.isoformat()
        with self.assertRaisesRegex(ValueError, "historica"):
            demo.fresh_action(self.before, after, STARTED)
        self.before["action_ids"] = {"new-action"}
        self.assertIsNone(demo.fresh_action(self.before, after, STARTED))

    def test_other_priority_result_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "priority_result_id"):
            demo.baseline(self.initial, self.initial, {**self.initial["alert"], "result_id": OTHER})

    def test_other_trace_or_ioc_is_rejected(self):
        for key in ("trace_id", "ioc_id"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "distinto"):
                demo.baseline(self.initial, self.initial, {**self.initial["alert"], key: OTHER})

    def test_empty_alias_is_rejected(self):
        after = recorded(self.initial)
        after["actions"][0]["analyst_alias"] = " "
        with self.assertRaisesRegex(ValueError, "alias"):
            demo.fresh_action(self.before, after, STARTED)

    def test_empty_note_is_rejected(self):
        after = recorded(self.initial)
        after["actions"][0]["note"] = " "
        with self.assertRaisesRegex(ValueError, "Motivo obligatorio"):
            demo.fresh_action(self.before, after, STARTED)

    def test_existing_automated_smoke_is_rejected(self):
        after = recorded(self.initial)
        after["actions"][0]["analyst_alias"] = "soclab-test-offline"
        with self.assertRaisesRegex(ValueError, "smoke automatizado"):
            demo.fresh_action(self.before, after, STARTED)

    def test_changed_analytical_evidence_fails(self):
        after = recorded(self.initial)
        alert = after["alert"]
        alert["priority_score"] = alert["result_payload"]["priority"]["score"] = 66
        with self.assertRaisesRegex(ValueError, demo.EVIDENCE_ERROR):
            demo.fresh_action(self.before, after, STARTED)

    def test_soar_requests_executions_and_controls_fail(self):
        for collection, id_field in demo.EFFECTS.items():
            after = recorded(self.initial)
            after[collection].append({id_field: "new"})
            with self.subTest(collection=collection), self.assertRaisesRegex(ValueError, collection):
                demo.fresh_action(self.before, after, STARTED)

    def test_sql_action_of_another_alert_or_case_is_rejected(self):
        after = recorded(self.initial)
        action = demo.fresh_action(self.before, after, STARTED)
        for field in ("priority_result_id", "case_id"):
            sql = sql_detail(after)
            sql["actions"][0][field] = OTHER
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, field):
                demo.compare_sql(self.before, after, sql, action, STARTED)

    def test_cli_reads_only_and_requires_manual_confirmation(self):
        import soclab

        alert = self.initial["alert"]
        alert.update(priority_level="CRITICAL", priority_score=86.10)
        alert["result_payload"]["priority"].update(level="CRITICAL", score=86.10)
        after = recorded(self.initial)
        api = Mock(side_effect=[self.initial, after, after])
        sql = Mock(side_effect=[self.initial, sql_detail(after)])
        inject = Mock()
        args = SimpleNamespace(agent_name=None, timeout=1, alert_timeout=1, false_positive=False)
        with patch.multiple(soclab, _cus4_preflight=Mock(return_value=("001", Path("."))),
                            _cus4_isolation=Mock(), _cus4_target=Mock(return_value=self.initial["alert"]),
                            console_request_json=api, _cus4_sql_detail=sql,
                            append_synthetic_event=inject, _cus2_postgres=Mock(return_value=STARTED.isoformat())), \
                patch.object(soclab.time, "sleep"), patch("builtins.input", side_effect=["AISLADO", "MANUAL"]), \
                patch("builtins.print") as output:
            self.assertEqual(soclab.cus4_demo(args), 0)
        self.assertEqual(inject.call_count, 8)
        self.assertEqual(api.call_count, 3)
        for call in api.call_args_list:
            self.assertEqual(call.args, (f"/api/alerts/{RESULT}",))
            self.assertEqual(call.kwargs["method"], "GET")
        messages = [call.args[0] for call in output.call_args_list]
        self.assertIn("  priority ............... CRITICAL", messages)
        self.assertIn("  score .................. 86.1", messages)
        self.assertTrue(any("[OK] CUS-4 HUMAN REVIEW VERIFIED" in message for message in messages))

    def test_isolation_failure_aborts_before_injection(self):
        import soclab

        args = SimpleNamespace(agent_name=None)
        with patch.object(soclab, "_cus4_preflight", side_effect=RuntimeError("SOAR activo")), \
                patch.object(soclab, "append_synthetic_event") as inject, patch("builtins.print"):
            self.assertEqual(soclab.cus4_demo(args), 2)
        inject.assert_not_called()

    def test_backend_false_positive_validate_returns_409_without_writes(self):
        class HttpError(Exception):
            def __init__(self, status_code, detail):
                self.status_code = status_code
                super().__init__(detail)

        class App:
            def __init__(self, **kwargs):
                pass

            def mount(self, *args, **kwargs):
                pass

            def route(self, *args):
                return lambda handler: handler

            get = post = route

        api = SimpleNamespace(FastAPI=App, HTTPException=HttpError, Query=lambda **kw: kw.get("default"),
                              Request=object)
        pydantic = SimpleNamespace(BaseModel=object, Field=lambda *args, **kw: kw.get("default"))
        directory = Path(__file__).resolve().parents[2] / "services" / "analyst_console"
        spec = importlib.util.spec_from_file_location("cus4_console_under_test", directory / "app.py")
        module = importlib.util.module_from_spec(spec)
        stubs = {"fastapi": api, "fastapi.responses": Mock(), "fastapi.staticfiles": Mock(),
                 "psycopg": Mock(), "psycopg.rows": Mock(), "pydantic": pydantic}
        with patch.dict(sys.modules, stubs), patch.object(sys, "path", [str(directory), *sys.path]):
            spec.loader.exec_module(module)
        case = {"case_id": CASE, "current_status": "FALSE_POSITIVE"}
        conn, cursor = MagicMock(), MagicMock()
        conn.__enter__.return_value = conn
        conn.cursor.return_value.__enter__.return_value = cursor
        cursor.fetchone.side_effect = [{"ioc_type": "ipv4"}, case]
        body = SimpleNamespace(action_type="VALIDATE", analyst_alias="test", note="control")
        with patch.object(module, "connect", return_value=conn), self.assertRaises(HttpError) as error:
            module.create_action(RESULT, body, SimpleNamespace())
        self.assertEqual(error.exception.status_code, 409)
        self.assertEqual(case["current_status"], "FALSE_POSITIVE")
        self.assertEqual(cursor.execute.call_count, 2)
        self.assertTrue(all(call.args[0].strip().startswith("SELECT") for call in cursor.execute.call_args_list))
        conn.commit.assert_not_called()
