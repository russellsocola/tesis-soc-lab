import io
import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

WORKFLOWS = Path(__file__).resolve().parents[2] / "infra" / "shuffle" / "workflows"
REQUEST_ID = "00000000-0000-4000-8000-000000000001"
EXECUTION_ID = "00000000-0000-4000-8000-000000000002"
SYNTHETIC_HEADER = "test-only-callback-marker"
ENDPOINT = "http://host.docker.internal:8091/api/v1/shuffle/callback"


class Cus5ShuffleWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.workflow = json.loads((WORKFLOWS / "TESIS-CUS5-v1.0.0.json").read_text(encoding="utf-8"))
        self.script = self.workflow["actions"][0]["parameters"][0]["value"]
        self.event = {
            "request_id": REQUEST_ID, "execution_id": "gateway-managed-id",
            "callback": {"url": ENDPOINT, "token": SYNTHETIC_HEADER},
            "response": {"action": "TEMP_BLOCK_IP", "target_type": "ipv4",
                         "target_value": "203.0.113.9", "ttl_seconds": 300,
                         "temporary": True, "lab_scope": True},
        }
        self.session = MagicMock()
        self.client = self.session.return_value.__enter__.return_value
        self.client.post.return_value.status_code = 200

    def run_node(self, execution_id=EXECUTION_ID):
        sdk = SimpleNamespace(current_execution_id=execution_id,
                              full_execution={"execution_argument": json.dumps(self.event)})
        output = io.StringIO()
        with patch.dict(sys.modules, requests=SimpleNamespace(Session=self.session)), patch("sys.stdout", output):
            exec(compile(self.script, "<shuffle callback action>", "exec"), {"self": sdk})
        self.assertNotIn(SYNTHETIC_HEADER, output.getvalue())
        return json.loads(output.getvalue())

    def test_graph_is_a_stopped_webhook_and_one_callback_no_echo_or_disruptive_connectors(self):
        action, = self.workflow["actions"]
        trigger, = self.workflow["triggers"]
        branch, = self.workflow["branches"]
        self.assertEqual((action["app_name"], action["app_version"], action["name"]),
                         ("Shuffle Tools", "1.2.0", "execute_python"))
        self.assertEqual(trigger["status"], "stopped")
        self.assertEqual((branch["source_id"], branch["destination_id"]), (trigger["id"], action["id"]))
        self.assertEqual([p["name"] for p in action["parameters"]], ["code"])
        self.assertNotIn("$exec", json.dumps(self.workflow))
        self.assertEqual(self.script.count('callback["token"]'), 1)

    def test_actual_runtime_id_and_only_dynamic_header_leave_the_node(self):
        result = self.run_node()
        self.assertEqual(result, {"callback_delivered": True, "status": "SUCCEEDED"})
        self.client.post.assert_called_once()
        call = self.client.post.call_args
        self.assertEqual(call.args, (ENDPOINT,))
        self.assertEqual(call.kwargs["headers"], {"X-SOC-LAB-Callback-Token": SYNTHETIC_HEADER})
        self.assertFalse(call.kwargs["allow_redirects"])
        self.assertFalse(self.client.trust_env)
        body = call.kwargs["json"]
        self.assertEqual(set(body), {"request_id", "external_execution_id", "status", "result"})
        self.assertEqual(body["request_id"], REQUEST_ID)
        self.assertEqual(body["external_execution_id"], EXECUTION_ID)
        self.assertNotEqual(body["external_execution_id"], self.event["execution_id"])
        self.assertEqual(body["result"], {"lab_only": True, "scope": "LAB_ENGINEERING",
                                          "network": "TEST-NET", "safety": "NO_REAL_FIREWALL_BLOCKING"})
        for forbidden in (SYNTHETIC_HEADER, "callback", "token", "authorization", "secret", "credential"):
            self.assertNotIn(forbidden.lower(), json.dumps(body).lower())

    def test_runtime_id_is_required_before_http(self):
        self.assertEqual(self.run_node(execution_id="not-a-shuffle-id"), {"callback_delivered": False})
        self.client.post.assert_not_called()

    def test_non_lab_requests_report_failed(self):
        for changes in ({"action": "OTHER"}, {"target_value": "10.1.1.1"}, {"ttl_seconds": 29},
                        {"ttl_seconds": 3601}, {"temporary": False}, {"lab_scope": False}):
            with self.subTest(changes=changes):
                original = self.event["response"]
                self.event["response"] = original | changes
                self.assertEqual(self.run_node(), {"callback_delivered": True, "status": "FAILED"})
                body = self.client.post.call_args.kwargs["json"]
                self.assertEqual(body["status"], "FAILED")
                self.assertIs(body["result"]["lab_only"], True)
                self.event["response"] = original

    def test_unapproved_callback_destination_never_gets_header(self):
        for url in ("https://example.invalid/api/v1/shuffle/callback", ENDPOINT + "?redirect=1",
                    "http://host.docker.internal:8091/other"):
            with self.subTest(url=url):
                self.event["callback"]["url"] = url
                self.assertEqual(self.run_node(), {"callback_delivered": False})
        self.client.post.assert_not_called()

    def test_transport_error_and_http_redirect_do_not_echo_or_retry(self):
        self.client.post.return_value.status_code = 302
        self.assertEqual(self.run_node(), {"callback_delivered": False, "status": "SUCCEEDED"})
        self.client.post.assert_called_once()
        self.client.post.reset_mock()
        self.client.post.side_effect = RuntimeError(SYNTHETIC_HEADER)
        self.assertEqual(self.run_node(), {"callback_delivered": False})
        self.client.post.assert_called_once()
