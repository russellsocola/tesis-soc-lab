import copy
import datetime as dt
import json
from itertools import chain, repeat
import unittest
import uuid
from types import SimpleNamespace
from unittest.mock import patch

import soclab
from tools import cus5_demo as demo

CUT = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
IP = "203.0.113.9"
TARGET = {key: str(uuid.uuid4()) for key in ("result_id", "trace_id", "ioc_id")}
CASE, REQUEST, DECISION, EXECUTION = (str(uuid.uuid4()) for _ in range(4))


def when(seconds):
    return (CUT + dt.timedelta(seconds=seconds)).isoformat()


def action(kind, before, after, seconds, **changes):
    return dict(action_id=str(uuid.uuid4()), source="SOC_ANALYST_CONSOLE", action_type=kind,
                status_before=before, status_after=after, analyst_alias="n1-lab", note="reviewed",
                action_at=when(seconds), metadata={}, **changes)


VALIDATED = action("VALIDATE", "NEW", "VALIDATED", 1)
REQUESTED = action("REQUEST_RESPONSE", "VALIDATED", "RESPONSE_REQUESTED", 2)
REQUESTED["metadata"]["response_request_id"] = REQUEST


def request(**updates):
    row = dict(request_id=REQUEST, priority_result_id=TARGET["result_id"], case_id=CASE,
               requested_by_action_id=REQUESTED["action_id"], requested_by_alias="n1-lab",
               requested_at=when(2), request_note="reviewed", requested_action="TEMP_BLOCK_IP",
               target_type="ipv4", target_value=IP, requested_ttl_seconds=300, executor_mode=None,
               request_status="PENDING_APPROVAL", decision_id=None, decided_at=None, decision=None,
               external_execution_id=None, dispatched_at=None, dispatch_attempts=0)
    return row | updates


def snapshot(state, actions=(), requests=(), executions=(), **alert_updates):
    return dict(alert=dict(**TARGET, case_id=None if state == "NEW" else CASE, workflow_status=state,
                           normalized_value=IP, ioc_type="ipv4", prioritized_at=when(0),
                           priority_level="CRITICAL", priority_score=84) | alert_updates,
                actions=list(actions), response_requests=list(requests),
                response_executions=list(executions), temporary_controls=[])


def with_request(row, executions=()):
    return snapshot("RESPONSE_REQUESTED", [VALIDATED, REQUESTED], [row], executions)


def approved(**updates):
    return request(**(dict(request_status="APPROVED_PENDING_DISPATCH", decision="APPROVE_RESPONSE",
                           decision_id=DECISION, decided_by_alias="n2-lab", decision_note="scope reviewed",
                           decided_at=when(4)) | updates))


def success():
    row = approved(request_status="SUCCEEDED", dispatch_attempts=1, executor_mode="SHUFFLE_WEBHOOK",
                   external_execution_id="shuffle-exec", dispatched_at=when(5), completed_at=when(6))
    common = dict(request_id=REQUEST, execution_id=EXECUTION, case_id=CASE,
                  priority_result_id=TARGET["result_id"], trace_id=TARGET["trace_id"], ioc_id=TARGET["ioc_id"],
                  executor_mode="SHUFFLE_WEBHOOK", approval=dict(decision_id=DECISION,
                      action_id=REQUESTED["action_id"], approved_by_alias="n2-lab"),
                  response=dict(action="TEMP_BLOCK_IP", target_value=IP, ttl_seconds=300))
    kafka_request = dict(**common, status="DISPATCHING")
    result = dict(**common, status="SUCCEEDED", external_execution_id="shuffle-exec", result={"lab_only": True})
    run = dict(execution_id=EXECUTION, request_id=REQUEST, execution_status="SUCCEEDED",
               executor_mode="SHUFFLE_WEBHOOK", external_execution_id="shuffle-exec",
               started_at=when(5), completed_at=when(6), result_payload=result, request_payload=kafka_request)
    return row, run, {demo.REQUESTED: [copy.deepcopy(kafka_request)], demo.RESULTS: [copy.deepcopy(result)]}


class Cus5EvidenceTests(unittest.TestCase):
    def assert_fail(self, fn, message=None):
        with self.assertRaises(demo.EvidenceError) as error:
            fn()
        if message:
            self.assertIn(message, str(error.exception))

    def test_fresh_exact_alert_and_historical_refusal(self):
        demo.fresh_alert(TARGET, snapshot("NEW"), CUT, IP)
        self.assert_fail(lambda: demo.fresh_alert(TARGET, snapshot("NEW", prioritized_at=when(-1)), CUT, IP),
                         "historica")

    def test_priority_result_trace_and_ioc_must_match(self):
        for key in TARGET:
            with self.subTest(key=key):
                self.assert_fail(lambda: demo.fresh_alert(
                    TARGET, snapshot("NEW", **{key: str(uuid.uuid4())}), CUT, IP))

    def test_unvalidated_case_is_rejected(self):
        self.assert_fail(lambda: demo.validation(snapshot("ESCALATED", [VALIDATED]), CUT))

    def test_request_is_fresh_and_pending(self):
        detail = with_request(request())
        self.assertEqual(demo.pending(detail, VALIDATED, CUT, IP)["request_id"], REQUEST)
        self.assert_fail(lambda: demo.pending(detail, VALIDATED, demo.time_of(when(2)), IP))

    def test_requester_alias_and_note_required(self):
        for field in ("analyst_alias", "note"):
            detail = copy.deepcopy(with_request(request()))
            detail["actions"][1][field] = ""
            self.assert_fail(lambda: demo.pending(detail, VALIDATED, CUT, IP))

    def test_gate_rejects_dispatch_or_any_execution(self):
        demo.gate(with_request(request()), request())
        for changes in (dict(dispatch_attempts=1), dict(external_execution_id="external"),
                        dict(executor_mode="SHUFFLE_WEBHOOK"), dict(dispatched_at=when(3))):
            self.assert_fail(lambda: demo.gate(with_request(request(**changes)), request()))
        self.assert_fail(lambda: demo.gate(with_request(request(), [{"execution_id": EXECUTION}]), request()))

    def test_approval_requires_fresh_distinct_alias_note_and_exact_request(self):
        self.assertEqual(demo.decision(with_request(approved()), request(), CUT)["request_status"],
                         "APPROVED_PENDING_DISPATCH")
        for changes in (dict(decided_by_alias=" "), dict(decided_by_alias="N1-LAB"),
                        dict(decision_note=" "), dict(decided_at=when(-1)),
                        dict(request_id=str(uuid.uuid4())), dict(decision_id=None)):
            with self.subTest(changes=changes):
                self.assert_fail(lambda: demo.decision(with_request(approved(**changes)), request(), CUT))

    def test_rejection_has_zero_effects(self):
        row = approved(decision="REJECT_RESPONSE", request_status="REJECTED")
        self.assertEqual(demo.decision(with_request(row), request(), CUT, True)["request_status"], "REJECTED")
        detail = with_request(row)
        detail["temporary_controls"].append({"control_id": "unexpected"})
        self.assert_fail(lambda: demo.decision(detail, request(), CUT, True))

    def test_outcome_unknown_requires_reconciliation(self):
        self.assert_fail(lambda: demo.decision(with_request(approved(request_status="OUTCOME_UNKNOWN")),
                                               request(), CUT), "RECONCILIATION_REQUIRED")

    def test_single_execution_and_exact_callback(self):
        row, run, events = success()
        self.assertEqual(demo.execution(with_request(row, [run]), row), run)
        demo.kafka_events(events, TARGET, row, run)
        self.assert_fail(lambda: demo.execution(with_request(row, [run, run]), row))
        events[demo.RESULTS].append(run["result_payload"])
        self.assert_fail(lambda: demo.kafka_events(events, TARGET, row, run), "duplicado")

    def test_early_callback_waits_for_dispatch_receipt(self):
        row, run, _ = success()
        early = dict(row, dispatched_at=None)
        self.assertIsNone(demo.execution(with_request(early, [run]), early))
        self.assertEqual(demo.execution(with_request(row, [run]), row), run)

    def test_requested_or_result_missing_is_partial(self):
        for topic in (demo.REQUESTED, demo.RESULTS):
            row, run, events = success()
            events[topic].clear()
            self.assert_fail(lambda: demo.kafka_events(events, TARGET, row, run), "EVIDENCIA_PARCIAL")

    def test_kafka_identity_and_result_must_match(self):
        for key in ("request_id", "execution_id", "trace_id", "ioc_id", "priority_result_id", "case_id"):
            row, run, events = success()
            events[demo.REQUESTED][0][key] = "unrelated"
            self.assert_fail(lambda: demo.kafka_events(events, TARGET, row, run))
        row, run, events = success()
        run = copy.deepcopy(run)
        run["result_payload"]["result"]["extra"] = "SQL only"
        self.assert_fail(lambda: demo.kafka_events(events, TARGET, row, run))

    def test_credential_like_evidence_is_rejected(self):
        for key in ("callback_token", "Authorization", "secret", "credential", "api_key", "password"):
            with self.subTest(key=key):
                self.assert_fail(lambda: demo.clean({"nested": [{key: "never print"}]}), "EVIDENCIA_SENSIBLE")
        self.assert_fail(lambda: demo.clean({"note": "example password: unsafe"}))

    def test_sql_api_disagreement_is_partial(self):
        api = with_request(request())
        sql = copy.deepcopy(api)
        sql["response_requests"][0]["request_note"] = "different"
        self.assert_fail(lambda: demo.pair(api, sql), "EVIDENCIA_PARCIAL")

    def check_backlog(self, by_status, claimable=0):
        payload = json.dumps({"by_status": by_status, "claimable_existing": claimable})
        with patch.object(soclab, "_cus2_postgres", return_value=payload), patch("builtins.print") as output:
            soclab._cus5_check_backlog()
        return "\n".join(call.args[0] for call in output.call_args_list)

    def test_empty_backlog_passes(self):
        self.assertIn("claimable_existing = 0", self.check_backlog({}))

    def test_seven_historical_dispatches_warn_and_pass(self):
        output = self.check_backlog({"DISPATCHED": 7})
        self.assertIn("historical_dispatched_unresolved = 7", output)
        self.assertIn("WARNING", output)

    def test_terminal_historical_states_pass(self):
        for status in ("SUCCEEDED", "FAILED", "EXPIRED", "REJECTED"):
            with self.subTest(status=status):
                self.assertNotIn("WARNING", self.check_backlog({status: 1}))

    def test_every_blocking_state_fails_including_approved_without_approval(self):
        for status in ("PENDING_APPROVAL", "APPROVED_PENDING_DISPATCH", "DISPATCHING", "OUTCOME_UNKNOWN"):
            with self.subTest(status=status):
                self.assert_fail(lambda: self.check_backlog({status: 1}), status)

    def test_claimable_existing_must_be_zero(self):
        self.assert_fail(lambda: self.check_backlog({"APPROVED_PENDING_DISPATCH": 1}, 1),
                         "claimable_existing = 1")
        self.assert_fail(lambda: self.check_backlog({}, 1), "claimable_existing = 1")

    def test_history_cannot_satisfy_identity_of_current_request(self):
        old, run, events = success()
        old_id = str(uuid.uuid4())
        old.update(request_id=old_id, requested_at=when(-10))
        self.assert_fail(lambda: demo.exact_request(with_request(old), request()))
        events[demo.REQUESTED][0]["request_id"] = old_id
        self.assert_fail(lambda: demo.kafka_events(events, TARGET, request() | {
            "decision_id": DECISION, "decided_by_alias": "n2-lab",
        }, run))

    def test_offline_never_touches_live_services(self):
        with patch.object(soclab, "_cus5_preflight") as preflight, patch("builtins.print"):
            self.assertEqual(soclab.cus5_demo(SimpleNamespace(live=False)), 0)
        preflight.assert_not_called()

    def test_missing_migrations_abort_before_alert_injection(self):
        args = SimpleNamespace(live=True, agent_name=None)
        with patch.object(soclab, "_cus5_isolated"), patch.object(soclab, "_cus2_postgres", return_value="missing"), \
                patch.object(soclab, "append_synthetic_event") as inject, patch("builtins.print"):
            self.assertEqual(soclab.cus5_demo(args), 2)
        inject.assert_not_called()

    def test_live_command_waits_for_manual_approval_and_only_reads(self):
        row, run, events = success()
        end = with_request(row, [run])
        self.run_live_decision([with_request(approved()), end, end], events)

    def test_live_command_waits_for_manual_rejection_and_only_reads(self):
        rejected = with_request(approved(decision="REJECT_RESPONSE", request_status="REJECTED"))
        self.run_live_decision([rejected, rejected], {}, reject=True)

    def test_live_command_times_out_without_deciding_or_dispatching(self):
        self.run_live_decision(repeat(with_request(request())), {}, expected=2)

    def run_live_decision(self, final_views, events, *, reject=False, expected=0):
        pending = with_request(request())
        views = chain(
            [snapshot("NEW"), snapshot("VALIDATED", [VALIDATED]), snapshot("VALIDATED", [VALIDATED]),
             pending, pending],
            repeat(pending, 35), final_views,
        )
        times = [when(-2), when(-1), when(1), when(3)]
        args = SimpleNamespace(live=True, reject=reject, agent_name=None, timeout=2, alert_timeout=2,
                               gate_seconds=0, human_timeout_seconds=60)
        elapsed = 0.0

        def advance(seconds):
            nonlocal elapsed
            elapsed += seconds

        def kafka(topic, offsets):
            if observed.call_count <= 5 or not events or not offsets.pop("read", False):
                return []
            return [SimpleNamespace(payload=events[topic][0])]

        def read_clock(_):
            # A different cut than the action timestamp is required.
            value = times.pop(0)
            return value if value != when(1) else "2026-01-01T00:00:01.500000+00:00"

        cursors = {topic: {"read": True} for topic in (demo.REQUESTED, demo.RESULTS)}
        with patch.object(soclab, "_cus5_preflight", return_value=("001", None, cursors)), \
                patch.object(soclab, "_cus5_isolated"), patch.object(soclab, "_cus5_private_scan"), \
                patch.object(soclab, "append_synthetic_event") as inject, patch.object(soclab.time, "sleep", side_effect=advance), \
                patch.object(soclab.time, "monotonic", side_effect=lambda: elapsed), \
                patch.object(soclab.cus2, "sources", return_value=(IP,)), \
                patch.object(soclab, "_cus4_target", return_value=TARGET), \
                patch.object(soclab, "_cus5_sql_detail", return_value={}), \
                patch.object(demo, "pair", side_effect=lambda api, sql: api), \
                patch.object(soclab, "_cus2_postgres", side_effect=read_clock), \
                patch.object(soclab, "_cus3_kafka_since", side_effect=kafka), \
                patch.object(soclab, "console_request_json", side_effect=views) as observed, \
                patch("builtins.input", side_effect=["LAB AISLADO", "VERIFICADO"]), patch("builtins.print") as output:
            self.assertEqual(soclab.cus5_demo(args), expected)
        messages = [call.args[0] for call in output.call_args_list]
        waiting = f"Esperando decisión humana para request_id {REQUEST}..."
        self.assertGreaterEqual(messages.count(waiting), 2)
        self.assertEqual(any("[FAIL] [4/7] Decision humana: EVIDENCIA_PARCIAL: timeout" in message
                             for message in messages), expected == 2)
        if expected == 2:
            self.assertFalse(any("SOAR ORCHESTRATION VERIFIED" in message for message in messages))
        self.assertEqual(inject.call_count, 8)
        self.assertTrue(observed.call_args_list)
        self.assertTrue(all(call.kwargs["method"] == "GET" for call in observed.call_args_list))
