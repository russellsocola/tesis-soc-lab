import datetime as dt
import unittest

from tools import cus2_demo as cus2


START = dt.datetime.fromisoformat("2026-11-28T12:00:00+00:00")
POS = "203.0.113.31"
AGENT = "001"
MARKERS = [f"cus2-fixture-pos-e{i:02d}" for i in range(1, 9)]


def log(marker, source=POS):
    return f"Nov 28 12:00:02 soclab sshd[4242]: Failed password for invalid user {marker} from {source} port 4242 ssh2"


def event(marker, source=POS, rule="5710"):
    return {
        "timestamp": "2026-11-28T12:00:04.212+0000", "id": f"123.{marker}",
        "rule": {"id": rule, "level": 10 if rule == "5712" else 5},
        "agent": {"id": AGENT, "name": "agent-lab"}, "decoder": {"name": "sshd"},
        "data": {"srcip": source, "srcuser": marker}, "full_log": log(marker, source),
    }


class Cus2Tests(unittest.TestCase):
    def setUp(self):
        self.base = [event(marker) for marker in MARKERS[:-1]]
        self.correlation = event(MARKERS[-1], rule="5712")
        self.correlation["rule"]["frequency"] = 8
        self.correlation["previous_output"] = "\n".join(log(marker) for marker in reversed(MARKERS[:-1]))

    def positive(self):
        alerts = cus2.scoped_alerts(
            [*self.base, self.correlation], dict.fromkeys(MARKERS, POS), AGENT, START,
        )
        return cus2.positive_alert(alerts, MARKERS)

    def test_positive_rule_and_eight_markers(self):
        self.assertEqual(self.positive(), self.correlation)

    def test_wrong_srcip(self):
        self.correlation["data"]["srcip"] = "192.0.2.42"
        self.assertIsNone(self.positive())

    def test_wrong_rule_id(self):
        self.correlation["rule"]["id"] = "5710"
        self.assertIsNone(self.positive())

    def test_missing_trigger_marker(self):
        self.correlation["full_log"] = "sshd: unrelated line"
        self.assertIsNone(self.positive())

    def test_incomplete_antecedents(self):
        self.correlation["previous_output"] = "\n".join(log(marker) for marker in MARKERS[:6])
        self.assertIsNone(self.positive())

    def test_foreign_run_marker_in_antecedents(self):
        self.correlation["previous_output"] = self.correlation["previous_output"].replace(
            MARKERS[0], "cus2-other-pos-e01",
        )
        self.assertIsNone(self.positive())

    def test_event_before_start_and_unexpected_agent_are_excluded(self):
        self.correlation["timestamp"] = "2026-11-28T11:59:58.000+0000"
        self.assertIsNone(self.positive())
        self.correlation["timestamp"] = "2026-11-28T12:00:04.212+0000"
        self.correlation["agent"]["id"] = "002"
        self.assertIsNone(self.positive())

    def test_timeout(self):
        with self.assertRaises(TimeoutError):
            cus2.wait_for(lambda: None, 0)

    def negative_fixture(self):
        expected = {f"cus2-fixture-neg-{name}-e{i:02d}": src
                    for name, src in (("a", "198.51.100.44"), ("b", "192.0.2.42")) for i in range(1, 5)}
        return expected, [event(marker, src) for marker, src in expected.items()]

    def test_negative_control_complete(self):
        expected, alerts = self.negative_fixture()
        scoped = cus2.scoped_alerts(alerts, expected, AGENT, START, history=True)
        self.assertTrue(cus2.negative_passes(scoped, expected))

    def test_negative_control_missing_origin(self):
        expected, alerts = self.negative_fixture()
        scoped = cus2.scoped_alerts(alerts[:-1], expected, AGENT, START, history=True)
        self.assertFalse(cus2.negative_passes(scoped, expected))

    def test_negative_control_fails_if_used_as_antecedent(self):
        expected, alerts = self.negative_fixture()
        marker, source = next(iter(expected.items()))
        correlation = event("unrelated-trigger", source, "5712")
        correlation["previous_output"] = log(marker, source)
        scoped = cus2.scoped_alerts([*alerts, correlation], expected, AGENT, START, history=True)
        self.assertFalse(cus2.negative_passes(scoped, expected))

    def test_preflight_recognizes_native_rule(self):
        xml = """<group name="sshd,">
          <rule id="5710" level="5"/>
          <rule id="5712" level="10" frequency="8" timeframe="120">
            <if_matched_sid>5710</if_matched_sid><same_source_ip/>
          </rule></group>"""
        self.assertTrue(cus2.native_rule_available(xml))
        self.assertFalse(cus2.native_rule_available(xml.replace('frequency="8"', 'frequency="4"')))
        self.assertFalse(cus2.native_rule_available(xml.removesuffix("</group>")))
