import unittest

from envelope import build_envelope, stable_trace_id


class EnvelopeTests(unittest.TestCase):
    def setUp(self):
        self.alert = {
            "id": "1762080000.42",
            "timestamp": "2026-11-02T11:41:15.000-0500",
            "agent": {"id": "001", "name": "wazuh-agent-lab", "ip": "172.30.0.2"},
            "rule": {"id": "5710", "level": 5, "description": "sshd: Attempt to login using a non-existent user", "groups": ["syslog", "sshd"]},
            "decoder": {"name": "sshd"},
            "full_log": "Nov 02 11:41:15 soclab sshd[4242]: Failed password for invalid user soclab from 203.0.113.10 port 4242 ssh2",
            "data": {"srcip": "203.0.113.10", "srcuser": "soclab"},
            "location": "/var/log/soc-lab/synthetic.log",
        }

    def test_trace_is_deterministic(self):
        self.assertEqual(stable_trace_id(self.alert), stable_trace_id(dict(self.alert)))

    def test_envelope_keeps_core_wazuh_fields(self):
        e = build_envelope(self.alert)
        self.assertEqual(e["schema_version"], "0.2.0")
        self.assertEqual(e["source"], "wazuh")
        self.assertEqual(e["event_id"], "1762080000.42")
        self.assertEqual(e["agent"]["id"], "001")
        self.assertEqual(e["rule"]["id"], "5710")
        self.assertEqual(e["data"]["srcip"], "203.0.113.10")
        self.assertIn("raw", e)


if __name__ == "__main__":
    unittest.main()
