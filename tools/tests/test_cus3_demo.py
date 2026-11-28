import importlib.util
import json
import sys
import types
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

from tools import cus3_demo as demo


ROOT = Path(__file__).resolve().parents[2]
NAMES = json.loads((ROOT / "docs/contracts/feature-schema-v0.4.1.json").read_text(encoding="utf-8"))["features"]
SOURCE = {"trace_id": "11111111-1111-4111-8111-111111111111", "ioc_id": "22222222-2222-4222-8222-222222222222",
          "wazuh_event_id": "1740000000.12", "normalized_value": "203.0.113.51", "ioc_type": "ipv4",
          "rule_id": "5710", "rule_level": 5, "rule_description": "sshd invalid user", "agent_id": "001",
          "observed_at": "2026-11-28T16:00:00+00:00"}
PAIR = {key: SOURCE[key] for key in ("trace_id", "ioc_id", "wazuh_event_id", "normalized_value", "ioc_type")}
WAZUH = {key: SOURCE[key] for key in ("rule_id", "rule_level", "rule_description")}


def record(payload):
    return demo.KafkaEvidence("test", 0, 11, json.dumps(payload), payload)


def result(identifier, model):
    version, algorithm, schema = model
    data = {**PAIR, "result_id": identifier, "schema_version": schema,
            "model": {"version": version, "algorithm": algorithm, "validation_status": demo.VALIDATION},
            "features": {"schema_version": demo.SCHEMA, "names": NAMES.copy(), "values": dict.fromkeys(NAMES, 1)},
            "inference_latency_ms": 1.2}
    row = {**PAIR, "result_id": identifier, "model_version": version, "feature_schema_version": demo.SCHEMA,
           "feature_vector": deepcopy(data["features"]["values"]), "inference_latency_ms": 1.2}
    if model == demo.RF:
        data["prediction"] = {"class": "malicious", "malicious_probability": 0.6000004,
                              "class_probabilities": {"malicious": 0.6000004, "benign": 0.3999996}}
        row.update(predicted_class="malicious", malicious_probability=0.6)
    else:
        data["clustering"] = {"cluster_id": 2, "distance_to_centroid": 0.5, "anomaly_signal": 0.25,
                              "distance_metric": "euclidean_on_standardized_features", "distance_reference_p95": 2.0}
        row.update(cluster_id=2, distance_to_centroid=0.5, anomaly_signal=0.25)
    row["result_payload"] = deepcopy(data)
    return data, row


class Cus3EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.rf, self.rf_row = result("rf", demo.RF)
        self.mbk, self.mbk_row = result("mbk", demo.MBK)
        self.priority = {**PAIR, "result_id": "priority", "schema_version": "0.6.0",
                         "inputs": {"wazuh": WAZUH.copy(),
                                    "random_forest": {"result_id": "rf", "model_version": demo.RF[0],
                                                      "malicious_probability": 0.6},
                                    "mini_batch_kmeans": {"result_id": "mbk", "model_version": demo.MBK[0],
                                                          "cluster_id": 2, "distance_to_centroid": 0.5,
                                                          "anomaly_signal": 0.25}},
                         "priority": {"score": 45.0, "level": "MEDIUM", "policy_version": "lab",
                                      "validation_status": demo.VALIDATION}}
        self.p_row = {**PAIR, "result_id": "priority", "rf_result_id": "rf", "cluster_result_id": "mbk",
                      "wazuh_rule_level": 5, "rf_probability": 0.6, "mbk_anomaly_signal": 0.25,
                      "priority_score": 45.0, "priority_level": "MEDIUM", "policy_version": "lab"}

    def priority_result(self):
        self.p_row["result_payload"] = deepcopy(self.priority)
        return demo.verify_priority(record(self.priority), self.p_row, SOURCE, self.rf_row, self.mbk_row)

    def test_same_pair_has_real_model_and_priority_evidence(self):
        for payload, row, model in ((self.rf, self.rf_row, demo.RF), (self.mbk, self.mbk_row, demo.MBK)):
            self.assertEqual(demo.verify_model(record(payload), row, SOURCE, model), payload)
        self.assertEqual(len(demo.verify_features(self.rf, self.mbk, NAMES)), 28)
        self.assertEqual(self.priority_result(), self.priority)

    def test_normalized_is_used_as_captured_and_keeps_offsets(self):
        message = {"schema_version": "0.3.0", "trace_id": SOURCE["trace_id"], "wazuh_event_id": SOURCE["wazuh_event_id"],
                   "observed_at": SOURCE["observed_at"], "message_id": "33333333-3333-4333-8333-333333333333",
                   "ioc": {"ioc_id": SOURCE["ioc_id"], "type": "ipv4", "normalized_value": SOURCE["normalized_value"],
                           "observation_count": 3}, "provenance": {**WAZUH, "agent_id": SOURCE["agent_id"]}}
        raw = json.dumps(message, separators=(",", ":"))
        kafka = list(demo.records("soc.ioc.normalized", chr(9).join(("Partition:2", "Offset:904", raw))))[0]
        self.assertEqual((kafka.partition, kafka.offset, kafka.raw_value), (2, 904, raw))
        demo.verify_normalized(kafka.payload, SOURCE)

    def test_same_trace_other_ioc_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "ioc_id"):
            demo.verify_identity({**SOURCE, "ioc_id": "another"}, SOURCE, "RF")

    def test_same_ioc_other_trace_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "trace_id"):
            demo.verify_identity({**SOURCE, "trace_id": "another"}, SOURCE, "MBK")

    def test_wrong_schema(self):
        self.rf["features"]["schema_version"] = "0.0"
        with self.assertRaisesRegex(ValueError, "schema"):
            demo.verify_features(self.rf, self.mbk, NAMES)

    def test_wrong_feature_count(self):
        self.mbk["features"]["names"].pop()
        with self.assertRaisesRegex(ValueError, "28"):
            demo.verify_features(self.rf, self.mbk, NAMES)

    def test_wrong_feature_order(self):
        self.mbk["features"]["names"].reverse()
        with self.assertRaisesRegex(ValueError, "Feature 1"):
            demo.verify_features(self.rf, self.mbk, NAMES)

    def test_wrong_feature_value(self):
        self.rf["features"]["values"][NAMES[0]] = 0
        with self.assertRaisesRegex(ValueError, "RF.*=0; MBK.*=1"):
            demo.verify_features(self.rf, self.mbk, NAMES)

    def test_priority_referencing_wrong_rf_result(self):
        self.p_row["rf_result_id"] = "other"
        with self.assertRaisesRegex(ValueError, "rf_result_id"):
            self.priority_result()

    def test_priority_referencing_wrong_cluster_result(self):
        self.p_row["cluster_result_id"] = "other"
        with self.assertRaisesRegex(ValueError, "cluster_result_id"):
            self.priority_result()

    def test_priority_referencing_other_model_version(self):
        self.priority["inputs"]["random_forest"]["model_version"] = "different"
        with self.assertRaisesRegex(ValueError, "version"):
            self.priority_result()

    def test_kafka_present_sql_absent(self):
        with self.assertRaisesRegex(ValueError, "Kafka presente, SQL ausente"):
            demo.verify_transport(record(self.rf), None, "RF")

    def test_sql_present_kafka_absent(self):
        with self.assertRaisesRegex(ValueError, "Kafka ausente, SQL presente"):
            demo.verify_transport(None, self.rf_row, "RF")

    def test_engineering_label_is_required(self):
        self.mbk["model"]["validation_status"] = "wrong"
        self.mbk_row["result_payload"] = deepcopy(self.mbk)
        with self.assertRaisesRegex(ValueError, "NOT_FOR_RESEARCH_CLAIMS"):
            demo.verify_model(record(self.mbk), self.mbk_row, SOURCE, demo.MBK)
        self.assertEqual(demo.SCOPE, "LAB_ENGINEERING")

    def test_timeout_rf_never_persists_or_publishes_priority(self):
        directory = ROOT / "services" / "priority_engine"
        spec = importlib.util.spec_from_file_location("cus3_priority_under_test", directory / "engine.py")
        engine = importlib.util.module_from_spec(spec)
        modules = {"psycopg": Mock(), "psycopg.rows": Mock(), "kafka": Mock(), "kafka.errors": Mock()}
        with patch.dict(sys.modules, modules), patch.object(sys, "path", [str(directory), *sys.path]):
            spec.loader.exec_module(engine)
        conn, producer, consumer = Mock(), Mock(), MagicMock()
        delivered = types.SimpleNamespace(value=self.mbk, topic="soc.ml.clustered", partition=0, offset=2)
        consumer.__iter__.side_effect = [iter([delivered]), KeyboardInterrupt()]
        clock = Mock()
        clock.time.side_effect = [0, 0, 2]
        with patch.multiple(engine, load_policy=Mock(return_value={}), connect_db=Mock(return_value=conn),
                            register_policy=Mock(), connect_producer=Mock(return_value=producer),
                            KafkaConsumer=Mock(return_value=consumer), fetch_inputs=Mock(return_value={"rf_result_id": None}),
                            RF_WAIT_SECONDS=1, time=clock, persist_result=Mock()), self.assertLogs(engine.LOG, level="ERROR") as logs:
            with self.assertRaises(KeyboardInterrupt):
                engine.main()
            self.assertTrue(any("matching RF result not available before timeout" in line for line in logs.output))
            engine.fetch_inputs.assert_called_once_with(conn, SOURCE["trace_id"], SOURCE["ioc_id"])
            engine.persist_result.assert_not_called()
            producer.send.assert_not_called()
            consumer.commit.assert_not_called()
            conn.rollback.assert_called_once()


    def test_cli_captures_all_offsets_before_injection_and_prints_features(self):
        import soclab

        normalized = {"schema_version": "0.3.0", "trace_id": SOURCE["trace_id"],
                      "wazuh_event_id": SOURCE["wazuh_event_id"], "observed_at": SOURCE["observed_at"],
                      "message_id": "33333333-3333-4333-8333-333333333333",
                      "ioc": {"ioc_id": SOURCE["ioc_id"], "type": "ipv4", "normalized_value": SOURCE["normalized_value"],
                              "observation_count": 1}, "provenance": {**WAZUH, "agent_id": SOURCE["agent_id"]}}
        self.p_row["result_payload"] = deepcopy(self.priority)
        self.rf_row["scored_at"] = self.mbk_row["clustered_at"] = SOURCE["observed_at"]
        topics = (soclab.NORMALIZED_TOPIC, soclab.ML_SCORED_TOPIC, soclab.ML_CLUSTERED_TOPIC, soclab.PRIORITIZED_TOPIC)
        pairs = iter([(record(normalized), None), (record(self.rf), self.rf_row),
                      (record(self.mbk), self.mbk_row), (record(self.priority), self.p_row)])
        operations = []

        def offsets(topic):
            operations.append(topic)
            return {0: 10}

        def inject(**kwargs):
            operations.append("inject")
            self.assertRegex(kwargs["username"], r"^cus3-[0-9a-f]+-e01$")
            self.assertTrue(kwargs["srcip"].startswith("203.0.113."))

        with patch.multiple(soclab, _cus3_preflight=Mock(return_value=(SOURCE["agent_id"], ROOT)),
                            _cus2_kafka_offsets=offsets, append_synthetic_event=inject,
                            _cus3_source=Mock(return_value={**SOURCE, "observation_total": 1}),
                            _cus3_pair=Mock(side_effect=lambda *a, **kw: next(pairs))), patch("builtins.print") as output:
            args = types.SimpleNamespace(agent_name=None, timeout=1, show_features=True)
            self.assertEqual(soclab.cus3_demo(args), 0)
        self.assertEqual(operations, [*topics, "inject"])
        lines = [call.args[0] for call in output.call_args_list]
        self.assertEqual(sum(line.endswith("| YES") for line in lines), 28)
        self.assertTrue(any("[OK] CUS-3" in line and demo.VALIDATION in line for line in lines))
