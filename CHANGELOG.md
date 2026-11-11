# Changelog

## 0.2.0 — 2026-11-02

- Added Apache Kafka single-node KRaft stack pinned to 4.3.2.
- Added read-only Wazuh `alerts.json` ingest bridge.
- Added deterministic end-to-end `trace_id`.
- Added `soc.alerts.raw` and `soc.dlq` topic provisioning/retention.
- Added bridge offset persistence and basic rotation handling.
- Added `kafka-up`, `kafka-test`, `kafka-peek`, `kafka-topics`, `bridge-logs` and related CLI commands.
- Added event-envelope v0.2 JSON Schema/example.
- Added architecture/ADR/evidence documents.
- Improved compatibility when MVP 0.1 remains running from a different local folder.

## 0.1.0 — 2026-11-02

- Wazuh 4.14.9 single-node bootstrap.
- Laboratory Wazuh agent.
- Controlled synthetic SSH failure source.
- Baseline architecture/evidence documentation.
