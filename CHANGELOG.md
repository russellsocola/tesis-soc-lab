# Changelog

## 0.2.3 — kafka-python 3.x compatibility hotfix

- Removed the obsolete `NoBrokersAvailable` import. `kafka-python` 3.x removed that exception; bootstrap failures now surface as `KafkaTimeoutError` / `KafkaError` subclasses.
- Bridge startup retries now catch supported `KafkaError` and `OSError` exceptions.
- `kafka-up` requires the ingest bridge to remain stable for 8 seconds before reporting success.
- Pipeline preflight additionally detects a bridge that is currently restart-looping.
- No Wazuh, Kafka data, topics, or volumes need to be deleted for this upgrade.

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

## 0.2.1 - 2026-11-02

Hotfix after first Windows/Docker Desktop integration test.

- Fixed ingest bridge crash loop with `kafka-python` 3.x: replaced removed `api_version_auto_timeout_ms` with `bootstrap_timeout_ms`.
- Added pipeline preflight to `kafka-test` so paused Wazuh/agent containers are detected before the 60-second wait.
- `kafka-up` now verifies that the ingest bridge remains running and prints its recent logs on failure.
- No schema, topic, retention, or Wazuh version changes.
- Added `python soclab.py resume` to unpause Wazuh central and lab-agent containers safely.
- `status` now warns when paused Wazuh containers or an unstable bridge are detected.


## 0.2.2 - 2026-11-04

Docker Desktop pause-state recovery hotfix.

- `kafka-up` now detects and unpauses paused `soclab-platform` containers before invoking Docker Compose.
- `resume` now covers all three Compose projects: Wazuh central, Wazuh lab agent, and Kafka + ingest bridge.
- `status` now reports paused platform containers explicitly and points to the recovery command.
- Preserves Kafka data, Wazuh data, registered agents, topic retention, and event-envelope schema.
- No destructive `down -v` or volume migration is required.
