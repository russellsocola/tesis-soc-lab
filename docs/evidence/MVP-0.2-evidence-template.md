# Evidence — MVP 0.2 Wazuh -> Kafka

Complete this immediately after the successful test. Store screenshots/logs beside the thesis construction evidence.

## Environment

- Date/time:
- Host OS:
- Docker Desktop / Engine version:
- Wazuh version: 4.14.9
- Kafka version: 4.3.2
- Agent ID/name:

## E-0 — MVP 0.1 baseline

- [ ] Wazuh dashboard reachable.
- [ ] Agent `001` active.
- [ ] Synthetic event visible/processed by Wazuh.

Evidence file(s):

## E-1 — Kafka and bridge containers

Command:

```text
python soclab.py status
```

- [ ] `soclab-kafka` running/healthy.
- [ ] `soclab-ingest-bridge` running.

Evidence file(s):

## E-2 — Topic configuration

Command:

```text
python soclab.py kafka-topics
```

Record:

- `soc.alerts.raw`:
- `soc.dlq`:

Evidence file(s):

## E-3 — End-to-end test

Command:

```text
python soclab.py kafka-test
```

Record:

- unique marker:
- Wazuh event ID:
- trace ID:
- Wazuh rule ID/description:
- Kafka topic:

- [ ] Unique event found in Wazuh.
- [ ] Same event found in Kafka.
- [ ] `trace_id` present.
- [ ] Original Wazuh alert retained in envelope.

Evidence file(s):

## E-4 — Bridge observability

Command:

```text
python soclab.py bridge-logs --tail 50
```

- [ ] log shows `published topic=soc.alerts.raw`.
- [ ] trace ID matches E-3.

## Construction statement for thesis draft

> During the second construction increment, the Wazuh alert stream was connected to an internal Apache Kafka event bus through a read-only integration bridge. The bridge consumed alerts after Wazuh decoding and rule correlation, assigned an end-to-end trace identifier and published the resulting event envelope to `soc.alerts.raw`. The test preserved Wazuh as the first-level SIEM boundary and demonstrated asynchronous delivery without modifying the agent ingestion path. The observed evidence corresponds to the controlled laboratory and is not an operational result of a sector-defense institution.
