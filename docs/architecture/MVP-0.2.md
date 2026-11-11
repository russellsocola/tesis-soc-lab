# MVP 0.2 — Wazuh alert stream to Kafka

## Objective

Prove that an alert already processed by Wazuh can leave the SIEM boundary, receive an end-to-end trace identifier and be delivered to a project-owned event bus without placing Kafka in front of Wazuh agents.

## Runtime flow

```text
synthetic.log
    |
    v
Wazuh Agent
    |
    v
Wazuh Manager -- rules / L1 correlation
    |
    +--> Wazuh Indexer / Dashboard
    |
    +--> alerts.json (read-only Docker volume)
              |
              v
       ingest-bridge
              |
              | event-envelope-v0.2
              v
       Kafka: soc.alerts.raw
```

## Boundary decision

Wazuh remains responsible for collection, decoding, rules and first-level correlation. The project-owned bridge only consumes the resulting alert stream. This means a Kafka or bridge failure does not interrupt Wazuh's native ingestion path.

## Traceability

Each published record receives a deterministic UUID `trace_id`. The original Wazuh `id` remains available as `event_id`, and the complete Wazuh alert is preserved in `raw` for this laboratory increment.

## First-run replay policy

The bridge seeks to the current end of `alerts.json` the first time it starts. It therefore does not flood Kafka with all alerts generated before MVP 0.2 was enabled. Subsequent restarts resume from the persisted byte offset. File rotation/truncation is detected and the bridge reopens the current alert file.

## Topics

| Topic | Purpose | Retention in sandbox |
|---|---|---:|
| `soc.alerts.raw` | Correlated Wazuh alerts for downstream project services | 72 h |
| `soc.dlq` | Bridge transform/publish failures | 7 d |

Retention values are laboratory engineering decisions, not thesis performance results or sector-defense requirements.

## Acceptance criterion

A unique synthetic SSH failure must be:

1. visible/processable in Wazuh;
2. read from Wazuh `alerts.json`;
3. published to `soc.alerts.raw`;
4. retrievable from Kafka with the same source record plus a `trace_id`.

Run `python soclab.py kafka-test` to exercise this criterion.
