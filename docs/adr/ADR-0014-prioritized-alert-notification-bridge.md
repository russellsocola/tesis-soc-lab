# ADR-0014 — Automatic prioritized-alert notification bridge

## Status
Accepted for MVP 0.10.1 laboratory integration.

## Context
MVP 0.10.0 validated the Notification Gateway independently with Amazon SES. The laboratory Kafka broker currently exposes a host-oriented listener whose advertised metadata is not safe to consume from an additional Docker container without a controlled dual-listener migration. A previous experimental listener override destabilized Kafka and was reverted.

## Decision
MVP 0.10.1 preserves Kafka unchanged and adds a host-side bridge that consumes `soc.alerts.prioritized` through `kafka-console-consumer.sh` executed inside the already healthy `soclab-kafka` container. The bridge maps the prioritized event to the CU-07 notification contract and calls the Notification Gateway HTTP API.

This preserves the real Kafka event as the trigger while avoiding changes to the validated broker configuration.

## Flow

`Priority Engine -> soc.alerts.prioritized -> host bridge -> Notification Gateway -> Amazon SES -> recipient`

The same `trace_id` and `priority_result_id`, when present, are propagated into `notification_requests`.

## Constraints
- Laboratory integration only.
- `NOTIFICATION_KAFKA_ENABLED=false` remains on the Notification Gateway itself.
- No production claim is made for the host bridge.
- A later increment may migrate this bridge into a container after Kafka dual listeners are implemented and regression tested.
- Deduplication remains enforced by the Notification Gateway.
