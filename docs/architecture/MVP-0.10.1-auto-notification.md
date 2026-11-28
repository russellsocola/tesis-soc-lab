# MVP 0.10.1 — CU-04 to CU-07 automatic notification

## Objective
Remove the manual `notification_cli.py test` trigger from the functional path. A real prioritized event emitted by the existing Priority Engine becomes the notification trigger.

## Laboratory path

```text
Wazuh / IoC pipeline
        |
RF + Mini-Batch K-Means
        |
Priority Engine
        |
soc.alerts.prioritized
        |
priority_notification_bridge.py   (host laboratory adapter)
        |
POST /api/v1/notifications
        |
Notification Gateway policy
        | HIGH / CRITICAL
Amazon SES
        |
recipient
```

LOW and MEDIUM remain `SUPPRESSED_POLICY` under `notify-0.1.0-lab`.

## Traceability
The bridge attempts to preserve:
- `trace_id` (mandatory for automatic dispatch);
- `priority_result_id`;
- priority level and score;
- IoC;
- Wazuh rule evidence;
- RF probability;
- MBK cluster and distance.

The mapper tolerates nested JSON contracts so the bridge does not couple itself to one presentation shape. Events without `trace_id` or priority are rejected rather than inventing identifiers.

## Important scope statement
This is a laboratory adapter. It does not alter the validated Kafka broker listeners. The final container-to-container implementation is deferred until a dual-listener Kafka migration is explicitly regression tested.
