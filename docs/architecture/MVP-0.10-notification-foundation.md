# MVP 0.10.0 — Notification foundation

## Objective
Prepare an auditable notification subsystem without modifying the validated CUS-1 baseline or automatically notifying from the Priority Engine yet.

## Architecture

```text
                        (next integration gate)
Priority / CU-04  ------------------------------+
                                                  |
                                                  v
                                      soc.notifications.requested
                                                  |
                                                  v
                                      Notification Gateway
                                      + policy + template
                                          /           \
                                         /             \
                               LAB_SIMULATOR          AWS SES
                                         \             /
                                          \           /
                                           v         v
                                      provider result
                                                  |
                    +-----------------------------+------------------+
                    |                                                |
                    v                                                v
        soc.notifications.results                         PostgreSQL audit
```

## Local API

- `GET /api/health`
- `POST /api/v1/notifications`
- `POST /api/v1/notifications/test`
- `GET /api/v1/notifications/recent`

## Kafka

- `soc.notifications.requested`
- `soc.notifications.results`

Both topics use a laboratory retention of seven days in the helper script.

## Database

Migration `008_notification_schema.sql` adds:

- `notification_policies`;
- `notification_requests`;
- `notification_attempts`;
- `v_notification_metrics`.

## Security

The AWS shared credentials directory is mounted read-only. No AWS secret is committed or placed in the public example configuration.

## Academic limitation

This increment demonstrates engineering functionality. It does not establish an institutional notification policy or an operational CECOCI SLO.
