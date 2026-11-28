# Notification Gateway — MVP 0.10.0 foundation

Additive notification service for the SOC laboratory.

## Modes

- `LAB_SIMULATOR`: no external email is sent.
- `AWS_SES`: sends email through Amazon SES using the local shared AWS profile mounted read-only.

No AWS access key or secret key is stored in the repository.

## Current scope

This increment validates the notification subsystem in isolation:

1. policy evaluation (`HIGH`/`CRITICAL` by default);
2. email rendering with traceability;
3. provider dispatch;
4. PostgreSQL persistence;
5. Kafka request/result topics;
6. provider-acceptance SLI and dispatch latency.

It does **not** yet make the Priority Engine publish automatic notification requests. That integration is the next gate after this service passes both simulator and SES tests.

`PROVIDER_ACCEPTED` means the configured provider accepted the message request. It does not prove mailbox delivery.
