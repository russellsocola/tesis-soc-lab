# ADR-0013 — Decouple alert notification through a Notification Gateway

## Status
Proposed for MVP 0.10.0 foundation.

## Context
The project requires alert notifications to authorized recipients, initially by email and potentially by WhatsApp later. Embedding email delivery inside Wazuh, the Priority Engine, or the analyst console would couple core detection logic to a specific communications provider.

## Decision
Introduce a `Notification Gateway` as an independent service.

Flow prepared by this increment:

`producer -> soc.notifications.requested -> Notification Gateway -> provider -> soc.notifications.results`

Two execution modes are supported:

- `LAB_SIMULATOR` for reproducible/offline laboratory tests;
- `AWS_SES` for controlled real email tests.

AWS credentials are not copied into the repository or `pin.env`. The container receives the user's shared AWS profile directory as a read-only mount and selects the configured profile using `AWS_PROFILE`.

## Notification policy
The engineering seed policy notifies `HIGH` and `CRITICAL` alerts and suppresses `LOW`/`MEDIUM` by default. This is a laboratory policy and is explicitly **NOT_FOR_OPERATIONAL_POLICY_CLAIMS**.

## Evidence and metrics
The service persists request and attempt records and measures:

- provider acceptance rate;
- provider dispatch latency.

`PROVIDER_ACCEPTED` is not equivalent to `DELIVERED`. Delivery/bounce/complaint events require a later SES Configuration Set/event-publishing increment.

## Consequences
Positive:
- provider/channel decoupling;
- auditability;
- future WhatsApp adapter without changing detection logic;
- offline simulator remains available.

Trade-offs:
- an additional service and Kafka topics must be operated;
- SES sandbox and provider limits apply to real tests;
- SLO values remain engineering criteria until the adviser requirement is formally frozen.
