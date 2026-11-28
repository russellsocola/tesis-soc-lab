# ADR-0015 — SES event feedback through SNS/SQS

Status: accepted for laboratory MVP 0.10.2.

## Decision

Use an Amazon SES Configuration Set with an SNS event destination and an SQS subscription. A local Docker consumer polls SQS and persists provider feedback.

## Rationale

- No inbound public endpoint is required on the development workstation.
- SQS provides controlled polling, retry behavior, and durable buffering.
- Provider feedback is decoupled from synchronous notification dispatch.
- SES MessageId provides a direct correlation key with the existing notification record.
- Runtime permissions remain narrow: send email plus read/delete from one queue.

## Rejected for this MVP

- Public HTTPS webhook: requires exposing a local service.
- CloudWatch-only metrics: insufficient for per-message MessageId correlation and delivery latency.
- Treating `PROVIDER_ACCEPTED` as delivery: technically incorrect.

## Scope

Laboratory engineering only; not a CECOCI production architecture decision.
