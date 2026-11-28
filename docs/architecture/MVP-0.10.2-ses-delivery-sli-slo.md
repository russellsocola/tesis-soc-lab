# MVP 0.10.2 — SES Delivery Events + SLI/SLO

## Objective

Extend CU-07 from provider acceptance to provider feedback observability. `PROVIDER_ACCEPTED` remains the result of the SES SendEmail API call; `DELIVERY`, `BOUNCE`, and `COMPLAINT` are separate asynchronous provider events.

## Flow

1. Priority alert reaches Notification Gateway.
2. Gateway sends through AWS SES using `SES_CONFIGURATION_SET`.
3. SES returns `MessageId`; request persists as `PROVIDER_ACCEPTED`.
4. Configuration Set publishes provider events to SNS.
5. SNS writes events to SQS.
6. `soclab-ses-event-consumer` long-polls SQS.
7. Consumer correlates `mail.messageId` to `notification_requests.provider_message_id`.
8. The consumer appends the event once by payload hash. The reconciliation view links it
   by MessageId as soon as both sides exist, regardless of commit order.
9. CLI computes SLIs and evaluates provisional laboratory SLO gates.

## Dispatch and delivery facts

PostgreSQL reserves the deduplication key before dispatch. The request transitions through
RESERVED and DISPATCHING to PROVIDER_ACCEPTED, FAILED_CONTROLLED or OUTCOME_UNKNOWN.
The gateway does not retry an ambiguous send. A crash or database failure during a send can
leave DISPATCHING for review. Duplicate responses retain SUPPRESSED_DUPLICATE and expose
original_status and the durable result, including the original MessageId once known.
An operator must resolve ambiguity before any intentional resend.

SES sends the request UUID and, when it is a UUID, the trace ID as EmailTags. The consumer
prefers a known MessageId and can recover a missing MessageId through the request UUID.
The trace tag corroborates that match because one trace can span multiple requests.
The request records SES_EVENT_RECONCILIATION, the immutable evidence event ID and the
reconciliation time. Recovery uses the recorded receipt for the grace clock and leaves
dispatch latency unset. A late synchronous response cannot downgrade a recovered state.

Migration 010 exposes immutable provider events through reconciliation and facts views.
Independent timestamps use the first event time of each type. The display projection
uses this precedence in descending order. Complaint, bounce, delivery, reject,
rendering failure, delay and send.
Delivery latency uses only the first DELIVERY timestamp and the original request timestamp.
A negative interval yields a missing latency sample.

## SLIs

- The CLI reports its database snapshot time and selects AWS SES requests in the requested
  window, or the request IDs from a single experiment.
- Unresolved dispatches count as requests without recorded acceptance and are reported
  separately. Dispatch p95 uses accepted sends with latency samples.
- eligible_count counts accepted requests past the observation grace period, measured
  from acceptance. pending_count counts accepted requests still inside it.
  observed_count counts eligible requests with at least one DELIVERY, BOUNCE or COMPLAINT.
- Delivery rate divides distinct eligible requests with DELIVERY by all eligible requests
  once there is an observed outcome. Delivery p95 uses eligible delivery latency samples.
  Bounce and complaint rates divide requests with each event by the observed cohort.
  Outcomes can overlap. A complaint after a delivery contributes to both counts.
- NOTIFICATION_SLO_OBSERVATION_GRACE_SECONDS defaults to 120 seconds.
  NOTIFICATION_SLO_MIN_SAMPLE_SIZE defaults to five observations per check.
  Missing or undersized samples yield INSUFFICIENT_DATA.

The historical SQL view exposes raw_* rates with no grace period. These rates are
descriptive only. The cohort-based CLI output is the provisional SLO evaluation.

## Scope warning

All thresholds in `notify-slo-0.1.0-lab` are provisional engineering gates for validating instrumentation and breach evaluation. They are not CECOCI institutional SLOs and are not research-result claims.


## Offline verification

Run the Python tests from the repository root with python -B -m unittest discover -s tools/tests.
The PostgreSQL migration and fact tests run in memory with PGlite.
Set NOTIFICATION_PGLITE_MODULE to the absolute path of an installed @electric-sql/pglite package
and run node --test tools/tests/test_notification_delivery_postgres.cjs.
Set NOTIFICATION_TEST_PYTHON to the Python executable if python is outside PATH.
These tests use synthetic records and a simulated provider.
