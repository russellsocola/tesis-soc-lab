# MVP 0.10.1 evidence — automatic CU-07 notification

## Execution
- Date/time:
- Execution mode: `LAB_SIMULATOR` / `AWS_SES`
- Recipient: simulator / verified laboratory mailbox
- Notification policy: `notify-0.1.0-lab`

## Trigger evidence
- Source topic: `soc.alerts.prioritized`
- trace_id:
- priority_result_id:
- priority:
- priority_score:
- IoC:

## Notification evidence
- notification_id:
- status:
- provider:
- provider_message_id:
- dispatch_latency_ms:

## Acceptance checks
- [ ] Prioritized event came from the real pipeline.
- [ ] Bridge did not fabricate trace_id.
- [ ] Notification request preserves the same trace_id.
- [ ] HIGH/CRITICAL was accepted or a controlled provider failure was persisted.
- [ ] MEDIUM/LOW remains suppressed by policy.
- [ ] No manual `/notifications/test` endpoint was used as the trigger.

## Scope
Laboratory engineering evidence. Not an institutional notification policy or operational SLO claim.
