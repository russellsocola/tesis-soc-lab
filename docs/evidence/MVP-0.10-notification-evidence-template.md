# MVP 0.10.0 — Notification evidence template

Date:
Branch:
Commit:
Execution mode: `LAB_SIMULATOR | AWS_SES`
AWS region:

## Gate NTF-01 — Unit tests

Command:

```powershell
python tools/notification_cli.py unit
```

Result: PASS / FAIL

## Gate NTF-02 — Service health

```powershell
python tools/notification_cli.py health
```

Result: PASS / FAIL

## Gate NTF-03 — Provider acceptance

```powershell
python tools/notification_cli.py test
```

Expected status: `PROVIDER_ACCEPTED`

Provider message ID recorded: YES / NO

Do not paste AWS credentials into this evidence file.

## Gate NTF-04 — Policy suppression

```powershell
python tools/notification_cli.py policy-test --priority MEDIUM
```

Expected: `SUPPRESSED_POLICY`

## Gate NTF-05 — Traceability / persistence

```powershell
python tools/notification_cli.py peek --limit 10
```

Verify:
- notification_id;
- trace_id;
- priority;
- provider;
- status;
- dispatch latency.

## Gate NTF-06 — 20-run engineering experiment

Use SES mailbox simulator for AWS mode:

```powershell
python tools/notification_cli.py experiment --runs 20 --interval 1.1
```

Record:
- acceptance rate;
- p50/p95/p99 dispatch latency;
- failures.

Measurement scope: provider acceptance, **not mailbox delivery**.
