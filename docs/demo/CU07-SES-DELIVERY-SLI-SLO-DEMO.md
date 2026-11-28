# CU-07 demo — SES Delivery Events + SLI/SLO

## Gate 1 — health

```powershell
python tools\notification_cli.py up
python tools\notification_cli.py health
python tools\notification_cli.py events-up
```

Expected: AWS_SES, configured SES configuration set, database true, event consumer running.

## Gate 2 — positive delivery

```powershell
python tools\notification_cli.py delivery-test --scenario success --timeout 120
```

Expected sequence:

`PROVIDER_ACCEPTED -> DELIVERY`

The SES MessageId must correlate the provider event to one notification record.

## Gate 3 — controlled negative scenarios

```powershell
python tools\notification_cli.py delivery-test --scenario bounce --timeout 120
python tools\notification_cli.py delivery-test --scenario complaint --timeout 120
```

Expected events: `BOUNCE`, `COMPLAINT`.

## Gate 4 — SLI experiment

```powershell
python tools\notification_cli.py delivery-experiment --runs 20 --interval 1.1 --timeout 180
```

Report provider acceptance, delivery-event observed rate, dispatch p50/p95, delivery p50/p95 and provisional SLO evaluation.

## Gate 5 — audit evidence

```powershell
python tools\notification_cli.py events-peek --limit 20
python tools\notification_cli.py metrics --window-minutes 60
python tools\notification_cli.py slo --window-minutes 60
```
