# CU-07 automatic notification demo — MVP 0.10.1

## Precondition
Notification Gateway already validated in `AWS_SES` or `LAB_SIMULATOR` mode.

Recommended for repeatable engineering tests:

```env
SES_DEFAULT_RECIPIENT=success@simulator.amazonses.com
NOTIFICATION_KAFKA_ENABLED=false
```

## Option A — controlled two-terminal demo

Terminal A:

```powershell
python tools\notification_cli.py bridge-once --timeout 180
```

Terminal B, after Terminal A begins listening:

```powershell
python soclab.py cus1-demo --attackers 4 --events-per-attacker 2
```

Expected path:

```text
CUS-1 event -> RF/MBK -> Priority Engine -> soc.alerts.prioritized
-> automatic bridge -> Notification Gateway -> policy -> SES
```

The bridge ignores policy-suppressed messages until it receives one accepted HIGH/CRITICAL message.

## Option B — one-command laboratory demo

```powershell
python tools\notification_cli.py auto-demo --timeout 180
```

Expected final line:

```text
[OK] CU-04/CU-07 automatic notification path verified
```

## Evidence
Afterwards:

```powershell
python tools\notification_cli.py peek --limit 10
```

Verify that the notification row shares the `trace_id` printed by the prioritized event/demo.
