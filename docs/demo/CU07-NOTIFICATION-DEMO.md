# CU-07 notification foundation — demo script

This is a foundation demo, not yet the final automatic CU-04 → CU-07 integration.

## 1. Start the validated core platform

```powershell
python soclab.py platform-up
```

## 2. Start notification service

```powershell
python tools/notification_cli.py up
```

## 3. Verify simulator first

Configure `NOTIFICATION_EXECUTION_MODE=LAB_SIMULATOR` in local `infra/platform/pin.env` and run:

```powershell
python tools/notification_cli.py test
python tools/notification_cli.py policy-test --priority MEDIUM
python tools/notification_cli.py peek --limit 10
```

## 4. Enable SES

Only after simulator passes, configure the local ignored `pin.env`:

```text
NOTIFICATION_EXECUTION_MODE=AWS_SES
AWS_PROFILE=soc_ses
AWS_REGION=us-east-1
HOST_AWS_DIR=C:/Users/<user>/.aws
SES_FROM_EMAIL=<verified SES identity>
SES_DEFAULT_RECIPIENT=success@simulator.amazonses.com
```

Restart:

```powershell
python tools/notification_cli.py down
python tools/notification_cli.py up
python tools/notification_cli.py test
```

## 5. Narrative

> La alerta no envía correos directamente desde el motor analítico. El Notification Gateway aplica una política versionada, selecciona un proveedor y conserva el resultado y la latencia. En esta fase verificamos la capacidad de notificación; la activación automática desde CU-04 se incorpora en el siguiente gate.
