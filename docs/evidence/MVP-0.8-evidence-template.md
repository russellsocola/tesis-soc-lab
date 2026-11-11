# Evidencia MVP 0.8 — plantilla

## 1. Regresión local

```powershell
python soclab.py test-soar
```

Esperado: 7 tests OK.

## 2. Plataforma

```powershell
python soclab.py platform-up
python soclab.py status
python soclab.py soar-health
```

Capturar `soclab-soar-gateway` healthy y `execution_mode=LAB_SIMULATOR`.

## 3. E2E HITL -> SOAR

```powershell
python soclab.py soar-test
```

Guardar:

- `trace_id`;
- `priority_result_id`;
- `analyst_action_id`;
- `response_request_id`;
- `execution_id`;
- `control_id`;
- `control_expires_at`;
- `real_firewall_or_endpoint_modified: false`.

## 4. Persistencia

```powershell
python soclab.py soar-peek
```

## 5. Kafka

```powershell
python soclab.py kafka-peek --topic soc.actions.requested --tail 3
python soclab.py kafka-peek --topic soc.actions.results --tail 3
```

## 6. Consola

Abrir `http://127.0.0.1:8080`, generar manualmente `REQUEST_RESPONSE` y capturar la sección **Respuesta SOAR**.

## 7. Shuffle opcional

Solo después de validar `LAB_SIMULATOR`:

```powershell
python soclab.py shuffle-init
python soclab.py shuffle-up
python soclab.py shuffle-open
```

Crear workflow Webhook, configurar `SHUFFLE_WEBHOOK_URL` y cambiar `SOAR_EXECUTION_MODE=SHUFFLE_WEBHOOK`. No usar acciones permanentes/disruptivas durante la evidencia de tesis.
