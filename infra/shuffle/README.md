# Shuffle SOAR opcional — MVP 0.8

El stack principal de SOC Lab **no arranca Shuffle automáticamente**. Shuffle on-prem incluye frontend, backend, Orborus y OpenSearch y requiere recursos adicionales. Este directorio permite levantarlo de forma separada y conectarlo al `soclab-soar-gateway` mediante un Webhook.

## Arranque opcional

```powershell
python soclab.py shuffle-init
python soclab.py shuffle-up
python soclab.py shuffle-status
python soclab.py shuffle-open
```

La UI queda en `http://127.0.0.1:3001`. OpenSearch de Shuffle usa el puerto host `9201`, evitando colisión con Wazuh Indexer (`9200`).

## Crear workflow

1. Ingresa a Shuffle y crea/activa un workflow.
2. Arrastra un **Webhook** como trigger y actívalo.
3. Configura, para el laboratorio, acciones no disruptivas o simuladas. El payload entrante contiene `approval`, `response` y `callback`.
4. Al finalizar, usa una acción HTTP para `POST` a `$exec.callback.url` con header `X-SOC-LAB-Callback-Token: $exec.callback.token` y JSON:

```json
{
  "request_id": "$exec.request_id",
  "status": "SUCCEEDED",
  "external_execution_id": "<shuffle execution id>",
  "result": {"lab_only": true, "message": "workflow completed"}
}
```

5. Copia la URL del webhook en `infra/platform/pin.env` como `SHUFFLE_WEBHOOK_URL=...`, cambia `SOAR_EXECUTION_MODE=SHUFFLE_WEBHOOK` y ejecuta `python soclab.py platform-up`.

Para Docker Desktop, si Shuffle publica el webhook en `localhost:5001`, el gateway normalmente debe usar `http://host.docker.internal:5001/...` para alcanzarlo desde su contenedor. Para que un workflow de Shuffle pueda llamar de vuelta al gateway mediante `host.docker.internal:8091`, puede ser necesario cambiar explícitamente `SOAR_GATEWAY_BIND=0.0.0.0` en `infra/platform/pin.env`. Hazlo solo en una red de laboratorio confiable y vuelve a `127.0.0.1` al terminar.

## Alcance

- El modo por defecto del MVP 0.8 es `LAB_SIMULATOR`.
- El stack Shuffle es opcional y no es requisito para validar primero el circuito HITL→SOAR.
- No uses un workflow que aplique bloqueo permanente, borrado o aislamiento real durante las pruebas de tesis.
- La integración `SHUFFLE_WEBHOOK` demuestra despacho y callback; la seguridad de producción (TLS, RBAC, secretos, segregación de red y hardening) queda fuera del sandbox.
