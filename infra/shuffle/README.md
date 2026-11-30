# Shuffle SOAR opcional — MVP 0.9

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

- El modo por defecto del MVP 0.9 es `LAB_SIMULATOR`.
- El stack Shuffle es opcional y no es requisito para validar primero el circuito HITL→SOAR.
- No uses un workflow que aplique bloqueo permanente, borrado o aislamiento real durante las pruebas de tesis.
- La integración `SHUFFLE_WEBHOOK` demuestra despacho y callback; la seguridad de producción (TLS, RBAC, secretos, segregación de red y hardening) queda fuera del sandbox.

## CUS-5 · Workflow de laboratorio endurecido

El export [TESIS-CUS5-v1.0.0.json](workflows/TESIS-CUS5-v1.0.0.json) deja
intacto el export histórico. Importar como workflow separado y mantener
el webhook detenido durante la inspección.

En Shuffle 2.2.1 el nodo Shuffle Tools 1.2.0 ejecuta código estático y
expone la instancia del SDK como `self`. El SDK 0.0.40 obtiene
`current_execution_id` de `EXECUTIONID`. La expresión exacta del
callback es `str(UUID(self.current_execution_id))`. El argumento del
webhook se lee de `self.full_execution["execution_argument"]`. Las
referencias de UI `$exec.callback.url` y `$exec.callback.token`
equivalen aquí a leer `event["callback"]["url"]` y
`event["callback"]["token"]` tras decodificar ese argumento.

La única acción hace POST a `/api/v1/shuffle/callback`. El token
dinámico se usa exclusivamente como header `X-SOC-LAB-Callback-Token`.
Se evita el conector HTTP 1.4.0 del export histórico porque su
`splitheaders` registra los headers salientes. El nuevo nodo devuelve
solo confirmación de entrega y, cuando aplica, estado. No devuelve
respuesta HTTP, excepción ni argumento. La retención del argumento
original por Shuffle es independiente de esta salida. Preservar el
acceso restringido al historial y evitar trazas HTTP de bajo nivel.

TEMP_BLOCK_IP solo valida el contrato de laboratorio. Se acepta una IPv4
TEST-NET, TTL de 30 a 3600 s y los flags de acción temporal de laboratorio.
Un contrato rechazado genera callback FAILED. Un fallo de transporte,
un destino inválido o un ID runtime inválido deja el callback sin
confirmar. El destino se restringe a host.docker.internal o soclab-soar-gateway y
a la ruta del callback configurado. La importación debe generar una URL
nueva de webhook para este workflow. No hay reintento o redirección automática. LAB_ENGINEERING y
NO_REAL_FIREWALL_BLOCKING aplican a toda la demostración.

Fuentes de implementación: [Shuffle Tools 1.2.0](https://github.com/Shuffle/python-apps/blob/master/shuffle-tools/1.2.0/src/app.py),
[SDK 0.0.40](https://pypi.org/project/shuffle-sdk/0.0.40/),
[worker Shuffle v2.2.1](https://github.com/Shuffle/Shuffle/blob/v2.2.1/functions/onprem/worker/worker.go)
y [HTTP 1.4.0](https://github.com/Shuffle/python-apps/blob/master/http/1.4.0/src/app.py).
