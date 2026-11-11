# tesis-soc-lab — MVP 0.8.0

**Human-approved SOAR + ejecución temporal segura + adaptador opcional a Shuffle.**

MVP 0.8 es acumulativo sobre la baseline 0.7 validada. Conserva Wazuh, Kafka, PostgreSQL, Random Forest, Mini-Batch K-Means, Priority Engine y SOC Analyst Console.

> Seguridad de laboratorio: el modo por defecto es `LAB_SIMULATOR`. Una solicitud `REQUEST_RESPONSE` crea y ejecuta un control temporal **solo dentro del estado del prototipo**. No modifica firewall, endpoint, Wazuh Active Response ni red real. Shuffle se habilita explícitamente mediante `SHUFFLE_WEBHOOK`.

## Arquitectura

```text
Wazuh -> Kafka -> Normalizer -> IoC
                         |-> Random Forest
                         |-> Mini-Batch K-Means
                                   |
                              Priority Engine
                                   |
                         soc.alerts.prioritized
                                   |
                         SOC Analyst Console
                                   |
                          REQUEST_RESPONSE
                                   |
                          response_requests
                                   |
                             SOAR Gateway
                         /                  \
                LAB_SIMULATOR          SHUFFLE_WEBHOOK
                     |                      |
              temporary_control       Shuffle workflow
                     |                      |
              soc.actions.results <---- callback
```

## Regla de seguridad central

**El score de prioridad no ejecuta una respuesta.** La única vía de respuesta del MVP 0.8 es:

```text
priority_result
 -> decisión humana REQUEST_RESPONSE
 -> analyst_action auditada
 -> response_request aprobada
 -> SOAR Gateway
```

## Política SOAR inicial

- versión: `soar-0.1.0-lab`;
- acción: `TEMP_BLOCK_IP`;
- objetivo soportado: IPv4;
- TTL: 30–3600 segundos;
- TTL UI: 300 segundos;
- modo default: `LAB_SIMULATOR`.

## Nuevos topics Kafka

- `soc.actions.requested` — solicitud aprobada enviada al ejecutor;
- `soc.actions.results` — resultado, fallo o expiración.

Ambos usan 7 días de retención en el laboratorio.

## Persistencia

La migración `006_soar_schema.sql` agrega:

- `response_requests`;
- `response_executions`;
- `temporary_controls`;
- `v_soar_response_status`.

Trazabilidad:

```text
wazuh_event_id
 -> trace_id
 -> ioc_id
 -> priority_result_id
 -> case_id
 -> analyst_action_id
 -> response_request_id
 -> response_execution_id
 -> control_id / external_execution_id
 -> soar_policy_version
```

## Prueba recomendada

No borres los volúmenes de 0.7.

```powershell
python soclab.py test-soar
python soclab.py platform-up
python soclab.py status
python soclab.py soar-health
python soclab.py soar-test
python soclab.py soar-peek
python soclab.py kafka-peek --topic soc.actions.requested --tail 3
python soclab.py kafka-peek --topic soc.actions.results --tail 3
python soclab.py console-open
```

### Criterio E2E en modo default

`soar-test` debe demostrar:

```text
[OK] Human-in-the-Loop approval created a versioned SOAR response request.
[OK] SOAR LAB_SIMULATOR executed the approved temporary response.
[OK] Same trace links priority_result -> analyst approval -> response_request -> simulated execution.
real_firewall_or_endpoint_modified: false
```

## Consola 0.8

La UI sigue en:

```text
http://127.0.0.1:8080
```

`Solicitar respuesta` crea por defecto:

```text
TEMP_BLOCK_IP
TTL = 300 s
```

Tras el despacho, el detalle muestra estado de la solicitud, executor, TTL, `control_id` y expiración cuando aplica.

## Shuffle opcional

MVP 0.8 incluye `infra/shuffle/` con un stack separado y versionado para laboratorio. **No se arranca desde `platform-up`** porque Shuffle on-prem consume recursos adicionales y tiene su propio OpenSearch.

```powershell
python soclab.py shuffle-init
python soclab.py shuffle-up
python soclab.py shuffle-status
python soclab.py shuffle-open
```

La UI usa `http://127.0.0.1:3001`; OpenSearch de Shuffle se publica en `127.0.0.1:9201` para no colisionar con Wazuh Indexer.

Luego crea un workflow con trigger Webhook, configura en `infra/platform/pin.env`:

```text
SOAR_EXECUTION_MODE=SHUFFLE_WEBHOOK
SHUFFLE_WEBHOOK_URL=http://host.docker.internal:5001/api/v1/webhooks/webhook_<uuid>
```

y ejecuta otra vez:

```powershell
python soclab.py platform-up
python soclab.py soar-health
python soclab.py soar-test
```

El payload de Shuffle incluye `callback.url` y `callback.token` para que el workflow reporte finalización al gateway.

## Alcance académico

- `LAB_SIMULATOR` valida orquestación, reversibilidad, trazabilidad y gate humano; **no es contención real**.
- `SHUFFLE_WEBHOOK` valida integración con el SOAR, pero la eficacia de un playbook real debe evaluarse por separado.
- RF/MBK siguen siendo engineering seeds (`NOT_FOR_RESEARCH_CLAIMS`).
- pesos/umbrales de prioridad siguen siendo política de ingeniería no calibrada.
- autenticación/RBAC institucional, TLS, vault/secrets, segregación de red y hardening siguen fuera del sandbox.

## Evidencia

- `docs/evidence/MVP-0.7-validated-2026-11-07.md`
- `docs/evidence/MVP-0.8-evidence-template.md`
- `docs/architecture/MVP-0.8.md`
- `docs/adr/ADR-0011-human-approved-soar-shuffle-adapter.md`
- `docs/contracts/soar-action-request-v0.8.schema.json`
- `docs/contracts/soar-action-result-v0.8.schema.json`

## Siguiente incremento

MVP 0.9 instrumentará la evaluación experimental: timestamps por etapa, p50/p95/p99, MTTD y MTTR, además de exportación reproducible de resultados para la tesis.
