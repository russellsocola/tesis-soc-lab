# Arquitectura MVP 0.8 — Human-approved SOAR

## Objetivo

Añadir respuesta orquestada sin romper el principio Human-in-the-Loop validado en MVP 0.7. Una acción disruptiva no nace del `priority_score`; nace de una decisión explícita `REQUEST_RESPONSE` registrada en `analyst_actions`.

## Flujo

```text
Wazuh -> IoC -> RF + MBK -> Priority Engine -> SOC Analyst Console
                                                |
                                      REQUEST_RESPONSE
                                                |
                                      response_requests
                                                |
                                        SOAR Gateway
                                      /             \
                              LAB_SIMULATOR     SHUFFLE_WEBHOOK
                                   |                  |
                         temporary_controls     Shuffle workflow
                                   |                  |
                         soc.actions.results <--- callback
```

## Modos

### LAB_SIMULATOR

Modo por defecto. Crea un control temporal dentro de PostgreSQL con `active=true` y `expires_at`. No modifica firewall, endpoint, EDR, Wazuh Active Response ni infraestructura de red.

### SHUFFLE_WEBHOOK

El gateway envía la solicitud aprobada a un trigger Webhook de Shuffle. El payload incluye la URL/token de callback para que el workflow reporte `SUCCEEDED` o `FAILED`.

## Trazabilidad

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

## Política

- versión: `soar-0.1.0-lab`;
- acción inicial: `TEMP_BLOCK_IP`;
- objetivo inicial: IPv4;
- TTL permitido: 30–3600 s;
- TTL de UI: 300 s;
- toda solicitud debe originarse en `REQUEST_RESPONSE`.

## Seguridad

MVP 0.8 sigue siendo un sandbox. `LAB_SIMULATOR` es la evidencia E2E primaria. `SHUFFLE_WEBHOOK` es integración opcional y debe configurarse conscientemente. No se implementan bloqueos permanentes ni automatización destructiva.
