# MVP 0.2 — Evidencia de validación local

**Fecha local:** 2026-11-04  
**Entorno:** Docker Desktop / Windows  
**Wazuh:** 4.14.9  
**Kafka:** 4.3.2

## Resultado E2E reportado

```text
[OK] End-to-end event found in Kafka.
trace_id: 010b19ba-540d-51fe-854c-4e6c79db210a
wazuh event_id: 1793844921.14640
rule: 5710 / sshd: Attempt to login using a non-existent user
agent: 001 / wazuh-agent-ce8bab3a0cd1
topic: soc.alerts.raw
```

## Evidencia adicional

El bridge reportó conexión al broker y posicionamiento inicial al final del archivo Wazuh:

```text
connected_to_kafka bootstrap=kafka:29092
initial_seek_end offset=9399
```

Kafka quedó `healthy`; los tópicos `soc.alerts.raw` y `soc.dlq` fueron creados con retenciones de 72 horas y 7 días respectivamente.

## Conclusión

El evento sintético fue recibido por el agente Wazuh, correlacionado mediante la regla 5710, escrito en `alerts.json`, convertido al envelope interno y publicado correctamente en `soc.alerts.raw` preservando trazabilidad mediante `trace_id` y `wazuh event_id`.
