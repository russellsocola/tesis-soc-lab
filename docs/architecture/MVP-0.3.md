# MVP 0.3 — Normalización y persistencia de IoCs

## Objetivo

Demostrar que una alerta correlacionada por Wazuh puede convertirse en uno o más IoCs normalizados, persistirse en PostgreSQL y publicarse en Kafka conservando trazabilidad hasta el evento original.

## Flujo

```text
Wazuh -> ingest bridge -> soc.alerts.raw
                         |
                         v
                    normalizer
                    /        \
                   v          v
             PostgreSQL   soc.ioc.normalized
```

## Fronteras

- Wazuh continúa siendo el correlacionador L1.
- Kafka continúa siendo transporte asíncrono.
- PostgreSQL conserva estado operacional propio de la plataforma.
- El normalizador no decide si un IoC es malicioso.
- `confidence=NULL` hasta disponer de evidencia analítica/CTI posterior.
- `ACTIVE` expresa vigencia local, no reputación.

## Tipos iniciales

- IPv4
- IPv6 (normalización soportada; extracción de texto se ampliará en incrementos posteriores)
- dominio
- URL HTTP/HTTPS

## Idempotencia

- `trace_id` es único en `soc_events`.
- `(ioc_type, normalized_value)` es único en `iocs`.
- `(ioc_id, trace_id)` es único en `ioc_observations`.
- `ioc_id`, `observation_id` y `message_id` son UUIDv5 deterministas.
