# MVP 0.4 — evidencia validada localmente (2026-11-06)

Validación ejecutada en Docker Desktop/Windows sobre la baseline acumulativa del laboratorio.

## Resultado

- Feature extractor: **4/4 pruebas unitarias OK**.
- Kafka, PostgreSQL, ingest bridge, normalizer y `soclab-ml-scorer`: operativos.
- Topic `soc.ml.scored`: creado con retención de 7 días.
- Migración `002_ml_schema.sql`: aplicada correctamente.
- Modelo: `rf-0.1.0-engineering-seed`.
- Feature schema: `0.4.0`.
- Estado metodológico: `NOT_FOR_RESEARCH_CLAIMS`.
- Prueba E2E: **[OK] End-to-end Random Forest scoring verified.**

## Trazabilidad de la prueba E2E

- `trace_id`: `19eac3cd-c03e-58ff-8ce1-425f385552d0`
- `wazuh_event_id`: `1794021768.2308`
- `ioc_id`: `a6465139-0cbc-511b-a84c-3da9c70d16d8`
- `normalized_value`: `203.0.113.222`
- `result_id`: `8a3c0876-5701-51ea-ad02-773863b0f435`
- `predicted_class`: `malicious`
- `malicious_probability`: `0.873758`
- `inference_latency_ms`: `19.6722`

## Hallazgo que origina 0.4.1

La ejecución reveló dos ambigüedades semánticas del feature schema 0.4.0:

1. `domain_label_count=4` para una IPv4, debido a que el valor se separaba por puntos sin restringir el cálculo a dominios/URLs.
2. `ipv4_is_private=1` para `203.0.113.222`, porque `ipaddress.is_private` no equivale estrictamente a pertenencia a RFC1918.

MVP 0.4.1 corrige estas semánticas sin cambiar la arquitectura ni presentar el modelo semilla como evidencia científica.
