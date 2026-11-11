# SOC Lab incremental roadmap

## MVP 0.1 — VALIDADO

Wazuh single-node + agente de laboratorio + evento SSH sintético controlado.

## MVP 0.2 — VALIDADO

Wazuh `alerts.json` -> ingest bridge read-only -> Kafka `soc.alerts.raw`, `trace_id`, DLQ, retención y prueba E2E. Validado localmente el 2026-11-04.

## MVP 0.3 — ESTE ZIP

Kafka consumer -> normalizador -> PostgreSQL + `soc.ioc.normalized`.

Incluye:

- extracción inicial IPv4/dominio/URL;
- normalización;
- fingerprint e IDs deterministas;
- separación IoC/observación;
- `first_seen`, `last_seen`, `valid_until`, estado;
- TTL de laboratorio;
- prueba E2E de deduplicación y trazabilidad.

## MVP 0.4

Random Forest: dataset manifest, feature pipeline versionado, entrenamiento reproducible e inferencia sobre `soc.ioc.normalized`.

## MVP 0.5

Mini-Batch K-Means como señal complementaria de clustering/anomalía, versión de modelo y evidencia de estabilidad.

## MVP 0.6

Motor de prioridad que fusione severidad Wazuh, probabilidad RF, señal MBK, vigencia del IoC y contexto.

## MVP 0.7

API + frontend del analista para validar / falso positivo / escalar / aprobar / rechazar.

## MVP 0.8

Shuffle SOAR con acciones simuladas seguras y compuerta Human-in-the-Loop.

## MVP 0.9

Instrumentación y experimentos reproducibles de Accuracy/Macro-F1, FPR/FNR, latencia, MTTD y MTTR.
