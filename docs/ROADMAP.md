# SOC Lab incremental roadmap

## MVP 0.1 — VALIDADO
Wazuh single-node + agente + evento controlado.

## MVP 0.2 — VALIDADO
Wazuh `alerts.json` -> ingest bridge -> Kafka `soc.alerts.raw` con `trace_id`.

## MVP 0.3.1 — VALIDADO
Kafka -> normalizador -> PostgreSQL + `soc.ioc.normalized`; ciclo de vida e idempotencia IoC.

## MVP 0.4 — VALIDADO
Feature pipeline versionado + Random Forest + `ml_models` + `ml_results` + `soc.ml.scored` + prueba E2E.

## MVP 0.4.1 — VALIDADO
Feature schema `0.4.1` endurecido semánticamente y RF `rf-0.1.1-engineering-seed` validado E2E.

## MVP 0.5 — ESTE ZIP
Mini-Batch K-Means en paralelo con RF, usando el mismo feature schema 0.4.1; cluster, distancia al centroide, señal normalizada, persistencia y `soc.ml.clustered`.

## MVP 0.6
Motor de prioridad: severidad Wazuh + probabilidad RF + señal MBK + vigencia/contexto.

## MVP 0.7
API + frontend del analista: validar / falso positivo / escalar / aprobar / rechazar.

## MVP 0.8
Shuffle SOAR + acciones simuladas seguras + Human-in-the-Loop.

## MVP 0.9
Instrumentación y experimentos reproducibles: Accuracy/Macro-F1, FPR/FNR, Silhouette, latencia, MTTD y MTTR.
