# SOC Lab incremental roadmap

## MVP 0.1 — VALIDADO
Wazuh single-node + agente + evento controlado.

## MVP 0.2 — VALIDADO
Wazuh `alerts.json` -> ingest bridge -> Kafka `soc.alerts.raw` con `trace_id`.

## MVP 0.3.1 — VALIDADO
Kafka -> normalizador -> PostgreSQL + `soc.ioc.normalized`; ciclo de vida e idempotencia IoC.

## MVP 0.4 — VALIDADO
Feature pipeline versionado + Random Forest + `ml_models` + `ml_results` + `soc.ml.scored` + prueba E2E.

## MVP 0.4.1 — ESTE ZIP
Endurecimiento semántico del feature schema: RFC1918/documentación/global/loopback/multicast explícitos y labels de dominio restringidos a domain/URL.

## MVP 0.5
Mini-Batch K-Means como señal complementaria de clustering/anomalía, artefacto versionado y persistencia.

## MVP 0.6
Motor de prioridad: severidad Wazuh + probabilidad RF + señal MBK + vigencia/contexto.

## MVP 0.7
API + frontend del analista: validar / falso positivo / escalar / aprobar / rechazar.

## MVP 0.8
Shuffle SOAR + acciones simuladas seguras + Human-in-the-Loop.

## MVP 0.9
Instrumentación y experimentos reproducibles: Accuracy/Macro-F1, FPR/FNR, Silhouette, latencia, MTTD y MTTR.
