# SOC Lab incremental roadmap

## MVP 0.1 — VALIDADO
Wazuh single-node + agente + evento controlado.

## MVP 0.2 — VALIDADO
Wazuh `alerts.json` -> bridge -> Kafka `soc.alerts.raw` con `trace_id`.

## MVP 0.3.1 — VALIDADO
Kafka -> normalizador -> PostgreSQL + `soc.ioc.normalized`; ciclo de vida e idempotencia IoC.

## MVP 0.4.1 — VALIDADO
Feature schema `0.4.1` + Random Forest engineering seed.

## MVP 0.5 — VALIDADO
Mini-Batch K-Means en paralelo con RF, misma representación de 28 features.

## MVP 0.6 — VALIDADO
Motor híbrido explicable -> `priority_score`, LOW/MEDIUM/HIGH/CRITICAL y `soc.alerts.prioritized`.

## MVP 0.7 — ESTE ZIP
API + SOC Analyst Console en localhost + workflow Human-in-the-Loop auditable: validar, falso positivo, escalar y solicitar respuesta. Sin ejecución SOAR.

## MVP 0.8
Shuffle SOAR + acciones simuladas/temporales + aprobación/rechazo HITL antes de acciones disruptivas.

## MVP 0.9
Instrumentación y experimentos reproducibles: Accuracy/Macro-F1, FPR/FNR, Silhouette, latencia, MTTD y MTTR.

## MVP 0.8 — completed in package

- Human-approved SOAR request entity.
- Safe `LAB_SIMULATOR` with temporary TTL-bound controls.
- `soc.actions.requested` / `soc.actions.results`.
- Optional Shuffle Webhook adapter and separate on-prem stack.
- Next: MVP 0.9 experimental instrumentation (MTTD/MTTR/p95).
