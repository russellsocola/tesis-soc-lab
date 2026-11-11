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

## MVP 0.7 — VALIDADO
SOC Analyst Console + workflow Human-in-the-Loop auditable.

## MVP 0.8 — VALIDADO
SOAR Gateway + Shuffle real + worker Docker + callback autenticado y persistencia `SUCCEEDED`.

## MVP 0.9 — ESTE ZIP
Instrumentación experimental reproducible (p50/p95/p99, `MTTD_lab`, `MTTR_lab`, E2E) y compuerta conservadora de calidad para datasets históricos.

## Siguiente fase científica
Revalidación temporal de etiquetas -> `dataset_scientific_ready_v1` -> entrenamiento RF/MBK experimental -> Accuracy, Macro-F1, FPR/FNR, Silhouette y comparación contra baseline.
