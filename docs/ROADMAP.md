# SOC Lab incremental roadmap

## MVP 0.1 — DONE locally

Wazuh single-node + laboratory agent + controlled synthetic SSH event.

Acceptance evidence reported by the team on 2026-11-02: dashboard available and agent 001 active. Preserve screenshots in the project evidence repository.

## MVP 0.2 — THIS ZIP

Wazuh `alerts.json` -> read-only ingest bridge -> Apache Kafka `soc.alerts.raw`, deterministic trace IDs, DLQ, retention and end-to-end test.

## MVP 0.3

Kafka consumer -> event/IoC normalizer -> PostgreSQL operational state. Add IoC observation/freshness model and initial REST read API.

## MVP 0.4

Random Forest training/inference service with versioned feature pipeline and reproducible dataset manifest.

## MVP 0.5

Mini-Batch K-Means complementary clustering/anomaly signal with separate model version and stability evidence.

## MVP 0.6

Priority service fusing Wazuh severity, RF probability, MBK signal, IoC freshness and contextual evidence.

## MVP 0.7

Analyst frontend + API for validate / false-positive / escalate / approve / reject decisions.

## MVP 0.8

Shuffle SOAR integration with safe simulated actions and Human-in-the-Loop gate.

## MVP 0.9

Instrumentation and reproducible baseline-vs-prototype experiments for latency, Accuracy/Macro-F1, FPR/FNR, MTTD and MTTR.
