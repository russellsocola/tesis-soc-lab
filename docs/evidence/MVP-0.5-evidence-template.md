# Evidencia — MVP 0.5

## Objetivo
Demostrar que un mismo IoC normalizado genera dos señales analíticas trazables: Random Forest y Mini-Batch K-Means.

## Evidencia a conservar

1. `python soclab.py test-cluster` — 5/5 OK.
2. `python soclab.py platform-up` — RF y MBK running.
3. `python soclab.py cluster-model-info` — modelo `mbk-0.1.0-engineering-seed`, schema 0.4.1, `NOT_FOR_RESEARCH_CLAIMS`.
4. `python soclab.py cluster-test` — `[OK] End-to-end Mini-Batch K-Means clustering verified`.
5. El mismo `trace_id` debe mostrar señal RF y MBK.
6. `python soclab.py cluster-peek`.
7. `python soclab.py kafka-peek --topic soc.ml.clustered --tail 3`.

## No afirmar todavía

- No presentar `engineering_silhouette` como Silhouette final de tesis.
- No interpretar `anomaly_signal` como probabilidad de ataque.
- No comparar el engineering seed con benchmarks científicos.
