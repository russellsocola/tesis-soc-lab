# Evidencia validada — MVP 0.5

Validación local reportada el 2026-11-07.

## Pruebas

- `test-cluster`: 5/5 OK.
- Kafka, PostgreSQL, bridge, normalizer, RF y MBK: running/healthy.
- `soc.ml.clustered`: creado con 7 días de retención.
- MBK: `mbk-0.1.0-engineering-seed`, `feature_schema_version=0.4.1`, `NOT_FOR_RESEARCH_CLAIMS`.

## Prueba E2E

```text
[OK] End-to-end Mini-Batch K-Means clustering verified.
trace_id: a7994e46-c3f5-5779-8a89-7632b1207361
ioc_id: 0a89fe91-3b40-505d-a0cf-2d1f594f7f55
normalized_value: 203.0.113.166
cluster_id: 0
distance_to_centroid: 1.62961346
anomaly_signal: 0.55515815
inference_latency_ms: 17.7084
```

Para el mismo `trace_id`:

```text
rf_model_version: rf-0.1.1-engineering-seed
rf_predicted_class: malicious
rf_malicious_probability: 0.826058
rf_inference_latency_ms: 20.993
[OK] Same IoC/trace produced both RF and MBK analytical signals.
```

No usar el `engineering_silhouette=0.509112`, las probabilidades seed ni las latencias individuales como resultados científicos finales.
