# Arquitectura MVP 0.5 — Random Forest + Mini-Batch K-Means en paralelo

```text
Wazuh
  ↓
soc.alerts.raw
  ↓
Normalizer
  ↓
soc.ioc.normalized
  ├──────────────→ Random Forest ─────────→ soc.ml.scored
  │                      ↓
  │                 ml_results
  │
  └──────────────→ Mini-Batch K-Means ───→ soc.ml.clustered
                         ↓
                   cluster_results
```

Ambos servicios consumen el mismo contrato normalizado y el mismo `feature_schema=0.4.1`.

## Mini-Batch K-Means

El artefacto incluye:

- `StandardScaler` entrenado sobre el dataset de ingeniería;
- `MiniBatchKMeans(n_clusters=4)`;
- centroides versionados dentro del artefacto;
- percentiles p50/p95/p99 de distancia al centroide;
- metadata reproducible.

`anomaly_signal = min(distance_to_centroid / p95_seed, 1.0)`.

Esta transformación es una escala de ingeniería, no una probabilidad calibrada.
