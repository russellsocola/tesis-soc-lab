# Platform stack — MVP 0.6

Compose acumulativo para transporte, persistencia, análisis RF/MBK y priorización híbrida.

## Servicios

- `soclab-kafka`
- `soclab-ingest-bridge`
- `soclab-postgres`
- `soclab-normalizer`
- `soclab-ml-scorer`
- `soclab-mbk-clusterer`
- `soclab-priority-engine`

## Topics

- `soc.alerts.raw` — 72 h.
- `soc.ioc.normalized` — 7 días.
- `soc.ml.scored` — 7 días.
- `soc.ml.clustered` — 7 días.
- `soc.alerts.prioritized` — 7 días.
- `soc.dlq` — 7 días.

## Perfiles Compose

- `data`: PostgreSQL + normalizer.
- `ml`: Random Forest scorer.
- `cluster`: Mini-Batch K-Means.
- `priority`: motor de priorización híbrida.

Usar preferentemente `python soclab.py platform-up`; el CLI descubre el volumen Wazuh, crea topics, aplica migraciones SQL y comprueba estabilidad.
