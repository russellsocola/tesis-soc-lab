# Platform stack — MVP 0.4

Este Compose mantiene el bus Kafka y el bridge Wazuh ya validados, e incorpora persistencia y análisis ML.

## Servicios

- `soclab-kafka`
- `soclab-ingest-bridge`
- `soclab-postgres`
- `soclab-normalizer`
- `soclab-ml-scorer`

## Topics

- `soc.alerts.raw` — 72 h.
- `soc.ioc.normalized` — 7 días.
- `soc.ml.scored` — 7 días.
- `soc.dlq` — 7 días.

## Perfiles Compose

- `data`: PostgreSQL + normalizer.
- `ml`: Random Forest scorer.

Usar preferentemente `python soclab.py platform-up`; el CLI descubre el volumen Wazuh, crea topics, aplica migraciones SQL y comprueba estabilidad.
