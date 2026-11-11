# Platform stack — MVP 0.7

Compose acumulativo para transporte, persistencia, RF/MBK, priorización híbrida y consola HITL.

## Servicios

- `soclab-kafka`
- `soclab-ingest-bridge`
- `soclab-postgres`
- `soclab-normalizer`
- `soclab-ml-scorer`
- `soclab-mbk-clusterer`
- `soclab-priority-engine`
- `soclab-analyst-console`

## Perfiles

- `data`: PostgreSQL + normalizer.
- `ml`: Random Forest.
- `cluster`: Mini-Batch K-Means.
- `priority`: motor híbrido.
- `console`: FastAPI + frontend HITL.

La consola se publica en `127.0.0.1:8080`. Usar preferentemente `python soclab.py platform-up`, que aplica migraciones y comprueba salud.

## MVP 0.8 SOAR profile

`--profile soar` adds `soclab-soar-gateway` on `127.0.0.1:8091`. Default mode is `LAB_SIMULATOR`. To use a Shuffle workflow, edit `pin.env` and set `SOAR_EXECUTION_MODE=SHUFFLE_WEBHOOK` plus `SHUFFLE_WEBHOOK_URL`, then rerun `python soclab.py platform-up`.
