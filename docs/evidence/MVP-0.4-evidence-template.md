# MVP 0.4 — plantilla de evidencia

Objetivo: demostrar scoring Random Forest end-to-end sin atribuir desempeño científico al modelo semilla.

## EV-04-01 — Estado de plataforma

Ejecutar:

```powershell
python soclab.py status
```

Conservar captura donde aparezcan `soclab-kafka`, `soclab-postgres`, `soclab-ingest-bridge`, `soclab-normalizer` y `soclab-ml-scorer` en ejecución.

## EV-04-02 — Metadatos del modelo

```powershell
python soclab.py model-info
```

Debe evidenciar:

- algorithm = RandomForestClassifier
- model_version = rf-0.1.0-engineering-seed
- feature_schema_version = 0.4.0
- validation_status = NOT_FOR_RESEARCH_CLAIMS
- random_state = 42

## EV-04-03 — Logs del scorer

```powershell
python soclab.py ml-logs
```

Conservar `model_loaded`, conexiones y una línea `scored ...`.

## EV-04-04 — Prueba end-to-end

```powershell
python soclab.py ml-test
```

Criterio de cierre:

```text
[OK] End-to-end Random Forest scoring verified.
```

Registrar `trace_id`, `wazuh event_id`, `ioc_id`, `result_id`, `model_version`, clase, probabilidad e inferencia en ms.

## EV-04-05 — Persistencia y topic

```powershell
python soclab.py ml-peek
python soclab.py kafka-peek --topic soc.ml.scored --tail 3
```

Verificar que el mismo `trace_id` pueda relacionarse con Wazuh, IoC normalizado y resultado ML.

> Nota metodológica: las métricas generadas por el modelo semilla sintético se usan solo para verificar el software. No deben presentarse como Accuracy/F1 del experimento de tesis.
