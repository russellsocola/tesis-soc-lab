# tesis-soc-lab — MVP 0.4.0

**Feature pipeline + Random Forest trazable sobre la baseline Wazuh → Kafka → PostgreSQL validada.**

MVP 0.4 es acumulativo sobre MVP 0.3.1. Conserva Wazuh, el agente, Kafka, el ingest bridge, PostgreSQL y el normalizer, y agrega:

- `soclab-ml-scorer`;
- extractor de características versionado (`0.4.0`);
- `RandomForestClassifier` con artefacto y metadata reproducibles;
- registro de modelos (`ml_models`);
- persistencia de inferencias (`ml_results`);
- topic `soc.ml.scored`;
- trazabilidad `trace_id -> ioc_id -> model_version -> result_id`;
- medición de latencia de inferencia;
- prueba E2E `ml-test`.

> **Importante:** el RF incluido es un **engineering seed model** construido con datos sintéticos deterministas. Sirve para verificar software e integración. Está marcado como `NOT_FOR_RESEARCH_CLAIMS`; sus métricas sintéticas no son resultados de tesis.

## Arquitectura alcanzada

```text
controlled log
    |
    v
Wazuh Agent -> Wazuh Manager -> rules/L1 correlation
                                   |
                                   v
                              alerts.json
                                   |
                                   v
                            ingest bridge
                                   |
                                   v
                         Kafka: soc.alerts.raw
                                   |
                                   v
                              normalizer
                              /        \
                             v          v
                       PostgreSQL   Kafka: soc.ioc.normalized
                                         |
                                         v
                                  feature extractor
                                         |
                                         v
                                  Random Forest
                                  /             \
                                 v               v
                           PostgreSQL       Kafka: soc.ml.scored
```

## Baseline ya validada

- MVP 0.2: Wazuh → Kafka validado E2E.
- MVP 0.3.1: dos eventos con la misma IPv4 produjeron **1 IoC + 2 observaciones**, con persistencia y trazabilidad correctas.

Ver `docs/evidence/MVP-0.3.1-validated-2026-11-06.md`.

## Versiones fijadas

- Wazuh Docker: **4.14.9**
- Apache Kafka: **4.3.2**
- `kafka-python`: **3.0.12**
- PostgreSQL: **17.11**
- Psycopg: **3.3.6**
- scikit-learn: **1.9.1**

## Si MVP 0.3.1 ya está ejecutándose

No borres contenedores, topics ni volúmenes.

Extrae este ZIP en una carpeta nueva y ejecuta:

```powershell
python soclab.py test-ml
python soclab.py platform-up
python soclab.py status
python soclab.py model-info
python soclab.py ml-logs
python soclab.py ml-test
python soclab.py ml-peek
```

`platform-up` aplica de forma idempotente la migración `002_ml_schema.sql` sobre el volumen PostgreSQL existente y luego agrega el scorer.

## Prueba principal

```powershell
python soclab.py ml-test
```

La prueba genera un SSH fallido con una IPv4 reservada para documentación y espera:

```text
Wazuh
 -> soc.alerts.raw
 -> normalizer
 -> soc.ioc.normalized
 -> feature extractor
 -> Random Forest
 -> ml_results
 -> soc.ml.scored
```

Criterio de cierre:

```text
[OK] End-to-end Random Forest scoring verified.
```

El comando imprime:

- `trace_id`;
- `wazuh event_id`;
- `ioc_id`;
- `result_id`;
- `model_version`;
- clase;
- `malicious_probability`;
- `feature_schema_version`;
- `inference_latency_ms`.

## Comandos nuevos

### Metadatos del modelo

```powershell
python soclab.py model-info
```

### Resultados persistidos

```powershell
python soclab.py ml-peek --limit 10
```

### Logs del scorer

```powershell
python soclab.py ml-logs --tail 160
```

### Mensajes Kafka ML

```powershell
python soclab.py kafka-peek --topic soc.ml.scored --tail 3
```

### Pruebas locales del feature extractor

```powershell
python soclab.py test-ml
```

## Modelo de datos agregado

### `ml_models`

Conserva nombre, versión, algoritmo, feature schema, modalidad de entrenamiento, estado de validación y metadata del artefacto.

### `ml_results`

Conserva una inferencia por `(ioc_id, trace_id, model_version)`:

- clase predicha;
- probabilidad `malicious`;
- features utilizadas;
- versión del esquema;
- latencia;
- payload completo.

## Feature schema 0.4.0

El vector inicial contiene características reproducibles de ingeniería:

- tipo de IoC;
- longitud y entropía;
- ratios de dígitos/letras/especiales;
- estructura léxica;
- estadísticos de IPv4;
- labels/path/query para dominios/URLs;
- nivel de regla Wazuh;
- número de observaciones.

Este vector **no se declara definitivo para la evaluación científica**. El feature set experimental deberá justificarse, congelarse y versionarse junto al dataset real de evaluación.

## Modelo semilla

Durante el build de `soclab-ml-scorer` se entrena un Random Forest determinista (`random_state=42`) con ejemplos sintéticos de ingeniería. Su único propósito es validar:

- carga de modelo;
- feature pipeline;
- `predict`/`predict_proba`;
- persistencia;
- topic de salida;
- latencia;
- versionado.

El metadata declara:

```text
validation_status = NOT_FOR_RESEARCH_CLAIMS
```

No utilizar sus Accuracy/F1 internas en el documento académico como resultados del proyecto.

## Evidencias

Completa:

```text
docs/evidence/MVP-0.4-evidence-template.md
```
