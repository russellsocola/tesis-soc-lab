# tesis-soc-lab — MVP 0.5.0

**Random Forest + Mini-Batch K-Means en paralelo sobre el mismo IoC normalizado y el mismo feature schema 0.4.1.**

MVP 0.5 es acumulativo sobre MVP 0.4.1. No elimina Wazuh, Kafka, PostgreSQL ni resultados históricos.

> RF y MBK continúan siendo **engineering seeds**. Sus métricas sintéticas y señales no son resultados de tesis. Ambos artefactos usan `validation_status=NOT_FOR_RESEARCH_CLAIMS`.

## Arquitectura

```text
Wazuh -> soc.alerts.raw -> Normalizer -> soc.ioc.normalized
                                      -> PostgreSQL

soc.ioc.normalized
  ├──> Feature Extractor 0.4.1 -> Random Forest rf-0.1.1 -> soc.ml.scored
  │                               -> ml_results
  │
  └──> Feature Extractor 0.4.1 -> StandardScaler -> Mini-Batch K-Means mbk-0.1.0
                                  -> cluster_results
                                  -> soc.ml.clustered
```

Los dos `feature_extractor.py` son copias byte-a-byte y `test-cluster` verifica que no diverjan.

## Mini-Batch K-Means

Modelo semilla:

```text
model_version = mbk-0.1.0-engineering-seed
algorithm = MiniBatchKMeans
n_clusters = 4
feature_schema_version = 0.4.1
validation_status = NOT_FOR_RESEARCH_CLAIMS
```

Antes del clustering se aplica `StandardScaler` para evitar que las features de mayor escala dominen la distancia euclídea.

La salida incluye:

- `cluster_id`;
- `distance_to_centroid`;
- `anomaly_signal`;
- versión del modelo;
- versión del feature schema;
- vector de features;
- latencia de inferencia.

`anomaly_signal = min(distance_to_centroid / p95_seed, 1.0)`.

**No es una probabilidad de ataque.** Es una escala de ingeniería de alejamiento respecto del centroide usando el p95 de distancias del dataset semilla como referencia.

## Uso sobre el stack 0.4.1

No borres contenedores ni volúmenes. Extrae este ZIP y ejecuta:

```powershell
python soclab.py test-cluster
python soclab.py platform-up
python soclab.py status
python soclab.py cluster-model-info
python soclab.py cluster-logs
python soclab.py cluster-test
python soclab.py cluster-peek
python soclab.py kafka-peek --topic soc.ml.clustered --tail 3
```

También puedes volver a comprobar RF:

```powershell
python soclab.py ml-test
```

## Criterios de aceptación

### 1. Pruebas locales

```powershell
python soclab.py test-cluster
```

Debe terminar con **5 tests OK**, incluyendo comparación hash del feature extractor RF/MBK.

### 2. Plataforma

```powershell
python soclab.py platform-up
```

Debe mostrar:

```text
[OK] Random Forest scorer is running
[OK] Mini-Batch K-Means clusterer is running
[OK] Topic soc.ml.clustered: retention 7 d
```

### 3. Modelo

```powershell
python soclab.py cluster-model-info
```

Debe mostrar `mbk-0.1.0-engineering-seed`, feature schema 0.4.1 y `NOT_FOR_RESEARCH_CLAIMS`.

### 4. E2E

```powershell
python soclab.py cluster-test
```

Criterio principal:

```text
[OK] End-to-end Mini-Batch K-Means clustering verified.
```

Idealmente también:

```text
[OK] Same IoC/trace produced both RF and MBK analytical signals.
```

### 5. Persistencia y Kafka

```powershell
python soclab.py cluster-peek
python soclab.py kafka-peek --topic soc.ml.clustered --tail 3
```

## Evidencia académica

- Baseline validada: `docs/evidence/MVP-0.4.1-validated-2026-11-07.md`.
- Plantilla nueva: `docs/evidence/MVP-0.5-evidence-template.md`.
- Decisión técnica: `docs/adr/ADR-0008-mini-batch-kmeans-engineering-seed.md`.
- Contrato: `docs/contracts/ml-clustered-v0.5.schema.json`.

## Importante para la tesis

No usar como resultados científicos:

- `engineering_silhouette` del seed;
- `cluster_id` como significado semántico fijo;
- `anomaly_signal` como probabilidad de ataque;
- latencias individuales como p95 final.

La validación científica de MBK se realizará después con el corpus experimental definido, cálculo formal de Silhouette/estabilidad y comparación reproducible.

## Siguiente incremento

MVP 0.6 fusionará:

```text
Wazuh rule level
+ RF malicious_probability
+ MBK anomaly_signal
+ vigencia / contexto del IoC
-> priority_score + LOW/MEDIUM/HIGH/CRITICAL
```
