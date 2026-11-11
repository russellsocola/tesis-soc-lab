# tesis-soc-lab — MVP 0.6.0

**Motor híbrido de priorización explicable sobre Wazuh + Random Forest + Mini-Batch K-Means + contexto del IoC.**

MVP 0.6 es acumulativo sobre MVP 0.5. No elimina Wazuh, Kafka, PostgreSQL, RF, MBK ni resultados históricos.

> RF/MBK siguen siendo **engineering seeds** y la política de prioridad es una **engineering policy**. Modelos, pesos, umbrales y scores usan `validation_status=NOT_FOR_RESEARCH_CLAIMS`.

## Arquitectura

```text
Wazuh -> soc.alerts.raw -> Normalizer -> soc.ioc.normalized
                                      -> PostgreSQL

soc.ioc.normalized
  ├──> Feature Extractor 0.4.1 -> Random Forest -> soc.ml.scored
  └──> Feature Extractor 0.4.1 -> Mini-Batch K-Means -> soc.ml.clustered
                                                    |
                                                    v
                                            Priority Engine
                                            /   |   |   \
                                       Wazuh   RF  MBK  contexto
                                                    |
                                                    v
                                            priority_results
                                                    |
                                                    v
                                         soc.alerts.prioritized
```

## Política inicial

`priority-0.1.0-engineering`:

```text
Wazuh severity      30 %
RF probability      35 %
MBK anomaly signal  20 %
IoC freshness       10 %
IoC frequency        5 %
```

Score:

```text
priority_score = sum(component_points)   # 0..100
```

Niveles:

```text
LOW      < 40
MEDIUM   >= 40
HIGH     >= 60
CRITICAL >= 80
```

La severidad Wazuh se normaliza usando su rango 0–16. `freshness_signal` representa vigencia temporal y `frequency_signal` recurrencia del mismo IoC. Ninguna de ellas representa probabilidad de ataque.

Para `WHITELISTED` y `REVOKED` existe un cap auditable de 20 puntos en esta política de ingeniería.

## Sincronización RF + MBK

El Priority Engine consume `soc.ml.clustered` como disparador y consulta PostgreSQL para recuperar el resultado Random Forest del mismo `trace_id`, `ioc_id` y feature schema. De este modo no se fusionan accidentalmente resultados de eventos o versiones distintas.

## Uso sobre el stack 0.5

No borres contenedores ni volúmenes. Extrae este ZIP y ejecuta:

```powershell
python soclab.py test-priority
python soclab.py platform-up
python soclab.py status
python soclab.py priority-policy-info
python soclab.py priority-logs
python soclab.py priority-test
python soclab.py priority-peek
python soclab.py kafka-peek --topic soc.alerts.prioritized --tail 3
```

También puedes repetir las ramas previas:

```powershell
python soclab.py ml-test
python soclab.py cluster-test
```

## Criterios de aceptación

### 1. Política

```powershell
python soclab.py test-priority
```

Debe terminar con **7 tests OK**.

### 2. Plataforma

```powershell
python soclab.py platform-up
```

Debe mostrar:

```text
[OK] Random Forest scorer is running
[OK] Mini-Batch K-Means clusterer is running
[OK] Hybrid priority engine is running
[OK] Topic soc.alerts.prioritized: retention 7 d
```

### 3. Política activa

```powershell
python soclab.py priority-policy-info
```

Debe mostrar `priority-0.1.0-engineering` y `NOT_FOR_RESEARCH_CLAIMS`.

### 4. E2E

```powershell
python soclab.py priority-test
```

Criterios principales:

```text
[OK] Hybrid priority calculation verified.
[OK] Priority score is explainable as the sum of versioned components.
[OK] Same IoC/trace links Wazuh, Random Forest, MBK and the final priority decision.
```

### 5. Persistencia y Kafka

```powershell
python soclab.py priority-peek
python soclab.py kafka-peek --topic soc.alerts.prioritized --tail 3
```

## Persistencia

MVP 0.6 agrega:

- `priority_policies`: registro versionado de políticas;
- `priority_results`: score, nivel, señales, referencias RF/MBK y explicación;
- `v_priority_latest`: última prioridad por IoC.

La cadena de trazabilidad queda:

```text
wazuh_event_id
  -> trace_id
  -> ioc_id
  -> rf_result_id
  -> cluster_result_id
  -> priority_result_id
  -> policy_version
```

## Evidencia académica

- Baseline: `docs/evidence/MVP-0.5-validated-2026-11-07.md`.
- Plantilla 0.6: `docs/evidence/MVP-0.6-evidence-template.md`.
- Decisión técnica: `docs/adr/ADR-0009-explainable-hybrid-priority-policy.md`.
- Contrato: `docs/contracts/alert-prioritized-v0.6.schema.json`.
- Política: `docs/contracts/priority-policy-v0.6.json`.

## Importante para la tesis

No afirmar todavía que:

- 30/35/20/10/5 son pesos óptimos;
- 40/60/80 son umbrales calibrados;
- `priority_score` es probabilidad de ataque;
- un score HIGH/CRITICAL demuestra eficacia clínica/operacional;
- una latencia individual demuestra reducción de MTTD o MTTR.

Esos parámetros deberán justificarse/calibrarse durante la validación experimental.

## Siguiente incremento

MVP 0.7 incorporará la consola/API Human-in-the-Loop para que el analista pueda revisar la cola priorizada, validar/descartar/escalar y aprobar/rechazar respuestas antes de conectar Shuffle SOAR.
