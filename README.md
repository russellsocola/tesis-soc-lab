# tesis-soc-lab — MVP 0.14.0

## CUS-5 — Orquestación de respuesta con aprobación humana

`REQUEST_RESPONSE` registra la solicitud en `PENDING_APPROVAL`, un estado sin despacho. `APPROVE_RESPONSE` es una decisión humana separada que habilita el reclamo. Solicitante y aprobador usan aliases distintos y autodeclarados en Analyst Console. El alcance es `LAB_ENGINEERING` y `LAB_ONLY_NO_AUTH`.

SOAR Gateway persiste la ejecución antes del HTTP externo, evita el reenvío automático ante un resultado incierto y admite un callback temprano e idempotente. `OUTCOME_UNKNOWN` queda pendiente de reconciliación. En el flujo actual, el token privado se usa para el callback y queda fuera de Kafka, de los payloads de auditoría en PostgreSQL y de la evidencia versionable.

La corrida nominal verificó un workflow real de Shuffle para `TEMP_BLOCK_IP` de laboratorio con destino `TEST-NET`. El alcance es `NO_REAL_FIREWALL_BLOCKING`. Kafka registra la evidencia con entrega *best effort*. La unicidad observada se limita a la ventana de la corrida y el flujo carece de garantía *exactly-once*.

[Runbook CUS-5](docs/demo/TV2-CUS5-LIVE-DEMO.md) · [Ficha de evidencia CUS-5](docs/evidence/TV2/TV2-CUS5-evidence.md)

## CUS-4 — Revisión humana de alertas priorizadas

La demo `python soclab.py cus4-demo` exige prioridad mínima `HIGH`. Acepta `HIGH` y `CRITICAL`, conserva el nivel emitido y rechaza `MEDIUM` y `LOW`.

- El analista registra la decisión manualmente en Analyst Console, con alias autodeclarado y nota. `cus4-demo` no hace POST de decisiones.
- `VALIDATE` lleva el caso de `NEW` a `VALIDATED`. El descarte por falso positivo se registra como `MARK_FALSE_POSITIVE` y lleva el caso a `FALSE_POSITIVE`.
- La demo identifica la alerta por `trace_id + ioc_id + priority_result_id`, coteja la decisión mediante GET y PostgreSQL y compara la evidencia Wazuh, RF, MBK y Priority antes y después de la revisión.
- La corrida validada registró cero solicitudes, ejecuciones y controles SOAR.

Alcance `LAB_ENGINEERING` y `LAB_ONLY_NO_AUTH`. La revisión carece de autenticación institucional, identidad fuerte del analista, asignación real a N2 y un snapshot inmutable persistido de la vista revisada. La demo no mide el desempeño humano ni sustenta una reducción de MTTR.

[Runbook CUS-4](docs/demo/TV2-CUS4-LIVE-DEMO.md) · [Ficha de evidencia CUS-4](docs/evidence/TV2/TV2-CUS4-evidence.md)

## CUS-3 — Clasificar IoC y generar señal analítica

La demo `python soclab.py cus3-demo --show-features` captura el mensaje exacto de `soc.ioc.normalized` y verifica una observación por `trace_id + ioc_id`. Contrasta Kafka con PostgreSQL a lo largo del flujo.

- **Random Forest:** `rf-0.1.1-engineering-seed`, algoritmo `RandomForestClassifier`.
- **Mini-Batch K-Means:** `mbk-0.1.0-engineering-seed`, algoritmo `MiniBatchKMeans`.
- **Features:** las 28 entradas de RF y MBK deben coincidir en nombre, orden y valor bajo el feature schema `0.4.1`.
- **Prioridad:** la demo comprueba que Priority Engine referencia exactamente los `rf_result_id` y `cluster_result_id` verificados.

Alcance `LAB_ENGINEERING`. Los modelos mantienen `NOT_FOR_RESEARCH_CLAIMS`. `malicious_probability` y `anomaly_signal` se usan como señales de ingeniería.

[Runbook CUS-3](docs/demo/TV2-CUS3-LIVE-DEMO.md) · [Ficha de evidencia CUS-3](docs/evidence/TV2/TV2-CUS3-evidence.md)

## CUS-2 — Correlación temporal nativa de Wazuh

Wazuh 4.14.9 clasifica los intentos SSH con usuario inválido mediante la regla base 5710 y genera una alerta correlacionada 5712 de nivel 10. La regla nativa usa frequency=8, timeframe=120 segundos y la misma IP de origen (srcip).

- **Positivo.** Ocho eventos de una IP TEST-NET. Los siete antecedentes e01–e07 aparecen en previous_output y e08 es el disparador en full_log.
- **Negativo.** Cuatro eventos por cada una de dos IP TEST-NET. Se verificaron las ocho alertas base y cero correlaciones 5712.
- **Trazabilidad.** Wazuh alerts.json → Kafka soc.alerts.raw → PostgreSQL soc_events. Se conserva el ID del evento Wazuh y el trace_id del envelope.

La demo se ejecuta con python soclab.py cus2-demo y se limita a TEST-NET y LAB_ENGINEERING. Los modelos RF y Mini-Batch K-Means y la política de prioridad conservan NOT_FOR_RESEARCH_CLAIMS.

**Limitación conocida.** El filtro de timestamps de las alertas tiene un límite inferior desde el inicio de la corrida. La observación está acotada por la espera de cada etapa y los marcadores, pero el filtro no incluye un límite superior explícito para el timestamp del evento.

[Demostración CUS-2](docs/demo/TV2-CUS2-LIVE-DEMO.md) · [Evidencia CUS-2](docs/evidence/TV2/TV2-CUS2-evidence.md)

## CU-07 — Baseline MVP 0.10.2

**Notificación automática CU-07, eventos de entrega SES y SLI/SLO provisionales de laboratorio.**

Priority Engine → bridge 0.10.1 → Notification Gateway → Amazon SES → SNS → SQS → SES Event Consumer → PostgreSQL → SLI/SLO.

### Validación de laboratorio del 28 de noviembre de 2026

| Indicador | Resultado |
| --- | ---: |
| Aceptaciones del proveedor | 20/20 |
| Entregas observadas | 20/20 |
| Acceptance rate | 100 % |
| Delivery observed rate | 100 % |
| Dispatch p50 | 422.514 ms |
| Dispatch p95 | 502.365 ms |
| Delivery p50 | 1777.169 ms |
| Delivery p95 | 2483.349 ms |
| Bounce | 0 % |
| Complaint | 0 % |
| SLO provisional global | PASS |

Alcance de la evaluación: LAB_ENGINEERING_PROVISIONAL_NOT_CECOCI_OPERATIONAL_SLO.
Los modelos Random Forest y Mini-Batch K-Means y la política de prioridad conservan NOT_FOR_RESEARCH_CLAIMS.

**Limitación H5.** La baseline valida el flujo nominal. No garantiza recuperación Kafka exactly-once ni at-least-once. El perfil de referencia de 0.10.2 usa NOTIFICATION_KAFKA_ENABLED=false. El puente 0.10.1 sigue leyendo las alertas priorizadas y enviándolas al gateway por HTTP.

- [Arquitectura 0.10.2](docs/architecture/MVP-0.10.2-ses-delivery-sli-slo.md)
- [Runbook SES, SNS y SQS](docs/runbooks/AWS-SES-EVENT-SETUP.md)
- [Validación y evidencia](docs/evidence/MVP-0.10.2-validation.md)

## Antecedentes de MVP 0.9.1

**Instrumentación experimental + curación reproducible de datasets históricos de IoCs.**

MVP 0.9 es acumulativo sobre la baseline 0.8 validada. Conserva Wazuh, Kafka, PostgreSQL, Random Forest, Mini-Batch K-Means, Priority Engine, SOC Analyst Console, Human-in-the-Loop y Shuffle SOAR.

> Regla académica: MVP 0.9 separa **medición técnica del prototipo** de **validación científica de los modelos**. Los modelos RF/MBK siguen siendo engineering seeds hasta disponer de etiquetas temporalmente revalidadas e independientes.

## Qué agrega

### 1. Instrumentación experimental

La migración `007_experiment_schema.sql` agrega:

- `experiment_runs`;
- `experiment_members`;
- `v_trace_metrics`;
- `v_experiment_metrics`.

Se reutilizan timestamps ya persistidos en cada etapa. No se inventan tiempos a posteriori.

Métricas principales:

```text
MTTD_lab  = prioritized_at - event_observed_at
MTTR_lab  = response_completed_at - prioritized_at
E2E       = response_completed_at - event_observed_at
```

También se conservan:

- persistencia/ingesta;
- latencia RF;
- latencia MBK;
- latencia del Priority Engine;
- tiempo hasta aprobación REQUEST_RESPONSE;
- despacho SOAR;
- finalización SOAR.

**Importante:** el `experiment-run` automatizado usa una acción HITL de smoke test para reproducibilidad. Su `analyst_decision_ms` no representa tiempo humano real.

### 2. Batch reproducible

```powershell
python soclab.py platform-up
python soclab.py metrics-peek --limit 20
python soclab.py experiment-run --events 5 --interval 0.5 --label baseline-5
python soclab.py experiment-summary
python soclab.py metrics-export --out data/research/generated/experiment_metrics.csv
```

`experiment-summary` calcula p50/p95/p99 para MTTD_lab y MTTR_lab, además de p95 E2E y promedios de inferencia.

### 3. Curación de datasets históricos

```powershell
python soclab.py dataset-curate `
  --excel "C:\ruta\registroTotalIps.xlsx" `
  --csv "C:\ruta\completo.csv" `
  --output-dir data\research\generated `
  --as-of 2026-11-08
```

Produce:

- `dataset_candidate_v1.csv`;
- `dataset_quarantine_v1.csv`;
- `dataset_conflicts_v1.csv`;
- `dataset_scientific_ready_v1.csv`;
- `dataset_metadata_v1.json`.

El pipeline es **fail-closed**: con las fuentes actualmente proporcionadas, `dataset_scientific_ready_v1.csv` queda vacío porque faltan fechas de verificación independientes y el CSV de AbuseIPDB solo contiene candidatos con score 100.

## Resultado de curación de las fuentes proporcionadas

Con fecha de corte 2026-11-08:

```text
registroTotalIps.xlsx:             55,577 filas
completo.csv:                      46,458 filas
IPs únicas combinadas:            101,130
solapamiento:                         905
conflictos/no resueltos:               54
candidate_v1:                      53,900
quarantine_v1:                     47,230
scientific_ready_v1:                    0
```

Etiquetas normalizadas combinadas:

```text
BENIGN:     50,557
MALICIOUS:   4,236
REVIEW:     46,337
```

### Por qué el conjunto científico está vacío

- el Excel no contiene `observed_at`/`label_verified_at` por fila;
- el CSV es un conjunto positivo histórico (`abuse_confidence_score=100`) sin clase negativa;
- una reputación histórica no prueba vigencia actual;
- existen conflictos entre fuentes;
- `abuse_confidence_score` no debe convertirse en feature si participa materialmente en la construcción de la etiqueta (riesgo de target leakage).

Esto evita reportar Accuracy/F1 artificiales como resultados de tesis.

## Shuffle estabilizado para Docker Desktop

El compose de 0.9 incorpora los ajustes validados durante MVP 0.8:

- OpenSearch con heap 1 GB;
- workers Docker normales, no Docker Swarm;
- `BASE_URL=http://host.docker.internal:5001`;
- `ORBORUS_CONTAINER_NAME=soclab-shuffle-orborus`;
- concurrencia Orborus = 1;
- cleanup de workers temporales.

El workflow validado está disponible en:

`infra/shuffle/workflows/TESIS-v0.8.2-callback-fixed.json`

El modo por defecto del paquete sigue siendo `LAB_SIMULATOR`; copia tu URL local de Webhook a `infra/platform/pin.env` si quieres reutilizar Shuffle real.

## Secuencia recomendada

```powershell
python soclab.py test-research
python soclab.py platform-up
python soclab.py metrics-peek --limit 10
python soclab.py experiment-run --events 5 --label smoke-0.9
python soclab.py experiment-summary
python soclab.py metrics-export
```

Para datasets:

```powershell
python soclab.py dataset-metadata
```

## Alcance de las métricas

- `MTTD_lab`: proxy controlado desde timestamp del evento hasta alerta priorizada lista para SOC.
- `MTTR_lab`: proxy controlado desde priorización hasta callback de respuesta completado.
- `analyst_decision_ms`: solo es latencia humana si la acción fue realizada manualmente por una persona; el batch automático no lo es.
- Accuracy, Macro-F1, FPR/FNR y Silhouette de los engineering seeds **no son resultados de tesis**.

## Evidencia y método

- `docs/experiment/MVP-0.9-experiment-protocol.md`
- `docs/architecture/MVP-0.9.md`
- `docs/adr/ADR-0012-experimental-measurement-and-dataset-gate.md`
- `docs/evidence/MVP-0.8-validated-2026-11-08.md`
- `docs/evidence/MVP-0.9-evidence-template.md`
- `data/research/generated/dataset_metadata_v1.json`

## Siguiente paso científico

Revalidar etiquetas y construir `dataset_scientific_ready_v1` con provenance y fecha. Solo entonces se entrenarán versiones experimentales de RF/MBK aptas para calcular Accuracy, Macro-F1, FPR/FNR y Silhouette como resultados de tesis.


## TV2 / CUS-1 live demonstration (0.9.1)

Open the console and keep **CUS-1 · Monitor en vivo** visible:

```powershell
python soclab.py console-open
python soclab.py demo-burst --attackers 5 --events-per-attacker 2 --interval 0.35
```

For the formal end-to-end acceptance check:

```powershell
python soclab.py cus1-demo --attackers 4 --events-per-attacker 2
```

Then inspect a trace returned by the command:

```powershell
python soclab.py trace-show <trace_id>
```

The demo uses only IANA TEST-NET addresses and writes controlled SSH-failure telemetry to the local synthetic log; it does not send real attack traffic.
