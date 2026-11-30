## 0.14.0 — 2026-11-29

- Incorpora CUS-5A y la migración 011. El gateway reserva la ejecución antes del HTTP, evita el reenvío ciego y protege el callback temprano e idempotente. Los resultados inciertos quedan en `OUTCOME_UNKNOWN` y el token se separa de la auditoría.
- Incorpora CUS-5B y la migración 012. `response_approvals` conserva la decisión humana separada. `REQUEST_RESPONSE` deja la solicitud en `PENDING_APPROVAL` hasta `APPROVE_RESPONSE` o `REJECT_RESPONSE`.
- Incorpora CUS-5C con `cus5-demo` y el workflow **TESIS CUS-5 Lab Callback v1.0.0**.
- Valida el gate previo a la aprobación con cero ejecuciones, cero despachos y cero eventos Kafka atribuibles a la solicitud.
- Verifica Shuffle real de laboratorio con callback `SUCCEEDED`, `soc.actions.requested` y `soc.actions.results` cotejados con PostgreSQL. Se observó una ejecución y ningún segundo despacho en la ventana de la corrida.
- Conserva siete `DISPATCHED` históricos sin resultado terminal confirmado y fuera del reclamo.
- Suite offline completa con 188/188 pruebas aprobadas.

## 0.13.0 — 2026-11-28

- Añade CUS-4 Human-in-the-Loop y mejora la presentación de Analyst Console con los IDs de revisión y la evidencia Wazuh, RF, MBK y Priority.
- Exige prioridad mínima `HIGH`. Acepta `HIGH` y `CRITICAL`.
- Valida la decisión manual `VALIDATE` con alias autodeclarado y nota, y verifica la transición `NEW → VALIDATED`.
- Coteja la decisión mediante GET y PostgreSQL, exige una acción posterior al inicio de la revisión y compara la evidencia analítica antes y después.
- Verifica que `VALIDATE` sobre `FALSE_POSITIVE` devuelve HTTP 409.
- Registra cero solicitudes, ejecuciones y controles SOAR en la corrida validada.
- Incorpora 19 pruebas de CUS-4. Suite offline completa con 126/126 pruebas aprobadas.
- Conserva RF, MBK, Priority Engine, CU-07, SOAR Gateway y los schemas sin cambios.

## 0.12.0 — 2026-11-28

- Añade la demo live de CUS-3, que captura el input normalizado exacto desde Kafka y verifica la misma pareja `trace_id + ioc_id`.
- Contrasta los resultados de los seeds RF y MBK en Kafka y PostgreSQL, con igualdad exacta de las 28 features del schema `0.4.1`.
- Verifica que Priority Engine referencia los resultados RF y MBK exactos mediante `rf_result_id` y `cluster_result_id`.
- Añade una prueba controlada de RF ausente: tras el timeout, Priority Engine no crea ni publica una prioridad.
- Añade 16 pruebas de CUS-3. Suite offline completa: 107/107.
- Conserva RF, MBK y Priority Engine sin cambios ni reentrenamiento. Se mantiene `NOT_FOR_RESEARCH_CLAIMS`.

## 0.11.0 — 2026-11-28

- Añade la demo live CUS-2 con la correlación nativa de Wazuh 5710 → 5712.
- Verifica el positivo de ocho eventos desde la misma IP y el control negativo de cuatro eventos por cada una de dos IP, sin correlación.
- Verifica la causalidad de los siete antecedentes en previous_output y el disparador en full_log.
- Comprueba la trazabilidad de la alerta de Wazuh a Kafka y PostgreSQL.
- Añade 12 pruebas de CUS-2. Suite offline completa con 91/91 pruebas aprobadas.
- Conserva el ruleset de Wazuh sin introducir reglas custom.

## 0.10.2 — 2026-11-28

- Incorpora CU-07 Notification Gateway y el puente automático de alertas priorizadas de 0.10.1.
- Integra Amazon SES con Configuration Set, publicación a SNS, cola SQS y SES Event Consumer.
- Registra SEND, DELIVERY, BOUNCE y COMPLAINT como hechos independientes.
- Incorpora las migraciones PostgreSQL 008, 009 y 010 para solicitudes, intentos, eventos y reconciliación.
- Reserva la clave de deduplicación antes del despacho con semántica at-most-once.
- Usa EmailTags para reconciliar eventos cuando se pierde el MessageId de la respuesta síncrona.
- Registra el mensaje de validación SES/SNS como CONTROL_MESSAGE_IGNORED y lo elimina de SQS sin persistirlo como evento.
- Evalúa SLI/SLO sobre una cohorte madura con período de gracia y umbrales provisionales de laboratorio.
- Validación formal con 20/20 aceptaciones y 20/20 entregas observadas. SLO provisional global PASS y 79/79 pruebas aprobadas.
- Documenta H5 como limitación de recuperación Kafka y fija NOTIFICATION_KAFKA_ENABLED=false como perfil de referencia.

# MVP 0.9.1-hotfix1

- Hardened TV2 CUS-1 acceptance demo against burst timing ambiguity.
- Completion now validates the exact generated source markers, not only row count.
- Failed runs print the exact missing marker(s) for Wazuh/bridge/normalizer diagnosis.
- `cus1-demo` default interval increased to 0.60 s for live-demo reliability; `demo-burst` remains fast for visualization.
- CUS-1 validation now reports `run_observations` separately from cumulative `total_observations`, avoiding misleading counts after repeated demos.

# Changelog

## 0.9.1 — TV2/CUS-1 demo hardening

- Added live CUS-1 ingest monitor to the SOC Analyst Console.
- Added `demo-burst`, `cus1-watch`, `cus1-demo`, and `trace-show`.
- Multi-source demo uses IANA TEST-NET addresses only and emits no external attack traffic.
- Added TV2 runbook and CUS-1 evidence checklist.
- Preserved MVP 0.9 experimental instrumentation and research-data gate.

## 0.9.0 — Experimental instrumentation and research dataset gate

- Adds PostgreSQL migration `007_experiment_schema.sql` with experiment runs, members and trace timing views.
- Adds `metrics-peek`, `experiment-run`, `experiment-summary` and `metrics-export`.
- `soar-test` now waits for Shuffle callback completion in `SHUFFLE_WEBHOOK` mode, making E2E experiments final-state aware.
- Adds conservative stdlib-only historical dataset curator with candidate/quarantine/conflict/scientific-ready outputs.
- Current supplied historical datasets are explicitly blocked from scientific training until temporal revalidation/provenance is available.
- Includes the 2026-11-08 dataset audit workbook and generated curation outputs.
- Incorporates the Shuffle Docker Desktop fixes validated during MVP 0.8: OpenSearch 1 GB heap, normal Docker workers, host-reachable backend, Orborus container identity and low concurrency.

## 0.8.0 — Human-approved SOAR + Shuffle adapter

- Agrega `soclab-soar-gateway` con modo default `LAB_SIMULATOR`.
- `REQUEST_RESPONSE` crea una `response_request` auditable; prioridad/ML no ejecutan acciones directamente.
- Agrega acción inicial `TEMP_BLOCK_IP` con TTL 30–3600 s y política `soar-0.1.0-lab`.
- Agrega migración `006_soar_schema.sql` con `response_requests`, `response_executions`, `temporary_controls` y `v_soar_response_status`.
- Agrega topics `soc.actions.requested` y `soc.actions.results`.
- Agrega `soar-test`, `soar-peek`, `soar-health`, `soar-logs`, `soar-expire` y `test-soar`.
- La consola 0.8 muestra estado de respuesta SOAR y crea `TEMP_BLOCK_IP` de 300 s desde `REQUEST_RESPONSE`.
- Agrega modo opcional `SHUFFLE_WEBHOOK` con callback autenticado por header.
- Agrega stack Shuffle 2.2.1 opcional y separado (`shuffle-init/up/status/open/down`), sin arrancarlo desde `platform-up`.
- `LAB_SIMULATOR` no modifica firewall, endpoint ni red real.
- Corrige salida UTF-8 del CLI en Windows cuando el terminal lo permite.
- Agrega ADR-0011 y contratos SOAR v0.8.
- Registra la validación local de MVP 0.7 del 2026-11-07.

## 0.7.0 — SOC Analyst Console + auditable Human-in-the-Loop

- Agrega `soclab-analyst-console` con FastAPI y UI local en `127.0.0.1:8080`.
- Agrega migración `005_hitl_schema.sql` con `alert_cases`, `analyst_actions` y `v_analyst_queue`.
- Agrega workflow versionado `hitl-0.1.0-lab`.
- Acciones: validar, marcar falso positivo, escalar, solicitar respuesta y reabrir.
- `REQUEST_RESPONSE` no ejecuta SOAR; queda como intención humana auditable.
- Agrega `console-test`, `console-open`, `console-logs`, `analyst-actions` y `test-console`.
- Agrega ADR-0010 y contrato `analyst-action-v0.7`.
- Marca la consola `LAB_ONLY_NO_AUTH` y la limita a localhost.
- Registra la validación local de MVP 0.6 del 2026-11-07.


## 0.6.0 — Explainable hybrid priority engine

- Agrega `soclab-priority-engine`.
- Fusiona severidad Wazuh + probabilidad RF + señal MBK + frescura + frecuencia del IoC.
- Agrega política versionada `priority-0.1.0-engineering` con `NOT_FOR_RESEARCH_CLAIMS`.
- Normaliza Wazuh sobre 0–16 y registra la contribución de cada señal en puntos.
- Pesos engineering: Wazuh 30 %, RF 35 %, MBK 20 %, freshness 10 %, frequency 5 %.
- Umbrales engineering: LOW <40, MEDIUM >=40, HIGH >=60, CRITICAL >=80.
- Agrega cap de 20 puntos para IoCs `WHITELISTED`/`REVOKED`.
- Agrega tópico `soc.alerts.prioritized` con retención de 7 días.
- Agrega migración `004_priority_schema.sql` con `priority_policies`, `priority_results` y `v_priority_latest`.
- Usa PostgreSQL como rendezvous para enlazar RF y MBK por `trace_id`, `ioc_id` y feature schema.
- Agrega `priority-test`, `priority-peek`, `priority-logs`, `priority-policy-info` y `test-priority`.
- Agrega ADR-0009 y contrato `alert-prioritized-v0.6`.
- Registra la validación local de MVP 0.5 del 2026-11-07.

## 0.5.0 — Mini-Batch K-Means engineering clustering

- Agrega `soclab-mbk-clusterer` en paralelo con el Random Forest.
- Reutiliza exactamente `feature_schema_version=0.4.1` (28 features).
- Agrega `StandardScaler` + `MiniBatchKMeans(n_clusters=4)` como engineering seed.
- Agrega modelo `mbk-0.1.0-engineering-seed` con `validation_status=NOT_FOR_RESEARCH_CLAIMS`.
- Agrega tópico `soc.ml.clustered` con retención de 7 días.
- Agrega migración `003_cluster_schema.sql` con `cluster_results` y `v_cluster_latest`.
- Persiste `cluster_id`, distancia euclídea al centroide, `anomaly_signal`, features, versión y latencia.
- `anomaly_signal` se define como distancia/p95 del dataset semilla, limitada a [0,1]; no es probabilidad.
- Agrega `cluster-test`, `cluster-peek`, `cluster-logs`, `cluster-model-info` y `test-cluster`.
- `cluster-test` intenta demostrar RF y MBK para el mismo `trace_id`.
- Agrega ADR-0008 y contrato `ml-clustered-v0.5`.
- Registra la validación local de MVP 0.4.1 del 2026-11-07.

## 0.4.1 — Feature semantics hardening

- Versiona el feature schema a `0.4.1`.
- Corrige `domain_label_count`: ahora solo se calcula para dominios o hostname de URLs; IPv4/IPv6 devuelven 0.
- Reemplaza el ambiguo `ipv4_is_private` por `ipv4_is_rfc1918`.
- Agrega `ipv4_is_documentation`, `ipv4_is_loopback` e `ipv4_is_multicast`; conserva `ipv4_is_global`.
- El vector pasa de 25 a 28 features.
- Regenera el engineering seed como `rf-0.1.1-engineering-seed`.
- Cambia el consumer group RF a `soclab-rf-v0.4.1` para separar el nuevo schema del histórico 0.4.0.
- Agrega pruebas de regresión semántica para TEST-NET, RFC1918, loopback, multicast, dominios y URLs.
- Agrega contrato `ml-scored-v0.4.1` y ADR-0007.
- Registra la validación local de MVP 0.4 y conserva sus resultados históricos en PostgreSQL.

## 0.4.0 — Feature pipeline + Random Forest engineering scorer

- Agrega `soclab-ml-scorer`.
- Fija scikit-learn `1.9.1`.
- Agrega feature schema `0.4.0`.
- Agrega modelo Random Forest semilla determinista, marcado `NOT_FOR_RESEARCH_CLAIMS`.
- Agrega migración `002_ml_schema.sql` con `ml_models`, `ml_results` y `v_ml_latest`.
- Agrega topic `soc.ml.scored` con retención de 7 días.
- Agrega `ml-test`, `ml-peek`, `ml-logs`, `model-info` y `test-ml`.
- `platform-up` aplica migraciones de PostgreSQL sobre volúmenes existentes antes de iniciar el scorer.
- El normalizer añade `rule_level` y `rule_description` a provenance para feature engineering reproducible.
- Registra la validación E2E de MVP 0.3.1.

## 0.3.1 — Normalizer persistence hotfix

- Fixes the first-message persistence failure in `soclab-normalizer`.
- Imports `parse_ts` into `normalizer.py`.
- Adds the missing `datetime as dt` import used by `ioc_utils.parse_ts`.
- Adds regression tests for timestamp parsing and the normalizer import contract.
- No schema, Kafka topic, Wazuh, PostgreSQL volume, or contract changes are required.
- Existing failed/uncommitted Kafka records can be replayed after the normalizer is rebuilt.

## 0.3.0 — normalización y persistencia de IoCs

- Agrega PostgreSQL `17.11` como estado operacional del prototipo.
- Agrega servicio `soclab-normalizer` consumidor de `soc.alerts.raw`.
- Agrega extracción/normalización inicial de IPv4, dominios y URLs.
- Agrega tablas `soc_events`, `iocs` e `ioc_observations` y vista `v_ioc_summary`.
- Separa la entidad IoC de cada observación individual.
- Agrega fingerprint SHA-256 e IDs UUIDv5 deterministas.
- Agrega `first_seen`, `last_seen`, `valid_from`, `valid_until`, `confidence` y `status`.
- `confidence` permanece `NULL` hasta disponer de evidencia CTI/ML posterior.
- `ACTIVE` significa vigencia local, no reputación maliciosa confirmada.
- Agrega tópico `soc.ioc.normalized` con 7 días de retención.
- Agrega `platform-up`, `ioc-test`, `db-peek`, `db-counts`, `ioc-expire`, `normalizer-logs`, `postgres-logs` y `test-normalizer`.
- `ioc-test` valida que dos eventos distintos con la misma IP produzcan una sola entidad IoC y dos nuevas observaciones.
- Registra como baseline la validación local de MVP 0.2 del 2026-11-04.

## 0.2.3 — kafka-python 3.x compatibility hotfix

- Eliminó el import obsoleto `NoBrokersAvailable`.
- Fortaleció startup/estabilidad del bridge.
- MVP 0.2 fue validado E2E localmente el 2026-11-04.

## 0.2.2 — 2026-11-04

- Recuperación automática de contenedores pausados en Docker Desktop.

## 0.2.1 — 2026-11-02

- Compatibilidad inicial con `kafka-python` 3.x.

## 0.2.0 — 2026-11-02

- Apache Kafka + ingest bridge Wazuh read-only + envelope trazable.

## 0.1.0 — 2026-11-02

- Wazuh 4.14.9 + agente + evento SSH sintético.
