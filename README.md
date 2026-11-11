# tesis-soc-lab — MVP 0.7.0

**SOC Analyst Console + Human-in-the-Loop auditable sobre la cola priorizada del MVP 0.6.**

MVP 0.7 es acumulativo. No elimina Wazuh, Kafka, PostgreSQL, RF, MBK ni el Priority Engine.

> Seguridad de laboratorio: la consola usa `LAB_ONLY_NO_AUTH`, se publica solo en `127.0.0.1` y **no ejecuta acciones SOAR**. La autenticación/RBAC y la orquestación con Shuffle quedan fuera de este incremento.

## Arquitectura

```text
Wazuh -> Kafka -> Normalizer -> IoC
                         |-> Random Forest
                         |-> Mini-Batch K-Means
                                   |
                              Priority Engine
                                   |
                         soc.alerts.prioritized
                                   |
                              PostgreSQL
                                   |
                        SOC Analyst Console
                        http://localhost:8080
                                   |
                     Human-in-the-Loop actions
                  VALIDATE / FALSE POSITIVE
                  ESCALATE / REQUEST RESPONSE
                                   |
                          analyst_actions
```

## Workflow HITL

Política de flujo: `hitl-0.1.0-lab`.

Estados:

- `NEW`
- `VALIDATED`
- `FALSE_POSITIVE`
- `ESCALATED`
- `RESPONSE_REQUESTED`

Acciones:

- `VALIDATE`
- `MARK_FALSE_POSITIVE`
- `ESCALATE`
- `REQUEST_RESPONSE`
- `REOPEN` (solo desde `FALSE_POSITIVE`)

`REQUEST_RESPONSE` significa **intención humana registrada**. En 0.7 no se ejecuta bloqueo, aislamiento, firewall ni playbook.

## API

El servicio `soclab-analyst-console` expone únicamente en localhost:

```text
GET  /api/health
GET  /api/stats
GET  /api/alerts
GET  /api/alerts/{priority_result_id}
POST /api/alerts/{priority_result_id}/actions
```

La interfaz web consume la misma API, por lo que UI y persistencia usan un único contrato operacional.

## Persistencia

MVP 0.7 agrega la migración `005_hitl_schema.sql`:

- `alert_cases`: estado actual del caso por `priority_result_id`;
- `analyst_actions`: historial de decisiones; la API 0.7 solo inserta nuevos eventos;
- `v_analyst_queue`: cola priorizada enriquecida con estado HITL.

Trazabilidad:

```text
wazuh_event_id
 -> trace_id
 -> ioc_id
 -> rf_result_id
 -> cluster_result_id
 -> priority_result_id
 -> case_id
 -> analyst action_id
 -> workflow_version
```

## Uso sobre MVP 0.6

No borres contenedores ni volúmenes.

```powershell
python soclab.py test-console
python soclab.py platform-up
python soclab.py status
python soclab.py console-test
python soclab.py console-open
python soclab.py analyst-actions
```

También puedes abrir manualmente:

```text
http://localhost:8080
```

## Criterios de aceptación

### 1. Workflow local

```powershell
python soclab.py test-console
```

Debe finalizar con **7 tests OK**.

### 2. Plataforma

```powershell
python soclab.py platform-up
```

Debe incluir:

```text
[OK] Hybrid priority engine is running
[OK] SOC Analyst Console is healthy at http://localhost:8080
```

### 3. Smoke E2E API + auditoría

```powershell
python soclab.py console-test
```

Debe finalizar con:

```text
[OK] Analyst Console API retrieved the prioritized alert.
[OK] Human-in-the-Loop decision persisted with audit trail.
[OK] Same priority_result_id links the analytical decision to the analyst audit event.
```

El `VALIDATE` generado por `console-test` es una prueba automatizada del software, **no una decisión humana real**.

### 4. Validación manual

```powershell
python soclab.py console-open
```

En la UI:

1. revisar la cola `LOW/MEDIUM/HIGH/CRITICAL`;
2. abrir una alerta;
3. observar Wazuh, RF, MBK y descomposición del score;
4. escribir una nota;
5. ejecutar una acción HITL;
6. confirmar que aparece en el historial;
7. ejecutar `python soclab.py analyst-actions` para verificar la auditoría en PostgreSQL.

## Alcance de seguridad

MVP 0.7 **no debe desplegarse fuera del sandbox local** sin añadir como mínimo autenticación, autorización/RBAC, TLS adecuado, gestión de secretos, protección CSRF/sesiones, auditoría de identidad fuerte y hardening de red.

El alias del analista en esta versión es una etiqueta de laboratorio, no una identidad autenticada.

## Evidencia académica

- Baseline validada: `docs/evidence/MVP-0.6-validated-2026-11-07.md`.
- Plantilla 0.7: `docs/evidence/MVP-0.7-evidence-template.md`.
- Arquitectura: `docs/architecture/MVP-0.7.md`.
- ADR: `docs/adr/ADR-0010-human-in-the-loop-console.md`.
- Contrato: `docs/contracts/analyst-action-v0.7.schema.json`.

## Siguiente incremento

MVP 0.8 conectará Shuffle SOAR a **solicitudes de respuesta controladas**, manteniendo Human-in-the-Loop antes de cualquier acción disruptiva y usando acciones simuladas/temporales en el laboratorio.
