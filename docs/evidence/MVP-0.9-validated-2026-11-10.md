# MVP 0.9 — Validación de instrumentación experimental

## Corrida validada

- run_id: `803917e0-e086-4179-adbb-dea94a064d68`
- label: `smoke-0.9`
- scenario: `SOAR_E2E_AUTOMATED_HITL_CONTRACT`
- measurement_scope: `LAB_ENGINEERING_NOT_HUMAN_ANALYST_STUDY`
- execution_mode: `SHUFFLE_WEBHOOK`
- eventos: 5
- exitosos: 5
- fallidos: 0

## Métricas

| Métrica | Resultado |
|---|---:|
| MTTD p50 | 330.628 ms |
| MTTD p95 | 740.590 ms |
| MTTD p99 | 809.682 ms |
| MTTR p50 | 7,673.824 ms |
| MTTR p95 | 9,290.346 ms |
| MTTR p99 | 9,366.915 ms |
| E2E p95 | 9,493.345 ms |
| RF inference avg | 24.383 ms |
| MBK inference avg | 7.674 ms |
| Priority calculation avg | 0.125 ms |

## Restricción metodológica

Estos valores son resultados de ingeniería de un escenario controlado. `MTTD_lab` mide evento observado → alerta priorizada; `MTTR_lab` mide alerta priorizada → cierre de respuesta en el flujo automatizado del laboratorio. La decisión `REQUEST_RESPONSE` fue automatizada para el experimento y no representa tiempo de decisión humana real.
