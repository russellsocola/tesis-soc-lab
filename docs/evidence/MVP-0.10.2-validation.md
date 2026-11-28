# Validación de laboratorio de MVP 0.10.2

- Fecha de validación: 2026-11-28
- Tag de referencia previsto: mvp-0.10.2
- Alcance: LAB_ENGINEERING_PROVISIONAL_NOT_CECOCI_OPERATIONAL_SLO
- RF, Mini-Batch K-Means y política de prioridad: NOT_FOR_RESEARCH_CLAIMS

La validación mide aceptación y entrega de notificaciones en el laboratorio. Los SLO son provisionales de ingeniería y no son SLO institucionales de CECOCI.

## Experimento formal y capturas

Comandos de referencia del experimento y de las capturas agregadas, ejecutables desde la raíz del repositorio. Las capturas agregadas registran una ventana de 10 minutos.

```powershell
python tools\notification_cli.py delivery-experiment --runs 20 --interval 1.1 --timeout 180
python tools\notification_cli.py metrics --window-minutes 10
python tools\notification_cli.py slo --window-minutes 10
```

La cohorte formal incluyó 20 ejecuciones, con 120 segundos de gracia desde la aceptación. Al cierre había 20 solicitudes elegibles, 20 observadas y 0 pendientes. El mínimo de evaluación fue de cinco muestras por control.

| Indicador | Resultado |
| --- | ---: |
| Aceptaciones del proveedor | 20/20 |
| Entregas observadas | 20/20 |
| Acceptance rate | 100 % |
| Delivery observed rate | 100 % |
| Fallos controlados | 0 |
| Rebotes | 0 (0 %) |
| Quejas | 0 (0 %) |
| Dispatch p50 | 422.514 ms |
| Dispatch p95 | 502.365 ms |
| Delivery p50 | 1777.169 ms |
| Delivery p95 | 2483.349 ms |
| Evaluación SLO provisional global | PASS |

- [Métricas agregadas](../../evidence/experiments/metrics-20261128-114859.txt)
- [Evaluación SLO](../../evidence/experiments/slo-20261128-114859.txt)

## Validaciones funcionales separadas

Los tres escenarios se verificaron por separado. La validación funcional de BOUNCE y COMPLAINT queda fuera de la cohorte formal de 20/20.

| Escenario | Comando de referencia | Hecho observado |
| --- | --- | --- |
| Entrega | python tools/notification_cli.py delivery-test --scenario success --timeout 120 | DELIVERY |
| Rebote | python tools/notification_cli.py delivery-test --scenario bounce --timeout 120 | BOUNCE |
| Queja | python tools/notification_cli.py delivery-test --scenario complaint --timeout 120 | COMPLAINT |

## Regresión y limitación H5

La suite segura obtuvo **79/79 pruebas** aprobadas, con 74 de Python y cinco de PostgreSQL embebido (PGlite).

La baseline valida el flujo nominal. El puente 0.10.1 carece de confirmación de offsets vinculada al resultado del despacho. La baseline no garantiza recuperación Kafka exactly-once ni at-least-once. El perfil de referencia usa NOTIFICATION_KAFKA_ENABLED=false para desactivar el consumidor Kafka opcional del gateway.
