# TV2 · Evidencia CUS-4 · Revisión humana

LAB_ENGINEERING · LAB_ONLY_NO_AUTH · TEST-NET. El alias es autodeclarado. La ficha acredita una revisión funcional de laboratorio y no mide rendimiento humano ni reducción de MTTR.

La demo exige prioridad mínima HIGH; acepta HIGH o CRITICAL y conserva el nivel realmente emitido por Priority Engine.

## Validación live del 28 de noviembre de 2026

La corrida de laboratorio terminó con **CUS-4 HUMAN REVIEW VERIFIED**. Wazuh emitió la regla 5712, nivel 10. Priority Engine registró CRITICAL con score 84.0172 y política priority-0.1.0-engineering. RF y MBK conservaron sus versiones seed y el resultado priorizado mantuvo las mismas referencias durante la revisión.

El analista registró VALIDATE con alias autodeclarado y un motivo explícito. El caso pasó de NEW a VALIDATED a las 20:03:33 del 28 de noviembre (America/Lima). El cotejo posterior por GET y SELECT confirmó la misma acción, caso y evidencia analítica para los identificadores de la corrida. Se observaron cero solicitudes, ejecuciones y controles SOAR.

La captura original se conserva localmente. El comando verifica la frescura con el reloj de PostgreSQL. La transcripción final registra action_at y el resultado de la verificación, pero no incluye el instante inicial de revisión para un cotejo temporal independiente.

## Ficha para una nueva corrida

| Evidencia | Registro por completar |
| --- | --- |
| Revisión Git, run_tag, fecha UTC e IP TEST-NET | |
| Comprobación de aislamiento CU-07 y SOAR, y confirmación del operador | |
| priority_result_id, trace_id, ioc_id y Wazuh event_id | |
| Estado inicial NEW, regla Wazuh, IDs y señales RF/MBK, score y nivel emitidos, política y contribuciones | |
| Lista inicial de acciones, solicitudes, ejecuciones y controles SOAR | |
| Captura previa de la UI y observación o captura del clic manual | |
| action_id, case_id, alias autodeclarado, razón, acción, transición, action_at y workflow_version | |
| Cotejo posterior API + PostgreSQL por los mismos IDs | |
| Resultado de la comparación analítica antes/después y ausencia de efectos SOAR | |
| Segundo caso opcional MARK_FALSE_POSITIVE y closed_at | |
| Control offline: FALSE_POSITIVE → VALIDATE rechazado con 409, sin escrituras ni solicitud | |

Conserve la evidencia inicial y posterior de la corrida. No hay snapshot persistido inmutable del contenido revisado. La prueba live se registra únicamente después de que el analista realice el clic en la consola. [Runbook](../../demo/TV2-CUS4-LIVE-DEMO.md)
