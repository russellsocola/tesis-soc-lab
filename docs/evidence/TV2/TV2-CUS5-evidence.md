# Ficha saneada · TV2 CUS-5

**Corrida nominal validada el 2026-11-29, hora de Lima.**
Alcance LAB_ENGINEERING · LAB_ONLY_NO_AUTH · TEST-NET · NO_REAL_FIREWALL_BLOCKING.
Los aliases son autodeclarados. CU-07 queda fuera de alcance.

| Identidad | Valor |
|---|---|
| run_tag informado | `cus5-fddae451d947` |
| trace_id | `359c0992-036a-5111-b45c-35a82746a131` |
| ioc_id | `df79bea6-04b0-5c92-ad46-a51741f1e2e7` |
| priority_result_id | `41972c8c-c11d-5982-ac44-ca37186fe902` |
| case_id | `febd8419-6730-4f82-afaf-33ea395012f9` |
| Prioridad observada | CRITICAL · 84.3552 |
| request_id | `01a5e11d-7cdc-4d02-8e81-81c85ee2a562` |
| execution_id | `c9ed12a7-04a0-4886-9e13-fcaefb2a221e` |
| external_execution_id | `2861469f-5d7e-4867-96e0-4739cb6e2277` |

| Evidencia | Resultado |
|---|---|
| VALIDATE | NEW → VALIDATED · `480d2bc2-104d-4cd8-a91c-adc3017bfea8` · 16:43:37.191172 |
| REQUEST_RESPONSE | VALIDATED → RESPONSE_REQUESTED · `475a064c-3183-4c82-8ef1-fa8ae85312bc` · 16:44:11.764111 |
| Respuesta solicitada | TEMP_BLOCK_IP · IPv4 TEST-NET · TTL 300 s |
| Gate observado durante PENDING_APPROVAL | 0 ejecuciones, 0 despachos y 0 eventos Kafka atribuibles a la solicitud |
| APPROVE_RESPONSE | `fa345045-06bc-4b19-ba62-1b4eac648bbe` · 16:44:54.843367 · alias distinto y nota registrada |
| Despacho y callback | 16:44:54.905584 → 16:45:04.762500 · SUCCEEDED · SHUFFLE_WEBHOOK · lab_only=true |
| API + PostgreSQL | Coincidencia de la proyección CUS-5 y una sola ejecución persistida |
| Kafka + PostgreSQL | Coincidencia exacta de payloads. soc.actions.requested partición 0, offset 19. soc.actions.results partición 0, offset 14. |
| Idempotencia | 1 intento de despacho, 1 ejecución lógica y 0 controles. La corrida no observó un segundo despacho en su ventana. |
| Resultado nominal informado | `[OK] CUS-5 SOAR ORCHESTRATION VERIFIED` |
| Control de rechazo | Cubierto offline. Corrida live separada pendiente. |

Los horarios de la tabla son de Lima (UTC−05:00). El operador informó los
clics manuales, el gate previo y el cotejo en Shuffle. La auditoría posterior
corroboró las acciones desde Analyst Console, las transiciones, el orden de
timestamps y los IDs en API, PostgreSQL y los dos eventos retenidos en Kafka.
La ausencia transitoria de efectos durante el gate se basa en la observación
live. Una consulta posterior del estado final no reproduce esa ventana.

La comprobación de secretos se acotó a los datos de esta solicitud, los eventos
Kafka cotejados, logs disponibles del gateway, backend y Orborus de Shuffle
desde las 15:00 de Lima, y artefactos revisados. No se hallaron coincidencias
con los valores configurados de callback y autenticación del webhook en ese
alcance. El historial interno de Shuffle puede retener el argumento privado y
queda fuera de esta ficha. No se incluyen valores de alias, notas literales ni
capturas crudas.

Las migraciones 011 y 012 están documentadas en el runbook. Se observaron siete
despachos históricos DISPATCHED, previos a la aprobación separada, con ejecución
persistida y desenlace final sin confirmar. Quedan fuera del reclamo y de la
evidencia de esta corrida. Un callback tardío autenticado puede reconciliarlos.
Kafka es best effort. Un callback ausente o OUTCOME_UNKNOWN impiden un PASS
nominal. La evidencia acredita orquestación de laboratorio, sin garantías
exactly-once, autenticación institucional, bloqueo real ni resultados de MTTR.

[Runbook](../../demo/TV2-CUS5-LIVE-DEMO.md)
