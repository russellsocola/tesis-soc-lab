# TV2 · Evidencia de CUS-2

CU-02 / RF-03 · LAB_ENGINEERING · TEST-NET únicamente. Los modelos RF y MBK y la política de prioridad conservan NOT_FOR_RESEARCH_CLAIMS.

## Validaciones manuales de referencia

| Prueba | Observación reportada en Wazuh 4.14.9 |
| --- | --- |
| wazuh-logtest positivo | Una IP, ocho eventos. 5710 en e01–e07 y 5712 en e08. previous_output contiene los siete antecedentes y full_log contiene el disparador. |
| wazuh-logtest negativo | Dos IP, cuatro eventos por IP. Ocho alertas base 5710 y cero 5712. |
| Live manual | Entrada mediante synthetic.log. Wazuh emitió 5712, nivel 10, frecuencia 8, srcip y evidencia causal. La alerta llegó por soc.alerts.raw a PostgreSQL con trace_id propio. |

Estas observaciones corresponden a la validación manual comunicada para CUS-2. Complete una ficha por ejecución automatizada de python soclab.py cus2-demo.

## Registro de ejecución automatizada

| Evidencia | Valor a registrar |
| --- | --- |
| Fecha UTC, revisión y run_tag | |
| Versión del manager y agente activo | |
| IP positiva TEST-NET y ocho marcadores | |
| Alerta Wazuh 5712, nivel y frecuencia | |
| e01–e07 en previous_output y e08 en full_log | |
| IP del control negativo, 5710 por fuente y 5712 atribuidas | |
| event_id Wazuh y trace_id del mensaje de soc.alerts.raw | |
| event_id y trace_id persistidos en soc_events | |
| Resultado de cus2-demo y regresión CUS-1 | |

Conserve las líneas sintéticas y el extracto de alertas de los marcadores de la corrida. Para compartir resultados, elimine direcciones y datos ajenos a TEST-NET. [Procedimiento de ejecución](../../demo/TV2-CUS2-LIVE-DEMO.md)
