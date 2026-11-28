# TV2 · Evidencia de CUS-3

CU-03 · LAB_ENGINEERING · TEST-NET · NOT_FOR_RESEARCH_CLAIMS.

Complete una ficha por corrida de python soclab.py cus3-demo --show-features. El estado live queda pendiente hasta capturar una ejecución de extremo a extremo.

| Evidencia | Registro de la corrida |
| --- | --- |
| Fecha UTC, revisión, run_tag y marcador | |
| IP TEST-NET, Wazuh event_id, agente, regla, nivel y descripción | |
| trace_id e ioc_id | |
| Input Kafka exacto con topic, partición, offset, message_id y observation_count | |
| RF result_id, modelo, algoritmo, clase, probabilidades, latencia y scored_at | |
| MBK result_id, modelo, cluster, distancia, referencia p95, métrica, señal, latencia y clustered_at | |
| Feature schema 0.4.1 y 28 pares de nombres y valores | |
| Priority result_id, referencias RF/MBK, versión de política, score y nivel | |
| Kafka y filas PostgreSQL verificadas por etapa | |
| Resultado final o evidencia parcial | |

**Alternativo controlado.** MBK presente y RF compatible ausente. Conservar el resultado de la prueba del timeout, con cero persistencias y publicaciones de prioridad. Un diagnóstico de indisponibilidad describe la ejecución y no crea una clase de modelo.

Las latencias tienen fronteras distintas. El vector MBK persistido es previo al escalado. La distancia se mide en el espacio estandarizado y la señal MBK no es una probabilidad calibrada. La evidencia acredita funcionamiento de ingeniería.

[Procedimiento](../../demo/TV2-CUS3-LIVE-DEMO.md)
