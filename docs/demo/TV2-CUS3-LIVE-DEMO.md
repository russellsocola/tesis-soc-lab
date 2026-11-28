# TV2 · CUS-3 · Clasificar IoC y generar señal analítica

CU-03 · LAB_ENGINEERING · NOT_FOR_RESEARCH_CLAIMS. Los modelos seed permiten verificar el pipeline. La clase RF, su probabilidad y la señal MBK son salidas de ingeniería.

## Ejecución

Con el stack Wazuh, agente, bridge, Kafka, normalizer, RF, MBK, Priority Engine y PostgreSQL activos, ejecute desde la raíz:

```powershell
python soclab.py cus3-demo
python soclab.py cus3-demo --show-features
```

Ejecute una sola de las líneas por corrida. La herramienta verifica el preflight Wazuh de la baseline, rechaza un Notification Gateway activo en modo AWS_SES y captura los offsets de los cuatro tópicos antes de agregar una línea SSH sintética con marcador cus3-…-e01 e IP TEST-NET. Aísle cualquier ruta de notificación externa antes de ejecutar. La demo no inicia, detiene ni reconstruye servicios.

## Qué verifica

| Tópico | Contrato | Evidencia |
| --- | --- | --- |
| soc.ioc.normalized | 0.3.0 | Captura el mensaje Kafka exacto, incluido topic, partición, offset, message_id, observed_at, IoC, procedencia y observation_count. Lo coteja con la observación Wazuh persistida. |
| soc.ml.scored | 0.4.1 | RandomForestClassifier rf-0.1.1-engineering-seed. Coteja clase, probabilidades, features y latencia con ml_results. |
| soc.ml.clustered | 0.5.0 | MiniBatchKMeans mbk-0.1.0-engineering-seed. Coteja cluster, distancia, referencia p95, métrica, señal y latencia con cluster_results. |
| soc.alerts.prioritized | 0.6.0 | Priority Engine consume el resultado MBK, lee RF en PostgreSQL y une ambos con Wazuh. La demo exige las referencias RF/MBK exactas y coteja la salida con priority_results. |

La identidad de la observación es trace_id + ioc_id y se verifica también wazuh_event_id. El esquema de features 0.4.1 tiene 28 nombres y valores ordenados. El flag --show-features imprime los pares RF/MBK. Un orden, versión o valor distinto detiene la verificación.

La latencia de RF cubre predicción de clase y cálculo de probabilidades. La de MBK incluye extracción y escalado de features, asignación de cluster y cálculo de distancia y señal. MBK persiste el vector previo al escalado. La distancia euclídea se calcula en el espacio estandarizado y anomaly_signal es una señal de ingeniería.

## Limitación conocida de versiones

> La selección de evidencia se restringe a la ventana observada por la demo. Si para una misma pareja `trace_id + ioc_id` existen múltiples versiones o aparece un resultado tardío fuera de la ventana capturada, la demostración puede no observarlo. Dentro de la ventana leída, la demo rechaza resultados ambiguos o payloads incompatibles y no selecciona silenciosamente una versión `latest`.

Una futura demo o un análisis histórico debe resolver las versiones mediante IDs exactos. Priority Engine se verifica mediante los `rf_result_id` y `cluster_result_id` efectivamente referenciados.

## Flujo alternativo

La prueba controlada ejecuta el bucle real de Priority Engine con una entrada MBK y una búsqueda RF sin resultado compatible. Al agotarse la espera, registra el error, revierte la transacción y no persiste ni publica prioridad. El ensayo simula las fronteras de Kafka y PostgreSQL, sin detener el laboratorio ni introducir un estado nuevo. Una fila sin mensaje o un mensaje sin fila se informa como evidencia incompleta.

[Registro de evidencias](../evidence/TV2/TV2-CUS3-evidence.md)
