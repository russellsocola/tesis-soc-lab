# TV2 · CUS-4 · Priorizar y revisar alertas

CU-04 / RF-06 / RF-07 · LAB_ENGINEERING · LAB_ONLY_NO_AUTH. La decisión es un clic manual del analista en Analyst Console. El alias es autodeclarado y no acredita identidad institucional. La demo verifica software y trazabilidad. No mide rendimiento humano ni permite afirmar reducción de MTTR.

## Preparación y aislamiento

Use el laboratorio con Wazuh, agente, bridge, Kafka, normalizer, RF, MBK, Priority Engine, PostgreSQL y Analyst Console activos. Mantenga Notification Gateway y SOAR Gateway inactivos durante la prueba. El verificador comprueba los nombres y las etiquetas de servicio de Docker. Confirme manualmente que tampoco existen rutas de notificación automática o ejecutores externos que Docker no pueda detectar. El comando aborta antes de generar eventos si el aislamiento no se verifica y no detiene servicios ni cambia pin.env. Las tablas 006 se mantienen para leer y comprobar la ausencia de efectos.

El preflight exige que la consola sirva el JavaScript de este checkout. Si el contenedor aún sirve la UI anterior, actualice únicamente Analyst Console en el proyecto existente desde la raíz:

```powershell
docker compose -f infra/platform/docker-compose.yml --env-file infra/platform/.env.runtime -p soclab-platform --profile data --profile console up -d --no-deps --build analyst-console
```

Desde la raíz, ejecute:

```powershell
python soclab.py cus4-demo
```

El comando solicita confirmación del aislamiento. Luego añade ocho líneas SSH sintéticas con IP TEST-NET. Los siete antecedentes permiten usar la correlación Wazuh nativa. El último marcador cus4-… identifica el único resultado objetivo. La demo exige prioridad mínima HIGH; acepta HIGH o CRITICAL y conserva el nivel realmente emitido por Priority Engine. Una alerta MEDIUM o LOW termina con NO-GO. Use una sola sesión de revisión y evite reutilizar una fuente reciente. La demo conserva el score que produjo Priority Engine.

## Revisión manual

1. Con el comando esperando, abra Analyst Console en la URL indicada y busque la alerta por su IoC y el nivel que indicó el comando. Compare priority_result_id, trace_id e ioc_id con la salida.
2. Revise regla, nivel y descripción Wazuh, clase y modelo RF, cluster, distancia y señal de ingeniería MBK, y score, política y contribuciones.
3. Ingrese un alias explícito distinto del predeterminado y un motivo no vacío. Pulse manualmente **Validar** o **Escalar**. La API registra VALIDATE → VALIDATED o ESCALATE → ESCALATED. Escalar registra un estado y no asigna un analista N2. **No pulse Solicitar respuesta.** REQUEST_RESPONSE queda fuera de CUS-4.
4. Confirme en el terminal, escribiendo MANUAL, que realizó la revisión y el clic. El comando hace GET y SELECT para comprobar una acción nueva. No envía POST de decisión. La confirmación es un testimonio de laboratorio. La API por sí sola no distingue un clic humano de una llamada directa.

## Comprobación posterior y control

Se conservan como evidencia lógica el detalle previo, los IDs iniciales de acciones y efectos, la transición y el cotejo posterior por API y PostgreSQL. El verificador falla si cambia la evidencia analítica o aparece una solicitud, ejecución o control SOAR nuevo. El MVP carece de un snapshot inmutable persistido de lo visto por el analista. Una repetición del cálculo puede cambiar el resultado bajo el mismo ID después de la revisión.

La opción --false-positive inicia una segunda corrida para que el analista marque **Falso positivo** si así lo determina. La acción técnica es MARK_FALSE_POSITIVE → FALSE_POSITIVE, que cierra el caso con closed_at. Este es el flujo actual de descarte por falso positivo. La API carece de una acción DISCARD.

El control offline ejercita el handler real para confirmar que VALIDATE desde FALSE_POSITIVE devuelve 409, sin transición ni solicitud SOAR. Este control se ejecuta aparte del clic humano.

[Ficha de evidencia](../evidence/TV2/TV2-CUS4-evidence.md)
