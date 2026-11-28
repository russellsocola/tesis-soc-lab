# TV2 · CUS-2 · Correlacionar eventos y generar alertas

CU-02 / RF-03 · LAB_ENGINEERING. Wazuh 4.14.9 realiza la correlación. La demo solo escribe líneas SSH sintéticas locales con IP TEST-NET y verifica los resultados. No genera conexiones SSH.

## Ejecutar

Desde la raíz del repositorio, con Wazuh, agente, bridge, Kafka, normalizer y PostgreSQL activos:

```powershell
python soclab.py cus2-demo
```

Use --agent-name si el nombre registrado del agente difiere del hostname del contenedor. --timeout controla la espera de evidencia por etapa. La observación negativa dura 120 segundos adicionales desde que se confirman sus ocho alertas base. Mantenga aislado CU-07 durante la demo. El preflight aborta si encuentra el gateway del laboratorio en modo AWS_SES.

## Prueba de reglas con wazuh-logtest

La prueba manual ya comprobó la regla base 5710 y la correlación 5712 con una sesión por escenario en Wazuh 4.14.9. En una sesión, ocho líneas válidas de una IP TEST-NET dentro de 120 segundos dieron siete coincidencias 5710 y una 5712. En otra sesión, cuatro líneas por cada una de dos IP TEST-NET dieron ocho 5710. wazuh-logtest valida decodificación y reglas. La prueba live verifica el recorrido por el agente y la plataforma.

## Prueba live

1. El comando comprueba el stack y captura los offsets iniciales de soc.alerts.raw.
2. El positivo inyecta ocho líneas de una IP. Verifica 5712, nivel 10, frecuencia 8, agente y fuente.
3. En alerts.json comprueba e01–e07 en previous_output y e08 en full_log. El disparador puede aparecer solo como alerta correlacionada. previous_output contiene texto de antecedentes.
4. El negativo inyecta cuatro líneas por cada una de dos IP diferentes. Verifica las ocho alertas 5710 y observa cero alertas 5712 atribuibles a esos marcadores.
5. Para 5712, compara el JSON de Wazuh con el envelope consumido desde Kafka y comprueba el mismo evento y trace_id en soc_events.

Ejecute una demo a la vez. La correlación nativa conserva estado por agente y fuente. Wazuh aplica ignore de 60 segundos a 5712. Los marcadores aíslan la evidencia de cada ejecución. Wazuh agrupa por IP y agente, y una fuente usada recientemente puede conservar antecedentes. Repita con fuentes nuevas tras cualquier fallo de causalidad. [Plantilla de evidencia](../evidence/TV2/TV2-CUS2-evidence.md)
