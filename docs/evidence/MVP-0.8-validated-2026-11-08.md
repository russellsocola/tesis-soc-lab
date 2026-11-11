# Evidencia — MVP 0.8 validado con Shuffle real

El laboratorio demostró integración Human-in-the-Loop -> SOAR Gateway -> Shuffle -> worker -> callback -> SOAR Gateway.

Evidencia observada en la ejecución final:

- IoC de prueba: `203.0.113.122`.
- Acción: `TEMP_BLOCK_IP` (orquestación de laboratorio, no firewall real).
- TTL solicitado: 120 s.
- executor: `SHUFFLE_WEBHOOK`.
- estado persistido: `SUCCEEDED`.
- gateway: `POST /api/v1/shuffle/callback HTTP/1.1 200 OK`.
- Orborus desplegó workers Docker dinámicos.

También se observaron ejecuciones exitosas anteriores para `203.0.113.209` y `203.0.113.123`.

## Límite

El workflow validó orquestación y callback. No constituye evidencia de un bloqueo real en firewall/endpoints de CECOCI.
