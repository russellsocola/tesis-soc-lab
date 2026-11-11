# TV2 — CUS-1 Live Demo Runbook

## Objetivo
Demostrar **CUS-1 Registrar y validar eventos e IoC** sin depender de un CRUD ni de carga manual en la aplicación.

## Mensaje de la demo
> “Voy a simular varios orígenes intentando autenticarse contra el endpoint SSH del laboratorio. No genero tráfico externo: escribo telemetría sintética con direcciones TEST-NET. Wazuh la recibe automáticamente; aquí vemos cuándo ocurrió, la IP de origen, el endpoint que la recibió y la regla aplicada. Luego el mismo evento se normaliza como IoC, se persiste y podemos seguirlo mediante trace_id.”

## Preparación
1. `python soclab.py platform-up`
2. `python soclab.py status`
3. `python soclab.py console-open`
4. Mantener visible **CUS-1 · Monitor en vivo**.

## Demo visual de ráfaga
En PowerShell:

`python soclab.py demo-burst --attackers 5 --events-per-attacker 2 --interval 0.35`

El monitor debe mostrar progresivamente: hora, IP origen, TEST-NET, agente/end-point, regla 5710, IoC ACTIVE, trace_id y prioridad cuando esté disponible. Copia el `run_tag` que imprime el comando y úsalo también como búsqueda en Wazuh Dashboard para enseñar los mismos eventos en el SIEM.

## Prueba formal del CUS-1

`python soclab.py cus1-demo --attackers 4 --events-per-attacker 2`

Criterio: salida final `[OK] CUS-1 END-TO-END VERIFIED`.

## Trazabilidad
Copiar un trace_id del resultado:

`python soclab.py trace-show <trace_id>`

Mostrar:
- evento fuente;
- Wazuh event_id/regla/agente;
- IoC normalizado y lifecycle;
- tópicos Kafka usados;
- persistencia PostgreSQL;
- prioridad si ya fue calculada.

## Seguridad y alcance
- Solo rangos IANA TEST-NET: 192.0.2.0/24, 198.51.100.0/24 y 203.0.113.0/24.
- No se envían intentos SSH reales ni tráfico a sistemas externos.
- “Origen” en la demo significa IP/red de telemetría; no geolocalización real.
