# Guion breve — demo TV2 / CUS-1

## Apertura

> “Para demostrar el CUS-1 no voy a registrar un IoC manualmente. Voy a simular varios orígenes intentando autenticarse contra el endpoint SSH de nuestro laboratorio. Son direcciones TEST-NET reservadas para documentación; no estamos atacando ningún sistema externo.”

## Durante `demo-burst`

> “Aquí pueden ver cómo los eventos van apareciendo automáticamente. Para cada uno tenemos la hora de observación, la IP de origen, el agente o endpoint que lo recibió y la regla Wazuh que se activó.”

> “La IP se extrae del evento, se valida como IPv4, se normaliza y se gestiona como un IoC. Si el mismo origen vuelve a aparecer, no creamos otro IoC: agregamos una nueva observación.”

## Trazabilidad

> “Selecciono cualquiera de estas trazas. Este identificador nos permite seguir el mismo evento desde Wazuh hasta el registro persistente. Aquí está el event_id de Wazuh, el trace_id de la plataforma, el ioc_id normalizado y su estado de vigencia.”

## Cierre del CUS-1

> “Por tanto, el CUS-1 no funciona como un CRUD. La información nace en una fuente de telemetría, la ingesta es automática, Wazuh la detecta, la plataforma normaliza y valida el indicador y finalmente lo persiste conservando trazabilidad.”

## Avance adicional

> “A partir de este punto el proyecto ya tiene además Kafka, Random Forest, Mini-Batch K-Means, priorización híbrida, consola Human-in-the-Loop y una integración SOAR real con Shuffle. Esos componentes son avance adicional respecto al mínimo del CUS-1.”
