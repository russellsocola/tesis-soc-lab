# ADR-0011 — Human-approved SOAR + adaptador Shuffle

**Estado:** Accepted for laboratory MVP 0.8  
**Fecha:** 2026-11-07

## Decisión

Separar aprobación y ejecución. `REQUEST_RESPONSE` crea una entidad `response_requests`; un servicio independiente (`soclab-soar-gateway`) la ejecuta únicamente después de persistirse la aprobación HITL.

El gateway tiene dos modos:

1. `LAB_SIMULATOR` (default): respuesta temporal simulada y reversible en estado local;
2. `SHUFFLE_WEBHOOK`: POST a un trigger Webhook de Shuffle y callback autenticado al gateway.

Shuffle se despliega opcionalmente en un stack independiente para evitar mezclar su OpenSearch y consumo de recursos con Wazuh y el pipeline principal.

## Razones

- evita que RF/MBK/priority ejecuten directamente acciones disruptivas;
- preserva trazabilidad de la aprobación humana;
- permite probar el software sin alterar el host;
- mantiene Shuffle como orquestador reemplazable mediante un contrato HTTP explícito;
- permite estudiar posteriormente MTTR sin falsear una contención real.

## Limitaciones

- el simulador no es una acción de defensa real;
- la identidad del analista continúa siendo `LAB_ONLY_NO_AUTH`;
- `SHUFFLE_WEBHOOK` requiere crear/configurar el workflow en Shuffle;
- pesos ML y resultados de engineering seed siguen siendo `NOT_FOR_RESEARCH_CLAIMS`.
