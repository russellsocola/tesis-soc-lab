# Evidencia TV2 — CUS-1 Registrar y validar eventos e IoC

## Criterios de aceptación

| ID | Criterio | Evidencia esperada | Resultado |
|---|---|---|---|
| CA-01 | Ingesta automática desde fuente | evento sintético detectado por Wazuh sin digitación en la aplicación | Pendiente captura |
| CA-02 | Identificación Wazuh | `wazuh_event_id`, agente, regla y timestamp | Pendiente captura |
| CA-03 | Validación/tipificación del IoC | `ioc_type=ipv4` y valor válido | Pendiente captura |
| CA-04 | Normalización | `normalized_value` | Pendiente captura |
| CA-05 | Persistencia de evento | registro en `soc_events` | Pendiente captura |
| CA-06 | Persistencia de IoC | registro en `iocs` | Pendiente captura |
| CA-07 | No duplicación del IoC | mismo IoC incrementa `observation_count` | Pendiente captura |
| CA-08 | Trazabilidad | fuente → event_id → trace_id → ioc_id → PostgreSQL | Pendiente captura |

## Capturas sugeridas
1. `01-status.png`
2. `02-cus1-live-monitor-before.png`
3. `03-demo-burst-running.png`
4. `04-wazuh-event.png`
5. `05-cus1-live-monitor-after.png`
6. `06-cus1-demo-ok.png`
7. `07-trace-show.png`
8. `08-db-persistence.png`

## Nota
Kafka, RF, MBK, Priority Engine, HITL y Shuffle son avances adicionales. El criterio principal de esta evidencia es demostrar CUS-1 de forma autónoma y trazable.
