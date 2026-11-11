# Evidencia validada — MVP 0.6

Validación ejecutada por el usuario en Docker Desktop el 2026-11-07.

## Pruebas

- Priority Engine: 7/7 tests OK.
- Kafka y PostgreSQL healthy.
- RF, MBK y Priority Engine running.
- Topic `soc.alerts.prioritized` creado con retención de 7 días.

## E2E observado

```text
trace_id: 349349bd-fc1a-520a-ae8b-999dc01941a2
wazuh event_id: 1794070001.4619
ioc: 203.0.113.231
RF probability: 0.87442
MBK anomaly_signal: 0.71193901
priority_score: 65.2183
priority_level: HIGH
policy_version: priority-0.1.0-engineering
calculation_latency_ms: 0.3483
```

Se verificó que `priority_score` coincide con la suma de componentes y que el mismo `trace_id`/IoC enlaza Wazuh, RF, MBK y decisión final.

Los pesos/umbrales y modelos permanecen `NOT_FOR_RESEARCH_CLAIMS`.
