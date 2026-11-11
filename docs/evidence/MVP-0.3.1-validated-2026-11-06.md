# MVP 0.3.1 — evidencia validada en entorno local

Fecha de validación reportada por el equipo: 2026-11-06 (America/Lima).

## Resultado funcional

- 6/6 pruebas unitarias del normalizador: OK.
- Kafka y PostgreSQL: healthy.
- Ingest bridge y normalizer: running.
- Dos eventos Wazuh distintos con la misma IPv4 `203.0.113.10` fueron persistidos.
- Idempotencia: 1 fila IoC + 2 observaciones.
- PostgreSQL: `events=2 iocs=1 observations=2`.
- Topic de salida: `soc.ioc.normalized`.
- `ioc_id`: `481e8c5d-f217-5ea0-9c60-8d1d046be8f0`.
- Estado: `ACTIVE` (vigencia local del laboratorio; no significa malicioso confirmado).

## Evidencia E2E reportada

```text
[OK] End-to-end IoC persistence verified.
trace_id: df7303a7-46fd-5718-96bc-a0d033e46112
wazuh event_id: 1794020715.1737
ioc_id: 481e8c5d-f217-5ea0-9c60-8d1d046be8f0
ioc_type: ipv4
normalized_value: 203.0.113.10
status: ACTIVE
topic: soc.ioc.normalized
database: PostgreSQL / soclab
```

Esta evidencia pertenece exclusivamente al sandbox académico y no representa datos operacionales institucionales.
