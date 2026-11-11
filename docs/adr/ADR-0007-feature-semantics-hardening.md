# ADR-0007 — Endurecimiento semántico del feature schema

## Estado
Aceptado para MVP 0.4.1.

## Contexto

La validación E2E de MVP 0.4 reveló que dos features eran técnicamente reproducibles pero semánticamente ambiguas:

- una IPv4 producía `domain_label_count=4`;
- `ipaddress.is_private` podía marcar direcciones no globales reservadas para documentación como "private", aunque no pertenecieran a RFC1918.

## Decisión

Se versiona el feature schema a `0.4.1` y se aplican estas reglas:

1. `domain_label_count` solo se calcula para `domain` o para el hostname de `url`; para IPv4/IPv6 vale 0.
2. `ipv4_is_private` se elimina.
3. Se introducen features explícitas:
   - `ipv4_is_rfc1918`;
   - `ipv4_is_global`;
   - `ipv4_is_documentation`;
   - `ipv4_is_loopback`;
   - `ipv4_is_multicast`.
4. El modelo semilla se regenera como `rf-0.1.1-engineering-seed`.
5. Los resultados previos 0.4.0 permanecen en PostgreSQL y se distinguen por `model_version` y `feature_schema_version`.

## Consecuencia

El vector crece de 25 a 28 features. RF y el futuro Mini-Batch K-Means deberán consumir el mismo schema `0.4.1`, evitando reinterpretaciones posteriores.

## Restricción metodológica

El modelo continúa marcado `NOT_FOR_RESEARCH_CLAIMS`. El cambio mejora ingeniería e interpretabilidad; no constituye una validación científica del clasificador.
