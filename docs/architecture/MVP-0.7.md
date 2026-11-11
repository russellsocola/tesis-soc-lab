# Arquitectura MVP 0.7 — SOC Analyst Console / Human-in-the-Loop

## Objetivo

Exponer la salida priorizada del MVP 0.6 a un analista y registrar decisiones humanas auditables sin ejecutar todavía automatización SOAR.

## Componentes nuevos

### `soclab-analyst-console`

- FastAPI para API local.
- UI HTML/CSS/JS servida por el mismo proceso.
- Puerto host `127.0.0.1:8080`.
- PostgreSQL como fuente de verdad para alertas, casos y auditoría.

### PostgreSQL

`alert_cases` conserva el estado actual del caso. `analyst_actions` conserva el historial de acciones; la API 0.7 solo agrega eventos y no expone edición/borrado.

## Flujo

```text
priority_results
      |
      v
/api/alerts ---> UI queue/detail
      |
      v
analyst action
      |
      v
workflow transition
      |
      +--> alert_cases.current_status
      +--> analyst_actions (audit)
```

## Separación de responsabilidades

- Priority Engine: calcula prioridad; no decide la acción humana.
- Analyst Console: presenta evidencia y registra la decisión.
- SOAR: **ausente en 0.7**; se incorpora en 0.8.

## Seguridad

`LAB_ONLY_NO_AUTH` no pretende representar una implementación institucional. El bind localhost reduce exposición accidental, pero no sustituye autenticación, RBAC, TLS, secretos ni controles de sesión.

## Trazabilidad

Una acción del analista referencia directamente `priority_result_id`. Desde ese identificador se puede reconstruir `trace_id`, IoC, RF, MBK, política de prioridad y evento Wazuh.
