# ADR-0009 — Política híbrida explicable de priorización

## Estado
Aceptada para MVP 0.6 como política de ingeniería.

## Contexto
MVP 0.5 ya produce, para el mismo `trace_id` e `ioc_id`, dos señales analíticas distintas:

- Random Forest: `malicious_probability` supervisada;
- Mini-Batch K-Means: `anomaly_signal` basada en distancia al centroide.

El SOC necesita convertir estas señales, junto con severidad Wazuh y contexto temporal/recurrencia, en una prioridad operacional trazable.

## Decisión
Se incorpora `soclab-priority-engine`, que usa `soc.ml.clustered` como disparador y PostgreSQL como punto de rendezvous para recuperar el resultado RF correspondiente al mismo `trace_id`/`ioc_id`.

La política `priority-0.1.0-engineering` calcula:

```text
priority_score =
  100 * (
    0.30 * wazuh_normalized
  + 0.35 * rf_probability
  + 0.20 * mbk_anomaly_signal
  + 0.10 * freshness_signal
  + 0.05 * frequency_signal
  )
```

Donde:

- `wazuh_normalized = clamp(rule_level / 16, 0, 1)`;
- `freshness_signal` es la fracción restante de la ventana `last_seen -> valid_until` para `ACTIVE/WATCH`;
- `frequency_signal = min(observation_count / 5, 1)`;
- LOW: `< 40`; MEDIUM: `>= 40`; HIGH: `>= 60`; CRITICAL: `>= 80`.

Para `WHITELISTED` y `REVOKED`, la política de ingeniería aplica un cap de 20 puntos como control explícito y auditable.

## Razones

1. La decisión puede reconstruirse por componente.
2. Los pesos y umbrales están versionados, no hardcodeados de forma opaca.
3. RF y MBK conservan sus significados originales; `anomaly_signal` no se convierte en probabilidad.
4. PostgreSQL permite sincronizar ramas analíticas asíncronas sin acoplar directamente RF y MBK.
5. Se conserva trazabilidad `event -> trace -> IoC -> RF -> MBK -> priority`.

## Restricción académica
Los pesos, umbrales, caps y niveles de esta versión son **engineering policy** y usan `validation_status=NOT_FOR_RESEARCH_CLAIMS`. No deben presentarse como optimizados, calibrados o científicamente validados hasta la fase experimental posterior.
