# MVP 0.4 — Feature pipeline + Random Forest

## Objetivo

Extender la cadena validada hasta producir y persistir una señal supervisada reproducible para cada IoC normalizado.

```text
Wazuh
  -> ingest bridge
  -> soc.alerts.raw
  -> normalizer
  -> PostgreSQL (IoC)
  -> soc.ioc.normalized
  -> feature extractor
  -> Random Forest
  -> PostgreSQL (ml_results)
  -> soc.ml.scored
```

## Frontera del incremento

El MVP 0.4 valida la integración de software del clasificador, no su efectividad científica. El modelo incluido se entrena durante el build usando un dataset sintético determinista y está marcado como `NOT_FOR_RESEARCH_CLAIMS`.

## Feature schema 0.4.0

El vector combina características léxicas/técnicas del IoC con contexto operacional mínimo ya disponible en el envelope:

- tipo de IoC (one-hot),
- longitud y entropía,
- proporciones alfanuméricas,
- signos y estructura,
- estadísticos de IPv4,
- profundidad/path/query para URL,
- nivel de regla Wazuh,
- número de observaciones.

La elección inicial permite validar serialización, versionado, persistencia e inferencia. El feature set científico definitivo deberá justificarse y congelarse antes de la evaluación experimental.

## Trazabilidad

`ml_results` conserva:

- `trace_id`,
- `ioc_id`,
- `model_version`,
- `feature_schema_version`,
- clase predicha,
- probabilidad,
- vector de características,
- latencia de inferencia,
- payload completo del resultado.

El topic `soc.ml.scored` permite que el siguiente incremento (Mini-Batch K-Means / fusión de señales) consuma resultados sin acoplarse al proceso interno de Random Forest.
