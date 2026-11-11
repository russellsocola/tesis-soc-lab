# Arquitectura — MVP 0.6

```text
Wazuh -> soc.alerts.raw -> Normalizer -> soc.ioc.normalized
                                  |          |         |
                                  |          |         +--> MBK -> soc.ml.clustered --+
                                  |          +------------> RF  -> soc.ml.scored       |
                                  |                                               PostgreSQL
                                  |                                                   |
                                  +---------------------------------------------------+
                                                                                      |
                                                                           Priority Engine
                                                                                      |
                                                                         priority_score/level
                                                                                      |
                                                                            priority_results
                                                                                      |
                                                                        soc.alerts.prioritized
```

## Sincronización

El Priority Engine consume `soc.ml.clustered` como disparador. Al recibir un resultado MBK, busca en PostgreSQL el resultado RF del mismo `trace_id`, `ioc_id` y `feature_schema_version`. Si RF aún no terminó, espera brevemente antes de reintentar.

PostgreSQL funciona como rendezvous operacional y evita fusionar resultados de eventos o versiones incompatibles.

## Salida explicable

Cada decisión persiste:

- señales de entrada Wazuh/RF/MBK;
- `freshness_signal` y `frequency_signal`;
- pesos de política;
- puntos aportados por cada componente;
- score y nivel final;
- `policy_version`;
- referencias a `rf_result_id` y `cluster_result_id`;
- latencia de cálculo.

La política inicial es de ingeniería y no representa calibración científica.
