# ADR-0012 — Medición experimental y compuerta de calidad del dataset

## Decisión

1. Reutilizar timestamps persistidos por los componentes en vez de instrumentar relojes paralelos.
2. Definir explícitamente `MTTD_lab` y `MTTR_lab` para el escenario controlado.
3. Calcular p50/p95/p99 por corrida identificada mediante `experiment_runs`.
4. No considerar el batch automatizado como estudio de tiempo humano.
5. Curar datasets históricos de forma conservadora y bloquear entrenamiento científico cuando no exista verificación temporal/provenance suficiente.
6. No usar `abuse_confidence_score` como feature en un experimento cuya etiqueta dependa de esa misma reputación.

## Consecuencia

MVP 0.9 puede producir evidencia de rendimiento técnico reproducible sin confundirla con validación del modelo o desempeño de analistas humanos.
