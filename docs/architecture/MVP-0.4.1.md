# MVP 0.4.1 — Feature semantics hardening

## Objetivo

Congelar una representación de ingeniería semánticamente explícita antes de compartirla entre Random Forest y Mini-Batch K-Means.

## Cambio de contrato

`feature_schema_version = 0.4.1`

El mensaje `soc.ml.scored` también declara `schema_version = 0.4.1`.

## IPv4

La categorización deja de depender del nombre ambiguo `is_private` y registra propiedades explícitas. TEST-NET se detecta mediante las tres redes reservadas para documentación; RFC1918 se detecta únicamente mediante 10/8, 172.16/12 y 192.168/16.

## Domain labels

`domain_label_count` solo se calcula para dominios y para el hostname de una URL. Una IPv4/IPv6 produce 0.

## Compatibilidad histórica

No se actualizan filas históricas de `ml_results`. Cada resultado conserva `model_version` y `feature_schema_version`, permitiendo comparar artefactos sin sobrescribir evidencia previa.
