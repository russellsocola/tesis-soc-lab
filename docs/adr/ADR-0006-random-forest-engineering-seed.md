# ADR-0006 — Modelo Random Forest semilla para validar el pipeline

## Estado
Aceptado para MVP 0.4.

## Decisión

Se utiliza `RandomForestClassifier` con scikit-learn 1.9.1 y un modelo determinista (`random_state=42`) construido desde datos sintéticos durante el build del contenedor.

## Razón

MVP 0.4 necesita validar integración, contrato, versionado, persistencia y latencia antes de incorporar el dataset científico definitivo. Entrenar prematuramente con un corpus incompleto confundiría una prueba de software con la evaluación de la investigación.

## Restricción

El modelo se registra con:

`validation_status = NOT_FOR_RESEARCH_CLAIMS`

Sus métricas sobre datos sintéticos no pueden utilizarse para demostrar Accuracy, F1, FPR/FNR ni superioridad del aporte académico.

## Evolución

La fase experimental reemplazará el modelo semilla por un artefacto entrenado a partir del dataset definido y documentará partición, balanceo, features, hiperparámetros, métricas y versionado.
