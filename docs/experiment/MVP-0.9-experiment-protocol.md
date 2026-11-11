# Protocolo experimental MVP 0.9

## Fase A — validación de instrumentación

1. `python soclab.py platform-up`
2. Confirmar `soar-health`.
3. Ejecutar `experiment-run --events 5`.
4. Verificar que todas las trazas tengan `prioritized_at` y, para escenario SOAR, `completed_at`.
5. Exportar CSV y archivar `run_id`, configuración, versiones de modelo/política y modo SOAR.

## Fase B — rendimiento técnico

Ejecutar corridas independientes con N >= 30 por escenario para describir distribución. Reportar mediana y p95; p99 solo cuando N permita una interpretación razonable. Conservar fallos/timeouts en el denominador.

## Fase C — Human-in-the-Loop real

No utilizar `experiment-run` automático para inferir tiempo humano. Para ello, el analista debe operar manualmente la consola y las acciones `analyst_actions.action_at` se comparan contra `prioritized_at`.

## Fase D — modelo científico

No iniciar hasta que `dataset_scientific_ready_v1.csv` contenga etiquetas revalidadas. Definir split antes de entrenamiento, evitar duplicados/entidades relacionadas entre train-test y reportar Accuracy, Macro-F1, FPR, FNR y matriz de confusión para RF; Silhouette y estabilidad para MBK.
