# Evidencia — MVP 0.6

## Objetivo
Demostrar que el mismo evento/IoC enlaza Wazuh + Random Forest + Mini-Batch K-Means + contexto y produce una prioridad explicable y versionada.

## Evidencia a conservar

1. `python soclab.py test-priority` — 7/7 OK.
2. `python soclab.py platform-up` — Priority Engine running y migración `004_priority_schema.sql` aplicada.
3. `python soclab.py priority-policy-info` — `priority-0.1.0-engineering`, pesos, umbrales y `NOT_FOR_RESEARCH_CLAIMS`.
4. `python soclab.py priority-test` — `[OK] Hybrid priority calculation verified.`
5. Confirmar que `component_points_sum` coincide con `priority_score`.
6. Confirmar mismo `trace_id`/`ioc_id` para Wazuh, RF, MBK y prioridad.
7. `python soclab.py priority-peek`.
8. `python soclab.py kafka-peek --topic soc.alerts.prioritized --tail 3`.

## No afirmar todavía

- No presentar los pesos 30/35/20/10/5 como óptimos.
- No presentar 40/60/80 como umbrales calibrados.
- No interpretar `priority_score` como probabilidad de ataque.
- No usar una ejecución individual como evidencia de reducción MTTD/MTTR.
