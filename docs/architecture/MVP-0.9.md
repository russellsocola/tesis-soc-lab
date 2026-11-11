# MVP 0.9 — Instrumentación experimental y dataset research gate

## Objetivo

Convertir el prototipo funcional 0.8 en una plataforma medible sin introducir claims científicos prematuros.

## Flujo instrumentado

```text
observed_at
  -> event persisted
  -> RF scored
  -> MBK clustered
  -> priority calculated       = MTTD_lab endpoint
  -> analyst/HITL action
  -> SOAR dispatch
  -> Shuffle/LAB completion    = MTTR_lab endpoint
```

## Definiciones operativas

- `MTTD_lab`: `prioritized_at - event_observed_at`.
- `MTTR_lab`: `response_completed_at - prioritized_at`.
- `event_to_response_ms`: `response_completed_at - event_observed_at`.
- `analyst_decision_ms`: `REQUEST_RESPONSE.action_at - prioritized_at`.

Estas definiciones son del entorno controlado de la tesis y deben declararse junto a los resultados.

## Dataset gate

Las fuentes históricas se clasifican en:

- candidate: utilizable para exploración de ingeniería;
- quarantine: requiere revalidación;
- conflicts: fuentes discordantes/no resueltas;
- scientific_ready: etiquetas temporalmente verificadas e independientes.

El entrenamiento científico queda bloqueado mientras `scientific_training_allowed=false`.
