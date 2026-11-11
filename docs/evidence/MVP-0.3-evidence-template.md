# Evidencias MVP 0.3

Fecha: ____ / ____ / 2026

## EV-03-01 — Plataforma

Comando:

```powershell
python soclab.py platform-up
python soclab.py status
```

Evidencia esperada: Kafka healthy, bridge Up, PostgreSQL healthy y normalizer Up.

## EV-03-02 — Tópico normalizado

```powershell
python soclab.py kafka-topics
```

Evidencia esperada: `soc.ioc.normalized` con retención de 7 días.

## EV-03-03 — Persistencia E2E

```powershell
python soclab.py ioc-test
```

Registrar:

- trace_id #1: ____________________
- trace_id #2: ____________________
- wazuh_event_id: ____________________
- ioc_id: ____________________
- normalized_value: 203.0.113.10
- observation_count antes: ______
- observation_count después: ______
- estado: ACTIVE

## EV-03-04 — Base de datos

```powershell
python soclab.py db-peek
```

Capturar `first_seen`, `last_seen`, `valid_until`, `status` y `observation_count`.

## Criterio de cierre

El MVP se considera aprobado cuando dos eventos diferentes con la misma IP generan un solo registro IoC y dos observaciones adicionales, conservando trazabilidad a sus eventos Wazuh.
