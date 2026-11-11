# ADR-0004 — Separar el IoC de sus observaciones

**Estado:** Aceptado para MVP 0.3  
**Fecha:** 2026-11-05

## Decisión

El prototipo almacenará una entidad `iocs` única por `(tipo, valor normalizado)` y una entidad `ioc_observations` por cada evento/traza donde el IoC sea observado.

`ACTIVE` significa **vigente en el flujo del laboratorio**, no “confirmado malicioso”. En MVP 0.3 `confidence` permanece `NULL`; será alimentado posteriormente por enriquecimiento, modelos o una fuente CTI verificable.

## Motivo

Una dirección IP, dominio o URL puede aparecer en múltiples eventos. Duplicar la entidad IoC impediría calcular `first_seen`, `last_seen`, frecuencia y vigencia de forma coherente. Conservar observaciones separadas permite trazabilidad hasta el `trace_id` y el evento Wazuh original.

## Vigencia

MVP 0.3 utiliza un TTL de laboratorio de 24 horas desde la última observación. Es un parámetro de ingeniería para demostrar el ciclo de vida y **no** una política institucional ni una afirmación sobre reputación real. Una nueva observación amplía `valid_until`. El historial de observaciones no se elimina cuando el IoC expira.
