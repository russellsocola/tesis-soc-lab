# ADR-0005 — PostgreSQL 17.11 para el estado operacional

**Estado:** Aceptado para MVP 0.3  
**Fecha:** 2026-11-05

Se fija `postgres:17.11` para el sandbox. Aunque PostgreSQL 18.x es la rama estable más reciente, el prototipo prioriza una rama madura y soportada para reducir cambios innecesarios durante PI1. PostgreSQL conserva exclusivamente el estado operacional propio del prototipo; la telemetría histórica continúa en Wazuh Indexer y Kafka mantiene transporte/retención temporal.
