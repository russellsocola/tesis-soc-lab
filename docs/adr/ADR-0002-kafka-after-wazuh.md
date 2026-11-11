# ADR-0002 — Kafka is placed after the Wazuh correlation boundary

**Status:** Accepted for sandbox MVP 0.2  
**Date:** 2026-11-02

## Context

The project needs asynchronous distribution of correlated security alerts to future normalizer, ML, prioritization and SOAR components. Wazuh is already responsible for agent ingestion and L1 event correlation.

## Decision

Kafka will not proxy Wazuh agent traffic. A project-owned read-only bridge consumes Wazuh's generated `alerts.json` and publishes an event envelope to Kafka.

## Consequences

Positive:

- Wazuh keeps operating if Kafka is unavailable.
- No custom Wazuh manager script/configuration is required for this MVP.
- The integration can be reset independently from Wazuh.
- Downstream services gain a stable project-owned contract.

Trade-off:

- This is an asynchronous exporter, so it introduces a small additional delivery delay that must be measured later.
- The bridge must handle alert-file rotation and offset persistence.
