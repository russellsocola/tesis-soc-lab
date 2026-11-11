# MVP 0.1 — Infrastructure baseline

## Goal

Establish the first executable slice of the waterfall construction phase: a local Wazuh single-node environment plus a laboratory agent capable of forwarding a controlled synthetic security event.

## Scope

```text
Synthetic log
    |
    v
Wazuh Agent
    |
    | 1514/1515
    v
Wazuh Manager ---> Wazuh Indexer ---> Wazuh Dashboard
```

This increment intentionally excludes Kafka, PostgreSQL, ML, Shuffle and the analyst frontend. Those components enter in later increments so that failures can be isolated and the evidence of each construction step remains reproducible.

## Responsibilities

- **Wazuh Manager:** receives agent telemetry and evaluates decoders/rules.
- **Wazuh Indexer:** persists/indexes Wazuh security data.
- **Wazuh Dashboard:** visualization and analyst inspection for this first increment.
- **Wazuh Agent (lab):** monitors a mounted synthetic log file.
- **Synthetic event generator:** appends a controlled SSH authentication failure line to the monitored file.

## Acceptance criteria

1. `soclab.py doctor` reports Docker, Compose and Git available.
2. `soclab.py bootstrap` checks out the pinned Wazuh tag.
3. `soclab.py up` starts manager, indexer and dashboard.
4. `soclab.py agent` starts the lab agent and it appears as active in Wazuh.
5. `soclab.py generate` writes an identifiable synthetic event.
6. The event can be found in Wazuh using the source IP `203.0.113.10` or text `invalid user soclab`.
7. Screenshots/logs are captured using the evidence template.

## Non-goals

- No real defense-sector network or institutional data.
- No active response against real hosts.
- No Kafka or custom event bridge yet.
- No performance claims or MTTD/MTTR results yet.
