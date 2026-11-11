# tesis-soc-lab — MVP 0.2

**Wazuh alert export to Apache Kafka for the SIEM/SOAR/UEBA thesis sandbox.**

MVP 0.2 is cumulative: it keeps the Wazuh laboratory from MVP 0.1 and adds an internal Kafka event bus plus a project-owned read-only ingest bridge.

## Hotfix 0.2.3

`kafka-python` 3.x removed the legacy `NoBrokersAvailable` exception. MVP 0.2.3 updates the bridge to the supported error hierarchy and strengthens startup health checks so a restart loop is not reported as healthy. Existing Wazuh/Kafka volumes are reused.


## What is proven in this increment

```text
controlled log
    |
    v
Wazuh Agent
    |
    v
Wazuh Manager -> rules / L1 correlation -> Wazuh Dashboard
    |
    v
alerts.json
    |
    v
SOC Lab ingest bridge
    |
    v
Kafka: soc.alerts.raw
```

Kafka remains **after** Wazuh. It is not inserted between Wazuh agents and the manager.

## Versions pinned by this ZIP

- Wazuh Docker: **4.14.9**
- Apache Kafka JVM image: **4.3.2**
- `kafka-python`: **3.0.12**

## If MVP 0.1 is already running

You do **not** need to destroy it.

Extract MVP 0.2 to a new folder and run:

```powershell
python soclab.py doctor
python soclab.py kafka-up
python soclab.py kafka-test
```

`kafka-up` discovers the Docker volume containing the running Wazuh `alerts.json`. `generate` and `kafka-test` also try to reuse the host log directory mounted by the already-running `soclab-agent` project, so the new ZIP can coexist with your existing MVP 0.1 folder.

If automatic reuse of the old agent bind mount is not possible on a particular Docker Desktop installation, bootstrap/start the agent from the new folder once:

```powershell
python soclab.py bootstrap
python soclab.py agent
```

The central Wazuh stack can stay running.

## Fresh installation

For a fresh machine:

```text
python soclab.py doctor
python soclab.py bootstrap
python soclab.py up
python soclab.py agent
python soclab.py generate
python soclab.py kafka-up
python soclab.py kafka-test
```

### Wazuh dashboard

```text
https://localhost
```

Pinned upstream lab defaults:

```text
admin / SecretPassword
```

Use these only inside the isolated sandbox.

## MVP 0.2 commands

### Start Kafka + bridge

```powershell
python soclab.py kafka-up
```

The command:

1. discovers the Wazuh Docker volume that contains `/var/ossec/logs`;
2. creates the runtime Compose environment;
3. starts `apache/kafka:4.3.2` in single-node KRaft mode;
4. builds/starts `soclab-ingest-bridge`;
5. creates `soc.alerts.raw` with 72-hour retention;
6. creates `soc.dlq` with 7-day retention.

### End-to-end acceptance test

```powershell
python soclab.py kafka-test
```

A unique SSH-failure marker is appended to the laboratory log. The CLI waits until the corresponding Wazuh alert is observed in `soc.alerts.raw` and prints:

- `trace_id`;
- original Wazuh `event_id`;
- rule ID and description;
- agent ID/name;
- Kafka topic.

A successful result is the acceptance evidence for MVP 0.2.

### Inspect Kafka records

```powershell
python soclab.py kafka-peek --tail 3
```

### Inspect topics

```powershell
python soclab.py kafka-topics
```

### Inspect bridge logs

```powershell
python soclab.py bridge-logs --tail 100
```

A healthy bridge will produce log lines similar to:

```text
published topic=soc.alerts.raw trace_id=... wazuh_event_id=... rule_id=... level=... agent_id=001
```

### Container status

```powershell
python soclab.py status
```

This now reports three Compose projects:

- `soclab-wazuh`
- `soclab-agent`
- `soclab-platform`

### Stop only the new platform layer

```powershell
python soclab.py kafka-down
```

This preserves Kafka/bridge volumes.

## Bridge behavior

The bridge mounts the Wazuh logs Docker volume **read-only** and follows:

```text
/var/ossec/logs/alerts/alerts.json
```

On its first start it seeks to the current end of the file. This prevents old Wazuh alerts from flooding the new topic. It persists its byte offset in a separate project-owned Docker volume and resumes from that position after restart.

If Wazuh rotates/truncates the alert file, the bridge detects the change and follows the current file.

## Event contract

The Kafka record is not an arbitrary copy. MVP 0.2 introduces a project-owned contract:

```text
docs/contracts/event-envelope-v0.2.schema.json
```

Important fields:

```text
schema_version
trace_id
event_id
source
observed_at
published_at
agent
rule
data
full_log
raw
```

`trace_id` is deterministic for a given Wazuh alert and will become the correlation key for the normalizer, ML, priority and SOAR increments.

For this early laboratory increment the original Wazuh record is preserved in `raw`. In later increments we can separate compact operational records from long-term evidence to reduce message size.

## Retention decisions

| Topic | Retention |
|---|---:|
| `soc.alerts.raw` | 72 hours |
| `soc.dlq` | 7 days |

These are sandbox engineering defaults, not sector-defense requirements or measured thesis results.

## Local tests included

The event-envelope builder can be tested without Docker/Kafka:

```powershell
python soclab.py test-bridge
```

## Thesis evidence

After a successful test complete:

```text
docs/evidence/MVP-0.2-evidence-template.md
```

Save at minimum:

1. Wazuh agent active screenshot;
2. Wazuh event or Threat Hunting result for the unique marker;
3. `python soclab.py status` output;
4. `python soclab.py kafka-topics` output;
5. successful `python soclab.py kafka-test` output;
6. bridge log showing the matching `trace_id`.

## Troubleshooting

### `Could not discover the Wazuh logs Docker volume`

Confirm the central MVP 0.1 Wazuh stack is still running:

```powershell
python soclab.py status
```

The original stack must use Compose project `soclab-wazuh`, which is the default generated by MVP 0.1.

### Kafka does not become healthy

```powershell
python soclab.py kafka-logs kafka --tail 200
```

Also verify port `9092` is not occupied by another broker.

### Bridge is running but no messages arrive

Run:

```powershell
python soclab.py bridge-logs --tail 200
python soclab.py generate
```

Then first confirm the new event appears in Wazuh. The bridge only receives Wazuh **alerts**, not every raw line; Wazuh must decode/match the log and write it to `alerts.json`.

### `kafka-test` generates an event but Wazuh never sees it

If you extracted MVP 0.2 into a separate folder and Docker Desktop does not expose the old bind-mount source path to Python, reattach the agent to the new project folder:

```powershell
python soclab.py bootstrap
python soclab.py agent
```

Then retry.

## What MVP 0.2 intentionally does not contain

- PostgreSQL;
- IoC extraction/normalization;
- Random Forest;
- Mini-Batch K-Means;
- priority score;
- thesis frontend;
- Shuffle SOAR.

Those components are introduced incrementally after this event-distribution path is proven.

## Next increment — MVP 0.3

```text
soc.alerts.raw
      |
      v
normalizer / IoC extractor
      |
      +--> PostgreSQL operational state
      |
      +--> soc.ioc.normalized
```

MVP 0.3 will introduce the first persistent project database, the IoC observation/freshness model, TTL/validity fields and a basic read API for downstream frontend work.

## MVP 0.2.1 hotfix

If you tested MVP 0.2 and saw `soclab-ingest-bridge` in `Restarting (1)`, upgrade to 0.2.1. The original bridge passed the Kafka 2.x configuration name `api_version_auto_timeout_ms` to `kafka-python` 3.x; that option was removed in 3.x and replaced by `bootstrap_timeout_ms`.

If `python soclab.py status` shows Wazuh or the lab agent as `Paused`, unpause those containers before running `kafka-test`; otherwise the synthetic log can be written on the Windows host but the Wazuh agent cannot read/process it.

### Recovery command for paused Wazuh containers

```powershell
python soclab.py resume
python soclab.py status
```

`resume` only unpauses containers belonging to the `soclab-wazuh` and `soclab-agent` Compose projects; it does not recreate containers or delete data.


## MVP 0.2.3 pause-state recovery

Docker Desktop can leave Compose containers in the `Paused` state after a host or Docker Desktop pause. A paused Kafka container cannot be started by `docker compose up`; Docker returns `cannot start a paused container, try unpause instead`.

Version 0.2.2 handles this automatically. `python soclab.py kafka-up` first unpauses any paused `soclab-platform` containers and then rebuilds/reconciles the platform stack. `python soclab.py resume` can also be used explicitly and now covers Wazuh, the laboratory agent, Kafka, and the ingest bridge. No volumes are deleted.

Recommended recovery sequence:

```powershell
python soclab.py status
python soclab.py kafka-up
python soclab.py status
python soclab.py bridge-logs
python soclab.py kafka-test
```
