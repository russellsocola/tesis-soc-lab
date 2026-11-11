# tesis-soc-lab — MVP 0.1

**Infrastructure baseline for the SIEM/SOAR/UEBA thesis sandbox.**

This first cumulative increment establishes a reproducible Wazuh laboratory. It is intentionally narrow: prove that telemetry can reach an official Wazuh single-node deployment before adding Kafka, persistence, ML, SOAR and the analyst frontend.

## What this ZIP delivers

- reproducible pin to **Wazuh 4.14.9**;
- official single-node Wazuh stack fetched from upstream;
- self-signed certificate generation using the official stack;
- optional official Wazuh agent patched only at bootstrap time for the lab;
- controlled synthetic SSH-failure log source;
- cross-platform Python CLI (`soclab.py`);
- architecture, ADR, roadmap and thesis-evidence template.

No institutional data is included or required.

## Why vendor Wazuh at runtime?

The official Wazuh Docker repository contains the authoritative Compose/configuration files and changes over time. Copying that whole tree into every incremental ZIP would be wasteful and harder to audit. Instead, `soclab.py bootstrap` checks out exactly the version in `infra/wazuh/pin.env`.

## Requirements

The official Wazuh single-node Docker deployment currently requires at least **4 CPU cores, 8 GB RAM and 50 GB disk**, plus Docker, Docker Compose and Git. For the complete future thesis stack (Wazuh + Kafka + database + services + Shuffle), plan for more memory than this baseline.

Also configure the Linux Docker host with:

```bash
sudo sysctl -w vm.max_map_count=262144
```

On Docker Desktop/Windows this setting applies to the WSL2/Linux Docker host. If `wazuh.indexer` exits early, verify this value first.

## Quick start

Run from the extracted project root.

### 1) Diagnose the machine

```bash
python soclab.py doctor
```

Do not continue if Docker/Git/Compose are reported as `FAIL`.

### 2) Fetch the pinned Wazuh stack

```bash
python soclab.py bootstrap
```

Expected checkout: `v4.14.9`.

### 3) Start Wazuh central components

```bash
python soclab.py up
```

This generates self-signed certificates on first execution and then starts the official single-node stack.

Open:

```text
https://localhost
```

The upstream laboratory defaults for this pinned stack are:

```text
user: admin
password: SecretPassword
```

These credentials are acceptable only for this isolated local sandbox. Do not expose the dashboard to a shared/untrusted network with defaults.

### 4) Start the laboratory agent

```bash
python soclab.py agent
```

The command applies a **local, traceable patch** to the fetched official agent example:

- manager endpoint -> `host.docker.internal`;
- Linux host-gateway alias for portability;
- read-only lab concept: monitor `/var/log/soc-lab/synthetic.log` (the host folder is mounted into the agent container).

Then open **Agent management > Summary** in Wazuh and confirm the agent becomes active.

### 5) Generate a controlled event

```bash
python soclab.py generate
```

The generated line uses the documentation-only IP `203.0.113.10` and mimics an SSH authentication failure. In Wazuh, search for:

```text
203.0.113.10
```

or:

```text
invalid user soclab
```

If it is not visible immediately, inspect agent/manager status and give the pipeline a short moment to process the new line.

### 6) Capture thesis evidence

Use:

```text
docs/evidence/MVP-0.1-evidence-template.md
```

The goal is not merely to make containers run; it is to preserve evidence that the construction step is reproducible.

## Useful commands

```bash
python soclab.py status
python soclab.py logs
python soclab.py down
```

`down` preserves Docker volumes.

A destructive reset requires explicit confirmation:

```bash
python soclab.py reset --yes
```

## Expected MVP 0.1 result

```text
synthetic.log
      |
      v
Wazuh Agent
      |
      v
Wazuh Manager -> Wazuh Indexer -> Wazuh Dashboard
```

Acceptance is reached when the dashboard is available, the agent is active, and the generated event can be located.

## Next increment — MVP 0.2

The next cumulative ZIP will keep this baseline and add:

```text
Wazuh alert
    |
    v
Integration Bridge
    |
    v
Kafka: soc.alerts.raw
```

It will define the first event-envelope contract, Kafka topics, retention for the sandbox, DLQ behavior, and an end-to-end trace ID so the same alert can be proven in Wazuh and Kafka.

See `docs/ROADMAP.md` for the full sequence.

## Troubleshooting

### Wazuh indexer repeatedly exits

Check `vm.max_map_count` on the Linux Docker host and ensure it is at least `262144`.

### Port 443/1514/1515/55000/9200 is already used

Stop the conflicting service or an older Wazuh stack. `python soclab.py doctor` reports the common TCP conflicts.

### Dashboard is initially not ready

The indexer can take time to initialize. Check:

```bash
python soclab.py status
python soclab.py logs
```

### Agent does not register

1. verify the central stack is healthy;
2. verify host ports 1514 and 1515 are reachable;
3. run `python soclab.py status`;
4. inspect the agent logs with Docker Compose from `vendor/wazuh-docker/wazuh-agent` if needed.

## Design rule for future increments

Do **not** place Kafka or the thesis API gateway in front of Wazuh agent ingestion. Wazuh remains the L1 SIEM/correlation boundary. Kafka will be added **after** Wazuh correlation to decouple the project-owned analytical pipeline.
