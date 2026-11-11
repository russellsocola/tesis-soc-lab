# Git History Reconstruction — Academic Integrity Note

## Purpose

This document explains how the Git history of the `tesis-soc-lab` repository was constructed.

The platform evolved through multiple local MVP iterations (0.1 through 0.9.1-hotfix1) before any formal version control was established. This Git repository was initialized **after** all those iterations were complete, and the history was **reconstructed** from the real, preserved snapshots of each MVP.

## Methodology

For each MVP version that had a preserved, authentic snapshot:

1. The snapshot folder was verified against its `VERSION` and `CHANGELOG.md`.
2. The snapshot's files were synchronized into the working tree (preserving `.git`).
3. Security overlays were applied (see below).
4. The staged content was audited for secrets.
5. A commit was created with a Conventional Commit message.
6. An annotated tag was created.

Snapshots that did not exist were **not** fabricated. No intermediate versions were invented.

## Critical Disclaimers

- **Commit dates are reconstruction dates, NOT original development dates.** The `author` and `commit` dates of every commit in this repository represent the date the Git history was reconstructed, not the date the code was originally written or validated.
- **Original validation dates are preserved elsewhere.** The original dates of MVP validation are recorded in `CHANGELOG.md`, evidence documents under `docs/evidence/`, and the annotated tag messages.
- **Commits are NOT temporal evidence.** These reconstructed commits must not be interpreted as evidence of when each line of code was originally written. They represent a formal version-control baseline built from preserved artifacts.
- **The correct formulation is:** "Git history reconstructed from preserved and validated MVP snapshots."

## Security Overlays

The following security hygiene was applied uniformly across all reconstructed commits. These are the only deliberate deviations from the authentic snapshot contents:

| Overlay file | Purpose |
|---|---|
| `.gitignore` | Enforces exclusion of runtime secrets (`infra/platform/pin.env`), runtime env files, Python caches, IDE files, research datasets (`/data/research/generated/*.csv`), and audit workbooks (`/docs/experiment/*.xlsx`). |
| `.gitattributes` | Sets `* text=auto` for consistent line-ending handling. |
| `docs/HISTORY_RECONSTRUCTION.md` | This document. |
| `infra/platform/pin.env.example` | Sanitized template with placeholders for all runtime secrets. Introduced after `mvp-0.1.0` and maintained from that point forward. |

No functional code was modified during the reconstruction. No behavioral changes were introduced.

## Reconstructed History

The table below records the source snapshot for each commit and tag:

| # | Commit | Tag | Source snapshot | Notes |
|---|---|---|---|---|
| 1 | `chore(repo): initialize secure reconstructed project history` | — | (hygiene only) | .gitignore, .gitattributes, this document |
| 2 | `feat(wazuh): bootstrap Wazuh lab and synthetic SSH event source` | `mvp-0.1.0` | `IdeaProject/tesis-soc-lab-mvp-0.1` | Wazuh 4.14.9 baseline |
| 3 | `chore(security): add safe platform runtime configuration template` | — | (security hygiene) | `infra/platform/pin.env.example` with placeholders only |
| 4 | `feat(ingest): add Wazuh to Kafka event ingestion pipeline` | `mvp-0.2.0` | `Downloads/tesis-soc-lab-mvp-0.2` | Kafka KRaft, ingest bridge, trace_id |
| 5 | `fix(kafka): harden kafka-python 3.x bootstrap compatibility` | `mvp-0.2.1` | `Downloads/tesis-soc-lab-mvp-0.2.1` | kafka-python 3.x hotfix |
| 6 | `fix(runtime): recover paused Docker Desktop platform services` | `mvp-0.2.2` | `Downloads/tesis-soc-lab-mvp-0.2.2` | Docker Desktop recovery |
| 7 | `fix(ingest): stabilize Kafka bridge startup on kafka-python 3.x` | `mvp-0.2.3` | `Downloads/tesis-soc-lab-mvp-0.2.3` | Bridge startup stabilization |
| 8 | `feat(ioc): add IoC normalization lifecycle and PostgreSQL persistence` | `mvp-0.3.0` | `Downloads/tesis-soc-lab-mvp-0.3` | PostgreSQL, normalizer, IoC lifecycle |
| 9 | `fix(ioc): repair timestamp parsing and first-message persistence` | `mvp-0.3.1` | `Downloads/tesis-soc-lab-mvp-0.3.1` | Normalizer persistence hotfix |
| 10 | `feat(ml): add Random Forest engineering scorer` | `mvp-0.4.0` | `Downloads/tesis-soc-lab-mvp-0.4` | RF scorer, NOT_FOR_RESEARCH_CLAIMS |
| 11 | `fix(ml): harden feature semantics and shared feature schema` | `mvp-0.4.1` | `Downloads/tesis-soc-lab-mvp-0.4.1` | Feature semantics hardening |
| 12 | `feat(cluster): add Mini-Batch K-Means anomaly clustering` | `mvp-0.5.0` | `Downloads/tesis-soc-lab-mvp-0.5` | MBK clustering, NOT_FOR_RESEARCH_CLAIMS |
| 13 | `feat(priority): add explainable hybrid priority engine` | `mvp-0.6.0` | `Downloads/tesis-soc-lab-mvp-0.6` | Explainable priority engine |
| 14 | `feat(hitl): add SOC analyst console and auditable HITL workflow` | `mvp-0.7.0` | `Downloads/tesis-soc-lab-mvp-0.7` | Analyst Console, HITL workflow |
| 15 | `feat(soar): add human-approved SOAR gateway and Shuffle adapter` | `mvp-0.8.0` | `Downloads/tesis-soc-lab-mvp-0.8` | SOAR Gateway, Shuffle adapter (LAB only) |
| 16 | `feat(research): add experimental timing and dataset quality gate` | `mvp-0.9.0` | `Downloads/tesis-soc-lab-mvp-0.9` | Experimental instrumentation, dataset gate |
| 17 | `feat(tv2): add live CUS-1 monitoring and traceable demo workflow` | `mvp-0.9.1` | `Downloads/tesis-soc-lab-mvp-0.9.1` | CUS-1 monitoring, TV2 runbook |
| 18 | `fix(tv2): harden CUS-1 demo timing and marker validation` | `mvp-0.9.1-hotfix1` | `Downloads/tesis-soc-lab-mvp-0.9.1-hotfix1` | CUS-1 demo timing hardening |

## VERSION file note for 0.9.1-hotfix1

The `VERSION` file in the `mvp-0.9.1-hotfix1` tag contains the value `0.9.1` (not `0.9.1-hotfix1`). This is intentional and matches the authentic snapshot. The hotfix state is represented by the annotated tag `mvp-0.9.1-hotfix1`, not by the `VERSION` file. The hotfix is documented in `CHANGELOG.md` under the `MVP 0.9.1-hotfix1` entry.

## Shuffle stabilization note

No separate snapshot exists for the Shuffle stabilization work (OpenSearch heap adjustment to 1 GB, switch from Docker Swarm to normal Docker workers, `BASE_URL` reachability fix, `ORBORUS_CONTAINER_NAME`, low concurrency, callback workflow correction). These changes were incorporated into the `mvp-0.9.0` snapshot and are documented there. No intermediate version was fabricated.

## Future work

After this reconstruction baseline, all new development follows normal Git workflow:

- Create feature branches (`feat/...`, `fix/...`).
- Make small, atomic, tested commits.
- Never commit secrets, datasets, or unrelated changes together.
- Follow Conventional Commits.

This reconstruction is a one-time event. It must not be repeated.
