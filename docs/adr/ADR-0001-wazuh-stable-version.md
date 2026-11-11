# ADR-0001 — Pin the sandbox to Wazuh 4.14.9

**Status:** Accepted  
**Date:** 2026-11-01

## Context

The thesis sandbox needs a reproducible SIEM baseline. A release-candidate branch would introduce avoidable instability while the prototype architecture is still being assembled.

## Decision

Use the official Wazuh Docker single-node deployment pinned to `v4.14.9`. Do not track `main`, `latest`, or a Wazuh 5 release candidate.

## Consequences

- Reproducible laboratory setup.
- Upgrade decisions become explicit ADR/change-control items.
- Wazuh is treated as an infrastructure dependency; project-specific logic remains outside the vendor tree.
