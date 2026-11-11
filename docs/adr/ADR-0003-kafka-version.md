# ADR-0003 — Kafka 4.3.2 for the MVP 0.2 sandbox

**Status:** Accepted  
**Date:** 2026-11-02

Apache Kafka 4.3.2 is pinned for MVP 0.2. It is a supported bug-fix release available at the time of construction. The official JVM Docker image is used; the native image is intentionally avoided for this thesis sandbox.

The pin is an implementation choice and can be upgraded through a later ADR after regression testing.
