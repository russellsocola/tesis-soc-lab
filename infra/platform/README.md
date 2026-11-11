# Platform stack — MVP 0.2

This stack adds an internal Kafka event bus and a project-owned Wazuh alert exporter.

The exporter does **not** sit in front of Wazuh ingestion. It reads the already-correlated Wazuh alert stream (`/var/ossec/logs/alerts/alerts.json`) through the named Docker volume used by the pinned Wazuh stack and publishes a normalized envelope to Kafka.

Runtime discovery is handled by `python soclab.py kafka-up`; do not hand-edit `WAZUH_LOGS_VOLUME` unless discovery fails.

Topics created by the CLI:

- `soc.alerts.raw` — 72-hour sandbox retention.
- `soc.dlq` — 7-day retention for records that could not be transformed/published.
