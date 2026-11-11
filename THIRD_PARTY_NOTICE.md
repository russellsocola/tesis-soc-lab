# Third-party components

This ZIP contains only project-owned source/configuration and references to third-party components.

- Wazuh Docker is fetched from the official Wazuh repository at the version pinned in `infra/wazuh/pin.env`.
- Apache Kafka uses the official `apache/kafka` JVM Docker image pinned in `infra/platform/pin.env`.
- The ingest bridge installs the Apache-2.0 `kafka-python` client at the pinned version in `infra/platform/pin.env`.

Review the corresponding upstream licenses/notices before redistribution outside the academic sandbox.
