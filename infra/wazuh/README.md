# Wazuh integration — MVP 0.1

The project deliberately vendors Wazuh at runtime instead of copying the upstream Docker stack into this repository.

Pinned release: `v4.14.9`.

`soclab.py` performs four operations:

1. clones the official Wazuh Docker repository at the pinned tag;
2. generates self-signed indexer certificates when missing;
3. starts the official single-node stack;
4. optionally patches the official Wazuh agent example so it monitors `lab/logs/synthetic.log` and connects to the manager through the Docker host.

Do not edit files under `vendor/wazuh-docker` as project source. If a Wazuh customization becomes part of the thesis prototype, keep the customization under `infra/wazuh/` and apply it through an explicit patch/automation step.
