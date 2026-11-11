# Validation record — MVP 0.1

**Date:** 2026-11-02  
**Environment:** local sandbox / Docker Desktop

The team reported successful execution of the MVP 0.1 baseline with the following evidence:

- Wazuh Dashboard reachable through `https://localhost`.
- Agent ID `001` shown as **active**.
- Agent version: **Wazuh v4.14.9**.
- Agent IP shown by Wazuh: `172.30.0.2`.
- Agent operating system shown by Wazuh: Amazon Linux 2023.
- `python soclab.py generate` appended the controlled event:

```text
Nov 02 11:41:15 soclab sshd[4242]: Failed password for invalid user soclab from 203.0.113.10 port 4242 ssh2
```

This record is laboratory construction evidence only. It is not an operational measurement from a sector-defense institution.
