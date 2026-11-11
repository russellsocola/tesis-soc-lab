# Evidence — MVP 0.1

**Version:** 0.1.0  
**Operator:**  
**Date/time:**  
**Host OS:**  
**Docker version:**  
**Wazuh pin:** v4.14.9

## E01 — Environment validation

Command:

```bash
python soclab.py doctor
```

Attach terminal capture and record any warnings.

## E02 — Wazuh containers running

Command:

```bash
python soclab.py status
```

Attach output showing manager, indexer and dashboard.

## E03 — Dashboard available

Attach screenshot of the local Wazuh dashboard after authentication.

## E04 — Laboratory agent active

Attach screenshot from **Agent management > Summary** showing the sandbox agent active.

## E05 — Synthetic event generated

Command:

```bash
python soclab.py generate
```

Record the generated line and timestamp.

## E06 — Synthetic event detected

In Wazuh search for either:

- `203.0.113.10`
- `invalid user soclab`

Attach the alert/event screenshot and, if available, export the JSON evidence.

## Result

- [ ] PASS — all acceptance criteria met
- [ ] PARTIAL — infrastructure works but event/agent needs adjustment
- [ ] FAIL — stack could not be reproduced

## Deviations / corrective actions

Document configuration changes here instead of editing vendor files without traceability.
