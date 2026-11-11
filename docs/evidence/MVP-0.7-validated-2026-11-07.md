# MVP 0.7 — validación local (2026-11-07)

La ejecución local confirmó:

- 7/7 tests del workflow HITL;
- Analyst Console healthy en `127.0.0.1:8080`;
- recuperación de una alerta priorizada por API;
- persistencia de `VALIDATE` con `NEW -> VALIDATED` y `soar_executed=false`;
- decisión manual `ESCALATE` con `NEW -> ESCALATED`;
- UI mostrando Wazuh, RF, MBK, explicación de score e historial.

El alias del analista permanece como identidad de laboratorio (`LAB_ONLY_NO_AUTH`).
