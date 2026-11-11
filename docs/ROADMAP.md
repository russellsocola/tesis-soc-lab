# Incremental construction roadmap

| Increment | Construction target | Observable evidence |
|---|---|---|
| **0.1** | Wazuh single-node + lab agent + synthetic event | Agent active; event visible |
| **0.2** | Wazuh integration bridge -> Kafka | Same alert ID observable at Wazuh and Kafka |
| **0.3** | Normalization + IoC extraction + PostgreSQL | Event -> IoC trace persisted |
| **0.4** | Random Forest scoring service | IoC -> class/probability/model version |
| **0.5** | Mini-Batch K-Means signal | IoC -> cluster/distance/model version |
| **0.6** | Priority fusion engine | Reproducible LOW/MEDIUM/HIGH/CRITICAL alert |
| **0.7** | Analyst frontend / Human-in-the-Loop | Validate/discard/escalate with audit trail |
| **0.8** | Shuffle SOAR integration | Approved simulated action and result recorded |
| **0.9** | Experimental instrumentation | MTTD/MTTR/latency timestamps and reports |

Each ZIP is cumulative, but third-party vendor trees remain fetched/pinned rather than duplicated.
