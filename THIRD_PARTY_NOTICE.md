# Third-party components

Este ZIP contiene código/configuración propia del proyecto y referencias a componentes de terceros.

- Wazuh Docker se obtiene del repositorio oficial de Wazuh en la versión fijada por `infra/wazuh/pin.env`.
- Apache Kafka utiliza la imagen oficial `apache/kafka` fijada en `infra/platform/pin.env`.
- PostgreSQL utiliza la imagen oficial `postgres` fijada en `infra/platform/pin.env`.
- El ingest bridge, normalizer y Priority Engine usan `kafka-python` en la versión fijada.
- El normalizer, RF, MBK y Priority Engine usan Psycopg 3 (`psycopg[binary]`) en la versión fijada.
- Los servicios Random Forest y Mini-Batch K-Means utilizan scikit-learn en la versión fijada; MBK también utiliza `StandardScaler`.

El Priority Engine no incorpora una nueva librería de ML: aplica una política propia, explícita y versionada sobre señales ya persistidas.

Revisar licencias/avisos upstream antes de redistribuir fuera del sandbox académico.
