# Third-party components

Este ZIP contiene código/configuración propia del proyecto y referencias a componentes de terceros.

- Wazuh Docker se obtiene del repositorio oficial de Wazuh en la versión fijada por `infra/wazuh/pin.env`.
- Apache Kafka utiliza la imagen oficial `apache/kafka` fijada en `infra/platform/pin.env`.
- PostgreSQL utiliza la imagen oficial `postgres` fijada en `infra/platform/pin.env`.
- El ingest bridge y normalizer usan `kafka-python` en la versión fijada.
- El normalizer y el scorer usan Psycopg 3 (`psycopg[binary]`) en la versión fijada.
- Los servicios Random Forest y Mini-Batch K-Means utilizan scikit-learn en la versión fijada en `infra/platform/pin.env`; MBK también utiliza `StandardScaler` de scikit-learn.

Revisar licencias/avisos upstream antes de redistribuir fuera del sandbox académico.
