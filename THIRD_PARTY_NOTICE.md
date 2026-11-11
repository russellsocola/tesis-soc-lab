# Third-party components

Este ZIP contiene código/configuración propia del proyecto y referencias a componentes de terceros.

- Wazuh Docker: versión fijada en `infra/wazuh/pin.env`.
- Apache Kafka: imagen oficial fijada en `infra/platform/pin.env`.
- PostgreSQL: imagen oficial fijada en `infra/platform/pin.env`.
- `kafka-python` y Psycopg 3: versiones fijadas para servicios backend.
- scikit-learn: RF y Mini-Batch K-Means.
- FastAPI y Uvicorn: API/servidor ASGI de la consola MVP 0.7.

Revisar licencias/avisos upstream antes de redistribuir fuera del sandbox académico.
