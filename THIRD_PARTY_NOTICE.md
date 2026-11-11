# Third-party components

Este ZIP contiene código/configuración propia del proyecto y referencias a componentes de terceros.

- Wazuh Docker: versión fijada en `infra/wazuh/pin.env`.
- Apache Kafka: imagen oficial fijada en `infra/platform/pin.env`.
- PostgreSQL: imagen oficial fijada en `infra/platform/pin.env`.
- `kafka-python` y Psycopg 3: versiones fijadas para servicios backend.
- scikit-learn: RF y Mini-Batch K-Means.
- FastAPI y Uvicorn: API/servidor ASGI de la consola MVP 0.7.

Revisar licencias/avisos upstream antes de redistribuir fuera del sandbox académico.

## Shuffle SOAR (optional MVP 0.8 integration)

MVP 0.8 references official Shuffle container images for an optional, separately started laboratory stack. Shuffle source code is not copied into this project. The integration uses a generic HTTP Webhook contract and callback. Review Shuffle's upstream license and deployment documentation before redistribution or non-laboratory use.

Pinned lab reference: Shuffle `2.2.1`; OpenSearch `3.2.0` for the optional Shuffle datastore.
