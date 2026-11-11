FROM python:3.13-slim
WORKDIR /app
ARG KAFKA_PYTHON_VERSION=3.0.12
ARG PSYCOPG_VERSION=3.3.6
ARG FASTAPI_VERSION=0.162.0
ARG UVICORN_VERSION=0.54.0
RUN python -m pip install --no-cache-dir \
    "kafka-python==${KAFKA_PYTHON_VERSION}" \
    "psycopg[binary]==${PSYCOPG_VERSION}" \
    "fastapi==${FASTAPI_VERSION}" \
    "uvicorn==${UVICORN_VERSION}"
COPY app.py soar_policy.py /app/
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8091"]
