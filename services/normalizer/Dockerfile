FROM python:3.13-slim

ARG KAFKA_PYTHON_VERSION=3.0.12
ARG PSYCOPG_VERSION=3.3.6
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app

RUN python -m pip install --no-cache-dir \
    "kafka-python==${KAFKA_PYTHON_VERSION}" \
    "psycopg[binary]==${PSYCOPG_VERSION}"

COPY normalizer.py ioc_utils.py /app/
CMD ["python", "normalizer.py"]
