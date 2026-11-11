FROM python:3.13-slim
ARG KAFKA_PYTHON_VERSION=3.0.12
ARG PSYCOPG_VERSION=3.3.6
WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN python -m pip install --no-cache-dir \
    "kafka-python==${KAFKA_PYTHON_VERSION}" \
    "psycopg[binary]==${PSYCOPG_VERSION}"
COPY priority_math.py engine.py policy.json /app/
CMD ["python", "/app/engine.py"]
