FROM python:3.13-slim

ARG KAFKA_PYTHON_VERSION=3.0.12
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN python -m pip install --no-cache-dir "kafka-python==${KAFKA_PYTHON_VERSION}"

COPY envelope.py bridge.py /app/
CMD ["python", "bridge.py"]
