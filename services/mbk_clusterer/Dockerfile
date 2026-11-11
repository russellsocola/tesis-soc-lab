FROM python:3.13-slim

ARG KAFKA_PYTHON_VERSION=3.0.12
ARG PSYCOPG_VERSION=3.3.6
ARG SCIKIT_LEARN_VERSION=1.9.1

WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN python -m pip install --no-cache-dir \
    "kafka-python==${KAFKA_PYTHON_VERSION}" \
    "psycopg[binary]==${PSYCOPG_VERSION}" \
    "scikit-learn==${SCIKIT_LEARN_VERSION}"

COPY feature_extractor.py cluster_math.py train_seed_model.py clusterer.py /app/
RUN python /app/train_seed_model.py --output-dir /app/model

CMD ["python", "-u", "/app/clusterer.py"]
