FROM python:3.13-slim
WORKDIR /app
ARG FASTAPI_VERSION=0.162.0
ARG UVICORN_VERSION=0.54.0
ARG PSYCOPG_VERSION=3.3.6
RUN python -m pip install --no-cache-dir \
    "fastapi==${FASTAPI_VERSION}" \
    "uvicorn==${UVICORN_VERSION}" \
    "psycopg[binary]==${PSYCOPG_VERSION}"
COPY app.py workflow.py /app/
COPY static /app/static
EXPOSE 8080
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8080", "--no-access-log"]
