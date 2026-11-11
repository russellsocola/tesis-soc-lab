# tesis-soc-lab — MVP 0.3.1

> **0.3.1 hotfix:** corrige la persistencia del primer mensaje en el normalizador (`parse_ts`). No elimines volúmenes ni topics. Ejecuta `python soclab.py platform-up` para reconstruir el normalizer y luego `python soclab.py ioc-test`.


**Normalización y persistencia trazable de IoCs sobre el sandbox Wazuh + Kafka.**

MVP 0.3 es acumulativo sobre MVP 0.2.3. Conserva Wazuh, el agente, Kafka y el bridge ya validados, y agrega:

- PostgreSQL como estado operacional del prototipo;
- un servicio `normalizer` consumidor de `soc.alerts.raw`;
- extracción inicial de IPv4, dominios y URLs;
- normalización/deduplicación determinista de IoCs;
- historial de observaciones por evento/traza;
- tópico `soc.ioc.normalized`;
- vigencia local (`first_seen`, `last_seen`, `valid_until`, `status`);
- prueba E2E `ioc-test` que demuestra **1 IoC + 2 observaciones** para la misma IP.

## Arquitectura alcanzada

```text
controlled log
    |
    v
Wazuh Agent -> Wazuh Manager -> rules/L1 correlation
                                   |
                                   v
                              alerts.json
                                   |
                                   v
                            ingest bridge
                                   |
                                   v
                         Kafka: soc.alerts.raw
                                   |
                                   v
                              normalizer
                              /        \
                             v          v
                       PostgreSQL   Kafka: soc.ioc.normalized
```

## Baseline preservada

MVP 0.2.3 quedó validado localmente el **2026-11-04** con una prueba E2E exitosa:

```text
Wazuh event_id: 1793844921.14640
rule: 5710 / sshd: Attempt to login using a non-existent user
agent: 001 / wazuh-agent-ce8bab3a0cd1
topic: soc.alerts.raw
```

Ver `docs/evidence/MVP-0.2-validated-2026-11-04.md`.

## Versiones fijadas

- Wazuh Docker: **4.14.9**
- Apache Kafka: **4.3.2**
- `kafka-python`: **3.0.12**
- PostgreSQL: **17.11**
- Psycopg: **3.3.6**

PostgreSQL se expone solo en loopback para el laboratorio: `127.0.0.1:5433`.

## Si MVP 0.2.3 ya está ejecutándose

No borres Wazuh, Kafka, el agente, topics ni volúmenes.

Extrae este ZIP en una carpeta nueva y ejecuta:

```powershell
python soclab.py status
python soclab.py platform-up
python soclab.py status
python soclab.py normalizer-logs
python soclab.py ioc-test
```

`platform-up` reutiliza el proyecto Docker `soclab-platform`, preserva el volumen Kafka existente y agrega PostgreSQL + normalizer mediante el perfil Compose `data`.

## Instalación desde cero

```powershell
python soclab.py doctor
python soclab.py bootstrap
python soclab.py up
python soclab.py agent
python soclab.py generate
python soclab.py platform-up
python soclab.py ioc-test
```

## Comandos de MVP 0.3

### Levantar el stack acumulativo

```powershell
python soclab.py platform-up
```

El comando:

1. descubre el volumen de alertas de Wazuh;
2. recupera contenedores pausados de Docker Desktop;
3. mantiene/levanta Kafka + ingest bridge;
4. crea/levanta PostgreSQL;
5. inicializa el esquema SQL la primera vez que se crea `postgres_data`;
6. crea/levanta el normalizador;
7. garantiza los topics:
   - `soc.alerts.raw` — 72 h;
   - `soc.ioc.normalized` — 7 días;
   - `soc.dlq` — 7 días;
8. comprueba estabilidad de bridge y normalizer.

### Prueba E2E de IoC

```powershell
python soclab.py ioc-test
```

La prueba usa la dirección reservada de documentación `203.0.113.10` y genera **dos eventos Wazuh distintos**. El criterio de aceptación es:

```text
IoC rows for 203.0.113.10: 1
Observations added: 2
[OK] End-to-end IoC persistence verified.
```

Esto demuestra que múltiples apariciones del mismo indicador no generan duplicados de la entidad IoC, pero sí preservan observaciones independientes y trazables.

### Ver IoCs recientes

```powershell
python soclab.py db-peek
```

Muestra:

```text
type | value | status | first_seen | last_seen | valid_until | observations
```

### Contadores de persistencia

```powershell
python soclab.py db-counts
```

### Logs del normalizador

```powershell
python soclab.py normalizer-logs --tail 150
```

### Logs PostgreSQL

```powershell
python soclab.py postgres-logs --tail 150
```

### Ver tópico normalizado

```powershell
python soclab.py kafka-peek --topic soc.ioc.normalized --tail 5
```

### Aplicar expiración manualmente

```powershell
python soclab.py ioc-expire
```

El normalizador también revisa la expiración periódicamente.

## Modelo de persistencia

### `soc_events`

Conserva la evidencia operacional mínima del evento Wazuh procesado y su `trace_id`.

### `iocs`

Una fila por `(ioc_type, normalized_value)`:

- `ioc_id` — UUIDv5 determinista;
- `fingerprint` — SHA-256 de `tipo:valor_normalizado`;
- `first_seen`;
- `last_seen`;
- `valid_from`;
- `valid_until`;
- `confidence` — `NULL` en MVP 0.3;
- `status` — `ACTIVE`, `WATCH`, `EXPIRED`, `REVOKED`, `WHITELISTED`.

### `ioc_observations`

Una fila por `(ioc_id, trace_id)`, manteniendo la procedencia exacta del evento.

## Semántica importante

`ACTIVE` **no significa que el indicador esté confirmado como malicioso**. En MVP 0.3 solo significa que el indicador fue observado recientemente dentro del sandbox y todavía no venció su vigencia local.

Asimismo, `confidence` queda `NULL`: el normalizador no inventa reputación ni probabilidad de amenaza. Esa señal será añadida después por enriquecimiento/ML.

## Vigencia / TTL

El sandbox utiliza inicialmente:

```text
IOC_TTL_HOURS=24
```

Una nueva observación del mismo IoC actualiza `last_seen` y extiende `valid_until`. Al superar `valid_until`, el IoC puede pasar a `EXPIRED`, pero **sus observaciones históricas permanecen almacenadas**.

El TTL de 24 h es una decisión de ingeniería del laboratorio para demostrar el ciclo de vida. No representa una política institucional ni una regla universal de reputación de IPs.

## Contrato Kafka normalizado

Ver:

```text
docs/contracts/ioc-normalized-v0.3.schema.json
docs/contracts/ioc-normalized-v0.3.example.json
```

Campos principales:

```text
message_id
trace_id
wazuh_event_id
observed_at
ioc.ioc_id
ioc.type
ioc.normalized_value
ioc.fingerprint
ioc.first_seen
ioc.last_seen
ioc.valid_until
ioc.status
ioc.observation_count
provenance
```

`message_id`, `ioc_id` y `observation_id` se generan de forma determinista para facilitar reintentos e idempotencia.

## Pruebas locales sin Docker

```powershell
python soclab.py test-bridge
python soclab.py test-normalizer
```

## Evidencias para la tesis

Completa:

```text
docs/evidence/MVP-0.3-evidence-template.md
```

Guarda al menos:

1. `python soclab.py status`;
2. `python soclab.py kafka-topics`;
3. `python soclab.py normalizer-logs`;
4. `python soclab.py ioc-test` exitoso;
5. `python soclab.py db-peek`;
6. opcionalmente el mensaje de `soc.ioc.normalized`.

## Troubleshooting

### PostgreSQL no queda healthy

```powershell
python soclab.py postgres-logs --tail 200
```

Si el puerto 5433 está ocupado, cambia `POSTGRES_HOST_PORT` en `infra/platform/pin.env` **antes de la primera ejecución**.

### Normalizer entra en restart loop

```powershell
python soclab.py normalizer-logs --tail 200
python soclab.py status
```

Confirma que Kafka y PostgreSQL estén `healthy`.

### `ioc-test` encuentra el evento en Kafka pero no en PostgreSQL

```powershell
python soclab.py normalizer-logs --tail 200
python soclab.py kafka-peek --topic soc.alerts.raw --tail 5
```

### Quiero detener todo sin borrar datos

```powershell
python soclab.py down
```

No uses `reset --yes` salvo que realmente quieras eliminar los volúmenes propios del laboratorio.

## Siguiente incremento — MVP 0.4

Una vez validado MVP 0.3, `soc.ioc.normalized` será la entrada estable del servicio analítico supervisado:

```text
soc.ioc.normalized
       |
       v
feature pipeline
       |
       v
Random Forest
       |
       +--> class / probability / model_version / latency
       |
       v
soc.ml.scored
```
