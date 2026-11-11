# tesis-soc-lab — MVP 0.4.1

**Feature semantics hardening sobre el pipeline Random Forest ya validado.**

MVP 0.4.1 es acumulativo sobre MVP 0.4. Conserva Wazuh, el agente, Kafka, PostgreSQL, el bridge, el normalizer y el scorer; únicamente corrige la semántica del vector de features antes de incorporar Mini-Batch K-Means.

> El modelo sigue siendo un **engineering seed**. Su `validation_status` es `NOT_FOR_RESEARCH_CLAIMS`; sus métricas sintéticas no son resultados de tesis.

## Qué cambia

- `feature_schema_version`: **0.4.1**.
- `model_version`: **rf-0.1.1-engineering-seed**.
- `domain_label_count` solo aplica a `domain` y al hostname de `url`.
- Se elimina `ipv4_is_private`.
- Se agregan propiedades explícitas de IPv4:
  - `ipv4_is_rfc1918`;
  - `ipv4_is_global`;
  - `ipv4_is_documentation`;
  - `ipv4_is_loopback`;
  - `ipv4_is_multicast`.
- Vector: **28 features**.
- Consumer group RF: `soclab-rf-v0.4.1`.

## Por qué

La ejecución validada de MVP 0.4 mostró que `203.0.113.222` producía `domain_label_count=4` y `ipv4_is_private=1`. El primer valor confundía octetos con labels DNS; el segundo heredaba la semántica amplia de `ipaddress.is_private`, que no equivale estrictamente a RFC1918.

MVP 0.4.1 elimina esas ambigüedades antes de reutilizar el vector en Random Forest y Mini-Batch K-Means.

## Arquitectura

```text
Wazuh -> soc.alerts.raw -> Normalizer -> soc.ioc.normalized
                                      -> PostgreSQL

soc.ioc.normalized -> Feature Extractor 0.4.1 -> Random Forest rf-0.1.1
                                                -> PostgreSQL ml_results
                                                -> soc.ml.scored
```

## Versiones fijadas

- Wazuh Docker: **4.14.9**
- Apache Kafka: **4.3.2**
- `kafka-python`: **3.0.12**
- PostgreSQL: **17.11**
- Psycopg: **3.3.6**
- scikit-learn: **1.9.1**

## Uso sobre tu stack 0.4 existente

No borres contenedores, topics ni volúmenes. Extrae el ZIP y ejecuta:

```powershell
python soclab.py test-ml
python soclab.py feature-check
python soclab.py platform-up
python soclab.py status
python soclab.py model-info
python soclab.py ml-test
python soclab.py ml-peek
python soclab.py kafka-peek --topic soc.ml.scored --tail 3
```

`platform-up` reutiliza PostgreSQL y Kafka existentes. El nuevo modelo queda registrado como otra versión; los resultados 0.4.0 no se eliminan.

## Criterios de aceptación

### Pruebas locales

```powershell
python soclab.py test-ml
```

Debe terminar con **7 tests OK**.

También puedes imprimir la semántica corregida sin Docker:

```powershell
python soclab.py feature-check
```

### Metadatos

```powershell
python soclab.py model-info
```

Debe mostrar:

```text
model_version = rf-0.1.1-engineering-seed
feature_schema_version = 0.4.1
validation_status = NOT_FOR_RESEARCH_CLAIMS
```

### Prueba E2E

```powershell
python soclab.py ml-test
```

Criterio:

```text
[OK] End-to-end Random Forest scoring verified.
```

### Semántica esperada para TEST-NET-3

En el payload de una IP `203.0.113.x`:

```text
ipv4_is_rfc1918      = 0
ipv4_is_global       = 0
ipv4_is_documentation= 1
ipv4_is_loopback     = 0
ipv4_is_multicast    = 0
domain_label_count   = 0
```

Para `192.168.x.x`:

```text
ipv4_is_rfc1918      = 1
ipv4_is_documentation= 0
domain_label_count   = 0
```

## Feature schema 0.4.1

El vector contiene 28 características:

```text
type_ipv4
type_ipv6
type_domain
type_url
length
entropy
digit_ratio
alpha_ratio
special_ratio
dot_count
hyphen_count
slash_count
question_count
colon_count
percent_count
unique_char_ratio
ipv4_octet_mean
ipv4_octet_std
ipv4_is_rfc1918
ipv4_is_global
ipv4_is_documentation
ipv4_is_loopback
ipv4_is_multicast
domain_label_count
url_path_depth
url_query_param_count
rule_level
observation_count
```

Las características que no corresponden al tipo de IoC se expresan como 0. Esto facilita interpretación y permite que RF y el futuro MBK consuman el mismo contrato base.

## Dataset semilla

El dataset de ingeniería continúa siendo sintético y determinista. Para evitar que las nuevas categorías de dirección funcionen como un proxy trivial de etiqueta, los ejemplos IPv4 de ambas clases mezclan rangos RFC1918 y TEST-NET.

Esto **no convierte el dataset en evidencia científica**. Solo evita una asociación artificial innecesaria durante pruebas de integración.

## Evidencia

- Validación del MVP anterior: `docs/evidence/MVP-0.4-validated-2026-11-06.md`.
- Plantilla de esta versión: `docs/evidence/MVP-0.4.1-evidence-template.md`.
- Decisión arquitectónica: `docs/adr/ADR-0007-feature-semantics-hardening.md`.

## Siguiente incremento

MVP 0.5 incorporará Mini-Batch K-Means consumiendo **el mismo feature schema 0.4.1**, con artefacto versionado, cluster, distancia al centroide y señal normalizada complementaria al Random Forest.
