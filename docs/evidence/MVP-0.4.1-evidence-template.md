# MVP 0.4.1 — plantilla de evidencia

Objetivo: demostrar que el feature schema corregido conserva el scoring E2E y elimina ambigüedades de IPv4/dominio.

## EV-041-01 — Pruebas locales

```powershell
python soclab.py test-ml
```

Debe mostrar **7/7 OK** y cubrir explícitamente:

- TEST-NET-3 no es RFC1918;
- `203.0.113.0/24` se marca como documentación;
- `domain_label_count=0` para IPv4;
- `192.168.0.0/16` se marca RFC1918;
- loopback y multicast se distinguen;
- dominio y URL conservan labels válidos.

Registrar además:

```powershell
python soclab.py feature-check
```

La salida debe mostrar los valores semánticos esperados antes de probar Docker.

## EV-041-02 — Metadatos

```powershell
python soclab.py model-info
```

Esperado:

- `model_version = rf-0.1.1-engineering-seed`
- `feature_schema_version = 0.4.1`
- `validation_status = NOT_FOR_RESEARCH_CLAIMS`

## EV-041-03 — E2E

```powershell
python soclab.py ml-test
```

Criterio de cierre:

```text
[OK] End-to-end Random Forest scoring verified.
```

## EV-041-04 — Semántica del payload

```powershell
python soclab.py kafka-peek --topic soc.ml.scored --tail 3
```

Para una IP de TEST-NET como `203.0.113.x`, verificar:

```text
ipv4_is_rfc1918 = 0
ipv4_is_global = 0
ipv4_is_documentation = 1
domain_label_count = 0
```

> Las predicciones y métricas del engineering seed continúan excluidas de los resultados científicos de la tesis.
