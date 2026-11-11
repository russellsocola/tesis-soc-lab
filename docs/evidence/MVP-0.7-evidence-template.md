# Plantilla de evidencia — MVP 0.7

## 1. Tests locales

```powershell
python soclab.py test-console
```

Capturar `Ran 7 tests ... OK`.

## 2. Estado de plataforma

```powershell
python soclab.py platform-up
python soclab.py status
```

Capturar `soclab-analyst-console` healthy y `http://localhost:8080`.

## 3. Smoke E2E HITL

```powershell
python soclab.py console-test
```

Registrar:

- `priority_result_id`
- `trace_id`
- IoC
- prioridad
- `action_id`
- `analyst_alias`
- transición de estado
- `workflow_version`
- `soar_executed=false`

## 4. Interacción manual

Abrir:

```powershell
python soclab.py console-open
```

Capturar:

1. cola priorizada;
2. detalle con Wazuh/RF/MBK;
3. descomposición del score;
4. nota y acción manual;
5. historial de acciones.

## 5. Persistencia

```powershell
python soclab.py analyst-actions --limit 20
```

Verificar que la acción manual aparezca en PostgreSQL.

## Interpretación

La prueba demuestra funcionalidad de UI/API y trazabilidad HITL. No demuestra autenticación institucional, reducción de MTTR ni eficacia operacional final.
