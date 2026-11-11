# ADR-0010 — Separar Human-in-the-Loop de la ejecución SOAR

## Estado
Aceptado para MVP 0.7.

## Contexto

La plataforma ya produce prioridades explicables. Antes de automatizar contención es necesario mostrar el contexto al analista y preservar su decisión. Conectar directamente el Priority Engine a una acción disruptiva mezclaría clasificación, decisión operacional y ejecución.

## Decisión

MVP 0.7 incorpora una consola/API local que:

1. lee `priority_results` de PostgreSQL;
2. presenta señales Wazuh/RF/MBK y componentes de prioridad;
3. registra acciones `VALIDATE`, `MARK_FALSE_POSITIVE`, `ESCALATE`, `REQUEST_RESPONSE` y `REOPEN`;
4. persiste transición, alias, nota, timestamp y `workflow_version`;
5. no ejecuta SOAR (`soar_executed=false`).

La consola se publica solo en localhost y se etiqueta `LAB_ONLY_NO_AUTH`.

## Consecuencias

- Se mantiene una frontera clara entre recomendación algorítmica y decisión humana.
- La auditoría puede reconstruir quién/qué alias tomó una decisión dentro del laboratorio.
- `REQUEST_RESPONSE` queda listo para ser consumido por la capa SOAR de MVP 0.8.
- La identidad no es fuerte todavía; no se debe presentar el alias como autenticación institucional.
