# MVP 0.9.1 — TV2 / CUS-1 Demo Hardening

MVP 0.9.1 no introduce un nuevo componente analítico. Empaqueta la funcionalidad existente para una demostración verificable del CUS-1.

## Nuevas capacidades
- `demo-burst`: ráfaga controlada de varios orígenes TEST-NET contra el log SSH de laboratorio.
- `cus1-demo`: verificación automatizada Wazuh → normalizador → PostgreSQL.
- `cus1-watch`: seguimiento de una ráfaga ya emitida.
- `trace-show`: inspección de trazabilidad de una traza.
- Monitor CUS-1 en la consola web con actualización cada 3 s.

## Alcance de seguridad
No se generan conexiones SSH reales. Los eventos se escriben en el archivo sintético monitorizado por el agente Wazuh y todas las direcciones son rangos de documentación.
