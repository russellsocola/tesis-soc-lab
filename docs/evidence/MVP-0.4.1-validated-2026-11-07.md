# MVP 0.4.1 — validación local 2026-11-07

Validado en el entorno local del equipo.

## Evidencia resumida

- `test-ml`: 7/7 pruebas OK.
- `feature-check` confirmó:
  - TEST-NET-3: `ipv4_is_rfc1918=0`, `ipv4_is_documentation=1`, `domain_label_count=0`.
  - RFC1918: `ipv4_is_rfc1918=1`, `ipv4_is_documentation=0`.
- Random Forest: `rf-0.1.1-engineering-seed`.
- Feature schema: `0.4.1`.
- `ml-test`: `[OK] End-to-end Random Forest scoring verified`.
- Resultado observado: IoC `203.0.113.109`, probabilidad de ingeniería `0.784273`, latencia individual `35.3902 ms`.
- `validation_status=NOT_FOR_RESEARCH_CLAIMS`.

La probabilidad y latencia anteriores son evidencia de integración de software, no resultados finales de validación científica.
