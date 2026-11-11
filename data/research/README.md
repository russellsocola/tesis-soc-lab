# Research datasets — MVP 0.9

`generated/` contiene resultados reproducibles de la curación ejecutada sobre las fuentes proporcionadas para la tesis.

No se incluyen las fuentes originales dentro del repositorio del MVP. Para regenerar:

```powershell
python soclab.py dataset-curate --excel <registroTotalIps.xlsx> --csv <completo.csv> --output-dir data/research/generated --as-of 2026-11-08
```

`dataset_scientific_ready_v1.csv` se mantiene vacío por política hasta disponer de label verification/provenance suficiente.
