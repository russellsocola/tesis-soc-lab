# ADR-0008 — Mini-Batch K-Means como señal no supervisada de ingeniería

## Estado
Aceptada para MVP 0.5.

## Decisión
Se incorpora un servicio independiente `soclab-mbk-clusterer` que consume `soc.ioc.normalized`, reutiliza exactamente el `feature_schema_version=0.4.1`, estandariza el vector con `StandardScaler` y aplica `MiniBatchKMeans`.

La salida no clasifica al IoC como benigno/malicioso. Produce:

- `cluster_id`;
- `distance_to_centroid`;
- `anomaly_signal` normalizada respecto del p95 de distancias del dataset semilla;
- versión del modelo y del feature schema;
- latencia de inferencia.

## Razón
Random Forest y Mini-Batch K-Means aportan señales distintas. RF produce una clasificación supervisada; MBK aporta una medida no supervisada de pertenencia/alejamiento respecto de patrones del espacio de features. Mantenerlas separadas permite fusionarlas posteriormente en el motor de priorización sin confundir probabilidad supervisada con distancia de clustering.

## Restricción académica
El modelo `mbk-0.1.0-engineering-seed`, su Silhouette y su `anomaly_signal` existen solo para validar software. `validation_status=NOT_FOR_RESEARCH_CLAIMS`.

El `anomaly_signal` no es una probabilidad de ataque y no debe citarse como métrica de efectividad del proyecto.
