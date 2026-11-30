# CUS-5A — Despacho y reconciliación SOAR

Alcance LAB_ENGINEERING, LAB_ONLY_NO_AUTH y NO_REAL_FIREWALL_BLOCKING.
La única acción es TEMP_BLOCK_IP para IPv4, con TTL de 30 a 3600 s.
LAB_SIMULATOR registra y expira un control local. El webhook orquesta
el flujo de laboratorio sin modificar un firewall.

PostgreSQL activa el gateway mediante el reclamo de solicitudes aprobadas.
El gateway intenta publicar soc.actions.requested, envía el webhook a
Shuffle y persiste el callback antes de publicar soc.actions.results.
Kafka cumple una función de auditoría. CU-07 permanece fuera del flujo.

La migración aditiva 011 amplía los estados de las tablas de 006 y elimina
el campo privado callback de los payloads de solicitud históricos. Aplicar
con el gateway anterior detenido. El arranque de plataforma aplica 011
antes de iniciar el gateway nuevo. La migración también aísla las
solicitudes Shuffle ya intentadas que el worker anterior devolvió a cola.

Cada solicitud Shuffle nueva tiene una ejecución lógica. El reclamo
bloquea la fila de la solicitud con FOR UPDATE SKIP LOCKED, comprueba que
no exista una ejecución y confirma DISPATCHING en ambas tablas antes
del HTTP. Un 2xx cambia el despacho a DISPATCHED y un rechazo HTTP explícito
puede finalizar en FAILED. Un timeout o un resultado ambiguo pasa a
OUTCOME_UNKNOWN. La recuperación pone en ese mismo estado los despachos
externos interrumpidos después de dos minutos, incluso si la caída ocurrió
antes del HTTP. El sistema desconoce si Shuffle recibió la solicitud y
no la reenvía. Solo el simulador local puede volver a cola.

El callback bloquea la solicitud y finaliza la ejecución existente desde
DISPATCHING, DISPATCHED u OUTCOME_UNKNOWN. Un callback temprano conserva
el estado terminal al regresar el HTTP. Un callback idéntico se confirma
sin reescritura ni republicación. Un resultado terminal incompatible
devuelve 409. Los despachos históricos sin ejecución o con varias
ejecuciones requieren reconciliación manual. Correlacionar en Shuffle por
request_id y conservar la evidencia de la resolución.

La auditoría conserva los IDs de solicitud, ejecución, caso, prioridad,
traza, IoC y acción aprobatoria, además del destino, acción, TTL y
timestamps. El token se añade al payload privado del webhook. Los logs
omiten cuerpos HTTP, URLs y texto de excepciones. El callback filtra
credenciales y ecos del token antes de persistir o publicar. La limpieza
SQL no elimina eventos Kafka históricos, backups o copias anteriores.
Rotar el token de entornos que usaron el flujo anterior antes de volver
a ejecutar Shuffle.

La falta de callback después de un 2xx mantiene DISPATCHED. No hay plazo
automático de cierre. Kafka es best effort y una repetición del callback
no recupera una publicación fallida. La exclusión cubre el despacho
automático por request_id. Una autorización humana distinta puede crear
otra solicitud. No hay garantía exactly-once de extremo a extremo.
El TTL del callback no acredita una reversión externa.
