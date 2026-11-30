# TV2 · CUS-5 · Orquestación con aprobación humana

LAB_ENGINEERING · LAB_ONLY_NO_AUTH · TEST-NET · NO_REAL_FIREWALL_BLOCKING.

`python soclab.py cus5-demo` verifica la preparación local, sin entrar
al laboratorio. `python soclab.py cus5-demo --live` prepara una alerta
nueva en el pipeline. La variante `--live --reject` termina tras verificar
un rechazo. El incremento se verificó offline. La evidencia live queda
pendiente.

## Antes de habilitar live

1. Aislar CU-07 deteniendo gateway, consumidor SES y procesos bridge
   o experimentos que puedan enviar notificaciones. Mantener la configuración.
   Usar un laboratorio exclusivo para esta corrida. Resolver el backlog
   bloqueante antes de la demo. Mantener Wazuh, agente, bridge de ingestión,
   Kafka, PostgreSQL y analytics activos.
2. Con el SOAR Gateway y Analyst Console anteriores detenidos, respaldar
   PostgreSQL según el procedimiento local. Aplicar primero
   [011](../../infra/platform/postgres/011_soar_dispatch_hardening.sql) y
   después [012](../../infra/platform/postgres/012_soar_human_approval.sql)
   con `psql -v ON_ERROR_STOP=1` en la misma base de 006. Cada archivo abre
   y confirma su propia transacción. En una base que ya tiene 012, omitir
   011. El arranque documentado de plataforma aplica el orden y omite 011
   en ese caso. Verificar por catálogo que existen `response_approvals`,
   `OUTCOME_UNKNOWN` en ejecución y `PENDING_APPROVAL` y `REJECTED` en
   solicitud. Revisar las solicitudes antiguas devueltas a aprobación o
   reconciliación antes de habilitar el worker. Reconstruir ambos servicios
   con el código de esta revisión.
3. Rotar `SOAR_CALLBACK_TOKEN` antes de live. Generar un valor aleatorio
   de al menos 32 caracteres en un gestor local de secretos. Colocarlo
   en la entrada SOAR_CALLBACK_TOKEN de infra/platform/pin.env (archivo local ignorado) con un editor privado, sin imprimirlo, pasarlo
   como argumento de shell ni copiarlo a evidencias o archivos versionados.
   Regenerar infra/platform/.env.runtime desde el pin local mediante el arranque de plataforma, que respeta el orden 011/012. Mantener ambos archivos privados y comprobar la salud del gateway recreado.
   El workflow recibe el token en el argumento privado del webhook y lo
   pasa como header `X-SOC-LAB-Callback-Token`. Evitar historiales, capturas y
   logs que incluyan ese argumento. La migración limpia el campo de auditoría
   histórico de PostgreSQL. Kafka, backups y otras copias pueden conservarlo.
   El preflight verifica que el token configurado no sea el valor de desarrollo.
   El operador confirma que la rotación ocurrió.
4. Revisar en Shuffle que el webhook apunte al workflow local de laboratorio,
   que el worker pueda alcanzar el callback y que el flujo se limite a una
   acción simulada. Configurar el callback autenticado con `request_id`,
   `status`, el ID real de ejecución de Shuffle en `external_execution_id`
   y `result.lab_only=true`. El export histórico puede necesitar este campo
   adicional. Verificar URL, instancia y ruta en la red de laboratorio sin
   disparar el webhook durante el preflight. El comando comprueba que backend
   y Orborus estén activos y que el gateway tenga el modo y URL configurados.
   La revisión del workflow y de la conectividad del laboratorio es operativa.

## Backlog y despachos históricos

El preflight bloquea con cualquier solicitud previa PENDING_APPROVAL,
APPROVED_PENDING_DISPATCH, DISPATCHING u OUTCOME_UNKNOWN. Un
APPROVED_PENDING_DISPATCH sin aprobación registrada también bloquea
por inconsistencia. OUTCOME_UNKNOWN requiere reconciliación.

Además, el preflight exige claimable_existing = 0: cuenta las solicitudes
APPROVED_PENDING_DISPATCH con decisión APPROVE_RESPONSE y sin ejecución.
DISPATCHED, SUCCEEDED, FAILED, EXPIRED y REJECTED son históricos no bloqueantes.

Un DISPATCHED con ID externo y ejecución persistida sin resultado terminal
documenta un despacho histórico registrado con desenlace final sin confirmar.
El preflight informa historical_dispatched_unresolved y emite un WARNING.
Conserva el estado original. Un callback tardío autenticado puede reconciliar
el resultado. La demo selecciona su propia evidencia por marcador, IP,
corte temporal e IDs de alerta, caso y solicitud. La observación no acredita
un desenlace histórico ni una garantía exactly-once.

## Corrida autorizada

Con `--live`, confirmar `LAB AISLADO` tras el preflight. La demo selecciona
el evento TEST-NET nuevo por marcador, IP, agente y corte temporal. El
solicitante valida la alerta HIGH o CRITICAL en Analyst Console con alias
autodeclarado y nota. A continuación solicita manualmente TEMP_BLOCK_IP,
con TTL 30–3600 s, usando el mismo alias y una nueva nota.

Mientras figura PENDING_APPROVAL, esperar a que el comando valide la
ventana de observación sin despacho, ejecución, control ni registro Kafka
de la solicitud. Tras el aviso, el aprobador usa otro alias autodeclarado,
escribe nota y aprueba. Es una separación funcional de laboratorio sin
autenticación institucional ni N2 autenticado. En `--reject`, usar
Rechazar respuesta y verificar ausencia de efectos durante otra ventana.

En el caso nominal, revisar en la UI de Shuffle una sola ejecución con
los IDs mostrados y el callback exitoso. Confirmar `VERIFICADO` si
también se observaron los clics manuales. La CLI solo escribe el evento
sintético y usa lecturas para evidencias. Puede observar el salto de
PENDING_APPROVAL a un estado posterior si el worker es rápido. Usa la
decisión persistida y la transacción de CUS-5B como evidencia de la
autorización y no afirma haber visto cada estado transitorio.

Guardar únicamente identificadores y resultados saneados en la ficha.
Registrar el TTL como dato del contrato. Shuffle ejecuta un workflow real
de laboratorio asociado a TEMP_BLOCK_IP, sin acreditar un bloqueo real
ni una reversión externa. La demo no ejecuta replay del callback y
verifica unicidad dentro de su ventana; las pruebas offline cubren replay.

## Resultados parciales

Kafka es best effort. Si falta cualquiera de los eventos solicitados o
el resultado SQL, la evidencia es parcial. Un `2xx` sin callback puede
dejar DISPATCHED. OUTCOME_UNKNOWN requiere reconciliación y no produce
PASS nominal. No hay garantía exactly-once de extremo a extremo. No se
mide MTTR ni se usan datos institucionales.
