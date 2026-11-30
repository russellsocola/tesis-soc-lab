# CUS-5B — Aprobación humana de respuestas

Alcance LAB_ENGINEERING, LAB_ONLY_NO_AUTH, TEST-NET para la demo y
NO_REAL_FIREWALL_BLOCKING. Los aliases de solicitante y aprobador son
autodeclarados. Los roles son funcionales y carecen de identidad
institucional o RBAC. CU-07 queda fuera del flujo.

Antes, REQUEST_RESPONSE habilitaba el despacho. Ahora solo se permite
desde un caso VALIDATED y crea PENDING_APPROVAL. El caso pasa a
RESPONSE_REQUESTED. La solicitud conserva el vínculo con analyst_actions,
la alerta y el caso, además de destino IPv4, acción TEMP_BLOCK_IP y TTL
de 30–3600 s. Alias, nota si se aportó y timestamp del solicitante se
leen mediante ese vínculo.

El operador selecciona la solicitud en Analyst Console, introduce su
alias y una nota, y pulsa Aprobar respuesta o Rechazar respuesta. El
endpoint de decisión está acotado por priority_result_id y request_id.
APPROVE_RESPONSE exige un alias distinto al del solicitante y cambia la
solicitud a APPROVED_PENDING_DISPATCH. REJECT_RESPONSE la deja en REJECTED.
El caso y la solicitud conservan estados independientes. El caso puede
volver a revisarse tras la decisión. La solicitud rechazada se mantiene
terminal. Decisiones repetidas o incompatibles devuelven 409.

La migración aditiva 012 crea response_approvals. Cada solicitud admite
una decisión final, con ID, alias, nota y timestamp PostgreSQL. La fila
se inserta y el estado se actualiza en la misma transacción. Una futura
solicitud tiene otro request_id y conserva el historial anterior. La
migración también pone en PENDING_APPROVAL las solicitudes antiguas
sin decisión que seguían en cola y nunca se intentaron. Una solicitud
antigua ya intentada requiere reconciliación.

El gateway exige APPROVED_PENDING_DISPATCH y una decisión APPROVE_RESPONSE
persistida. CUS-5A sigue reservando la ejecución antes del HTTP y evitando
reenvíos automáticos ante un resultado incierto. Kafka conserva su función
de auditoría best effort. Los eventos incorporan el ID y alias de la
decisión y distinguen los timestamps de solicitud y aprobación.

Aplicar 011 y luego 012 con los servicios anteriores detenidos. El arranque
omite 011 cuando 012 ya existe para preservar la restricción de estados
ampliada. La futura cus5-demo deberá esperar las tres interacciones humanas
posibles sin publicar decisiones. El smoke técnico soar-test sigue creando
una solicitud de prueba, pero espera aprobación manual. Los experimentos
que lo invocan dejan de ser corridas desatendidas.
