const $ = (id) => document.getElementById(id);
let selectedId = null;
let latestItems = [];

const fmt = (n, digits=2) => n === null || n === undefined ? '–' : Number(n).toFixed(digits);
const when = (v) => v ? new Date(v).toLocaleString() : '–';
const esc = (s) => String(s ?? '').replace(/[&<>'"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;',"'":'&#39;','"':'&quot;'}[c]));

async function api(path, opts={}) {
  const r = await fetch(path, {headers:{'Content-Type':'application/json'}, ...opts});
  const data = await r.json().catch(()=>({}));
  if (!r.ok) throw new Error(data.detail || `HTTP ${r.status}`);
  return data;
}

function saveAnalyst(){ localStorage.setItem('soclab.analyst', $('analyst').value.trim() || 'analyst-lab'); }
$('analyst').value = localStorage.getItem('soclab.analyst') || 'analyst-lab';
$('analyst').addEventListener('change', saveAnalyst);

async function loadIngest(){
  const [stats,data] = await Promise.all([
    api('/api/ingest/stats?window_minutes=15'),
    api('/api/ingest/recent?window_minutes=15&limit=80')
  ]);
  $('ingestEvents').textContent=stats.events;
  $('ingestOrigins').textContent=stats.unique_origins;
  $('ingestEndpoints').textContent=stats.endpoints;
  const body=$('ingestBody');
  const items=data.items||[];
  if(!items.length){body.innerHTML='<tr><td colspan="8" class="empty">Sin eventos IPv4 en los últimos 15 minutos.</td></tr>';return;}
  body.innerHTML=items.map(x=>`<tr>
    <td>${when(x.observed_at)}</td>
    <td><b class="ioc-value">${esc(x.normalized_value)}</b>${x.demo_marker?`<small class="subline">${esc(x.demo_marker)}</small>`:''}</td>
    <td><span class="badge status">${esc(x.source_network)}</span></td>
    <td>${esc(x.agent_id||'–')} · ${esc(x.agent_name||'–')}</td>
    <td title="${esc(x.rule_description)}">${esc(x.rule_id)} · L${esc(x.rule_level)}<small class="subline">${esc((x.rule_description||'').slice(0,44))}</small></td>
    <td><span class="badge status">${esc(x.ioc_status)}</span></td>
    <td><code title="${esc(x.trace_id)}">${esc(String(x.trace_id).slice(0,8))}…</code></td>
    <td>${x.priority_level?`<span class="badge ${x.priority_level}">${esc(x.priority_level)}</span>`:'<span class="badge status">procesando</span>'}</td>
  </tr>`).join('');
}

async function loadStats(){
  const s = await api('/api/stats');
  $('criticalCount').textContent=s.critical; $('highCount').textContent=s.high;
  $('mediumCount').textContent=s.medium; $('lowCount').textContent=s.low; $('newCount').textContent=s.new_count;
}

async function loadQueue(){
  const q = new URLSearchParams();
  if ($('priorityFilter').value) q.set('priority',$('priorityFilter').value);
  if ($('statusFilter').value) q.set('status',$('statusFilter').value);
  q.set('limit','100');
  const data = await api('/api/alerts?'+q.toString()); latestItems=data.items;
  const body=$('queueBody');
  if(!latestItems.length){body.innerHTML='<tr><td colspan="8" class="empty">No hay alertas para este filtro.</td></tr>';return;}
  body.innerHTML=latestItems.map(x=>`<tr data-id="${x.result_id}" class="${x.result_id===selectedId?'selected':''}">
    <td><span class="badge ${x.priority_level}">${x.priority_level}</span></td>
    <td><b>${fmt(x.priority_score)}</b></td><td class="ioc-value">${esc(x.normalized_value)}</td>
    <td title="${esc(x.rule_description)}">${esc(x.wazuh_rule_level)} · ${esc((x.rule_description||'').slice(0,28))}</td>
    <td>${fmt(Number(x.rf_probability)*100,1)}%</td><td>${fmt(x.mbk_anomaly_signal,4)}</td>
    <td><span class="badge status">${esc(x.workflow_status)}</span>${x.response_status?`<small style="display:block;margin-top:4px;color:var(--muted)">${esc(x.response_status)}</small>`:''}</td><td>${when(x.prioritized_at)}</td></tr>`).join('');
  body.querySelectorAll('tr[data-id]').forEach(tr=>tr.addEventListener('click',()=>openDetail(tr.dataset.id)));
}

function componentRow(name, points, max){ const pct=Math.min(100, Number(points)/max*100); return `<div class="component"><span>${name}</span><div class="bar"><i style="width:${pct}%"></i></div><b>${fmt(points)}</b></div>`; }

function actionButtons(status){
  const defs={
    VALIDATE:['Validar',''], ESCALATE:['Escalar','warn'], REQUEST_RESPONSE:['Solicitar respuesta','secondary'],
    MARK_FALSE_POSITIVE:['Falso positivo','danger'], REOPEN:['Reabrir','secondary']
  };
  const allowed={
    NEW:['VALIDATE','ESCALATE','MARK_FALSE_POSITIVE'],
    VALIDATED:['ESCALATE','REQUEST_RESPONSE','MARK_FALSE_POSITIVE'],
    ESCALATED:['VALIDATE','MARK_FALSE_POSITIVE'],
    RESPONSE_REQUESTED:['VALIDATE','ESCALATE','MARK_FALSE_POSITIVE'],
    FALSE_POSITIVE:['REOPEN']
  };
  return (allowed[status]||[]).map(a=>`<button class="${defs[a][1]}" data-action="${a}">${defs[a][0]}</button>`).join('');
}

function soarSection(requests, executions, controls){
  if(!requests.length) return `<section class="section"><h3>Respuesta SOAR</h3><p>Sin solicitud de respuesta.</p></section>`;
  return `<section class="section"><h3>Respuesta SOAR</h3>
    <p>ALIASES AUTODECLARADOS · LAB_ONLY_NO_AUTH · NO_REAL_FIREWALL_BLOCKING</p>
    ${requests.map(r=>{
      const e=executions.find(x=>x.request_id===r.request_id);
      const c=controls.find(x=>x.request_id===r.request_id);
      return `<div class="history-item">
        <b>${esc(r.request_status)} · ${esc(r.requested_action)} · ${esc(r.target_value)} · TTL ${esc(r.requested_ttl_seconds)} s</b>
        <small>Solicitud: ${esc(r.request_id)}</small>
        <small>Solicitante: ${esc(r.requested_by_alias)} · ${when(r.requested_at||r.created_at)}</small>
        ${r.request_note?`<small>Nota: ${esc(r.request_note)}</small>`:''}
        ${r.decision?`<small>${esc(r.decision)} · ${esc(r.decided_by_alias)} · ${when(r.decided_at)}</small>
            <small>Nota: ${esc(r.decision_note)}</small>`:''}
        ${e?`<small>Ejecución: ${esc(e.execution_id)} · ${esc(e.execution_status)} · ${esc(r.executor_mode)}</small>`:''}
        ${c?`<small>Control local: ${c.active?'ACTIVE':'INACTIVE'} · vence ${when(c.expires_at)}</small>`:''}
        ${r.last_error?`<small class="error">${esc(r.last_error)}</small>`:''}
        ${r.request_status==='PENDING_APPROVAL'?`<div class="action-buttons">
          <button data-response-id="${esc(r.request_id)}" data-decision="APPROVE_RESPONSE">Aprobar respuesta</button>
          <button class="danger" data-response-id="${esc(r.request_id)}" data-decision="REJECT_RESPONSE">Rechazar respuesta</button>
        </div>`:''}
      </div>`;
    }).join('')}
  </section>`;
}

async function openDetail(id){
  selectedId=id; await loadQueue();
  const d=await api('/api/alerts/'+id); const a=d.alert; const p=a.result_payload||{};
  const pr=p.priority||{}; const signals=p.inputs||{};
  const wazuh=signals.wazuh||{}; const rf=signals.random_forest||{}; const mbk=signals.mini_batch_kmeans||{};
  const comp=pr.component_points||a.component_scores||{};
  const actions=d.actions||[]; const responses=d.response_requests||[]; const executions=d.response_executions||[]; const controls=d.temporary_controls||[];
  $('detailPanel').innerHTML=`<div class="detail-content">
    <div class="detail-top"><div><span class="badge ${esc(a.priority_level)}">${esc(a.priority_level)}</span><div class="ioc-value">${esc(a.normalized_value)}</div><small>${esc(a.ioc_type)} · ${esc(a.trace_id)}</small></div><div class="score">${fmt(a.priority_score)}</div></div>
    <section class="section"><h3>Identificadores de revisión</h3>
      <p>priority_result_id: <code>${esc(a.result_id)}</code></p>
      <p>trace_id: <code>${esc(a.trace_id)}</code></p>
      <p>ioc_id: <code>${esc(a.ioc_id)}</code></p>
    </section>
    <section class="section"><h3>Señales analíticas</h3><div class="signal-grid">
      <div class="signal"><span>Regla Wazuh · nivel</span><b>${esc(wazuh.rule_id??'–')} · ${esc(wazuh.rule_level??a.wazuh_rule_level)}</b></div>
      <div class="signal"><span>Descripción Wazuh</span><b>${esc(wazuh.rule_description??'–')}</b></div>
      <div class="signal"><span>Clase RF · probabilidad del modelo</span><b>${esc(rf.predicted_class??'–')} · ${fmt(rf.malicious_probability??a.rf_probability,6)}</b></div>
      <div class="signal"><span>Modelo RF</span><b>${esc(rf.model_version??'–')}</b></div>
      <div class="signal"><span>Cluster MBK · distancia al centroide</span><b>${esc(mbk.cluster_id??'–')} · ${fmt(mbk.distance_to_centroid,8)}</b></div>
      <div class="signal"><span>Señal de anomalía de ingeniería</span><b>${fmt(mbk.anomaly_signal??a.mbk_anomaly_signal,8)}</b></div>
      <div class="signal"><span>Modelo MBK</span><b>${esc(mbk.model_version??'–')}</b></div>
      <div class="signal"><span>IoC status</span><b>${esc(a.ioc_status)}</b></div>
    </div></section>
    <section class="section"><h3>Explicación del score</h3><div class="components">
      ${componentRow('Wazuh',comp.wazuh||0,30)}${componentRow('Random Forest',comp.random_forest||0,35)}${componentRow('MBK',comp.mini_batch_kmeans||0,20)}${componentRow('Frescura',comp.freshness||0,10)}${componentRow('Frecuencia',comp.frequency||0,5)}
    </div><p style="margin-top:9px;color:var(--muted);font-size:11px">Política: ${esc(a.policy_version)} · cálculo ${fmt(a.calculation_latency_ms,4)} ms</p></section>
    <section class="section action-box"><h3>Human-in-the-Loop · <span class="badge status">${esc(a.workflow_status)}</span></h3>
      <textarea id="actionNote" maxlength="1200" placeholder="Justificación / nota del analista (recomendado)"></textarea>
      <div class="action-buttons">${responses.some(r=>r.request_status==='PENDING_APPROVAL')?'':actionButtons(a.workflow_status)}</div><p id="actionMsg" style="font-size:11px;margin-top:8px;color:var(--muted)">Solicitar respuesta crea TEMP_BLOCK_IP con TTL 300 s y requiere una aprobación separada.</p></section>
    ${soarSection(responses,executions,controls)}
    <section class="section"><h3>Historial de decisiones</h3><div class="history">${actions.length?actions.map(x=>`<div class="history-item"><b>${esc(x.action_type)} · ${esc(x.analyst_alias)}</b><small>${esc(x.status_before)} → ${esc(x.status_after)} · ${when(x.action_at)}</small>${x.note?`<small>${esc(x.note)}</small>`:''}</div>`).join(''):'<p style="color:var(--muted);font-size:12px">Sin acciones registradas.</p>'}</div></section>
  </div>`;
  document.querySelectorAll('[data-decision]').forEach(b=>b.addEventListener('click',()=>submitDecision(id,b.dataset.responseId,b.dataset.decision)));
  document.querySelectorAll('[data-action]').forEach(b=>b.addEventListener('click',()=>submitAction(id,b.dataset.action)));
}

async function submitAction(id, action){
  saveAnalyst(); const msg=$('actionMsg');
  try{
    const payload={action_type:action, analyst_alias:$('analyst').value.trim()||'analyst-lab', note:$('actionNote').value.trim()||null};
    if(action==='REQUEST_RESPONSE'){payload.response_action='TEMP_BLOCK_IP';payload.ttl_seconds=300;}
    const result=await api(`/api/alerts/${id}/actions`,{method:'POST',body:JSON.stringify(payload)});
    msg.className='ok';msg.textContent=result.response_request_id?'Solicitud SOAR registrada; pendiente de aprobación.':'Decisión registrada con trazabilidad.';
    await Promise.all([loadStats(),loadQueue()]); await openDetail(id);
  }catch(e){msg.className='error';msg.textContent=e.message;}
}

async function submitDecision(id, requestId, action){
  const msg=$('actionMsg');
  try{
    const analyst_alias=$('analyst').value.trim();
    const note=$('actionNote').value.trim();
    if(!analyst_alias || !note) throw new Error('Introduce un alias explícito y una nota para decidir.');
    saveAnalyst();
    await api('/api/alerts/'+id+'/response-requests/'+requestId+'/decision',{
      method:'POST',body:JSON.stringify({action_type:action,analyst_alias,note})
    });
    await openDetail(id);
  }catch(e){msg.className='error';msg.textContent=e.message;}
}

async function refresh(){
  try{await Promise.all([loadIngest(),loadStats(),loadQueue()]); if(selectedId) await openDetail(selectedId);}catch(e){$('queueBody').innerHTML=`<tr><td colspan="8" class="empty error">${esc(e.message)}</td></tr>`;}
}
$('refreshBtn').addEventListener('click',refresh); $('priorityFilter').addEventListener('change',refresh); $('statusFilter').addEventListener('change',refresh);
refresh(); setInterval(()=>{if(!document.hidden) loadIngest().catch(()=>{});},3000); setInterval(()=>{if(!document.hidden) Promise.all([loadStats(),loadQueue()]).catch(()=>{});},10000);
