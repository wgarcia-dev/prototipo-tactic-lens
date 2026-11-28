import {useState} from 'react'
import {Link} from 'react-router-dom'
import {api,mutate} from '../auth/client'
import {useAuth} from '../auth/context'
import {useMonitorQuery} from '../monitoring/Realtime'
import {dateTime} from './evaluationModel'

const domains=['incidentes'] as const
const levels=['informational','low','medium','high','critical']
type Detection={detection_id:string;rule_id:string;title:string;severity:string;timestamp:string;kind:string;
  session_ids:string[];modalities:string[];mitre:string[];id_alerta:string|null;
  evidence:{id_evento:string;eventid:string;timestamp:string;original_sha256:string}[]}
type Result={items:Detection[];hay_mas:boolean}
type Status={habilitado:boolean;version:string|null;error:string|null;alertas:number;trabajos:Record<string,number>;severidades:Record<string,number>}

export function SigmaPanel({incident,sessionId,revision,onIncorporated}:{incident?:string;sessionId?:string;revision?:number;onIncorporated?:()=>void}){
  const {session}=useAuth()
  const [data,setData]=useState<Result>(),[status,setStatus]=useState<Status>(),[error,setError]=useState('')
  const [page,setPage]=useState(1),[level,setLevel]=useState(''),[alerts,setAlerts]=useState(false)
  const [message,setMessage]=useState(''),[busy,setBusy]=useState(false),[refresh,reload]=useState(0)
  const [next,setNext]=useState<string|null>('0')
  const [pending,setPending]=useState(0)
  useMonitorQuery(async signal=>{
    const params=new URLSearchParams({pagina:String(page),solo_alertas:String(alerts)})
    if(incident)params.set('id_incidente',incident)
    if(sessionId)params.set('id_sesion',sessionId)
    if(level)params.set('severidad',level)
    try{
      const [result,state]=await Promise.all([api<Result>('/sigma/detecciones?'+params,{signal}),api<Status>('/sigma/estado',{signal})])
      if(!signal.aborted){setData(result);setStatus(state);setError('')}
      if(incident){const fresh=await api<{detecciones:number}>('/incidentes/'+incident+'/sigma-pendiente',{signal});if(!signal.aborted)setPending(fresh.detecciones)}
    }catch(failure){if(!signal.aborted){setError((failure as Error).message);throw failure}}
  },10000,[incident,sessionId,page,level,alerts,refresh,revision],domains)
  return <section id="sigma" className="panel p-4 space-y-3" aria-label="Detección Sigma">
    <h2 className="font-semibold">Detecciones y alertas Sigma</h2>
    <p className="muted text-sm">Coincidencias de reglas independientes del LLM. La gravedad de la regla no acredita ejecución ni impacto organizacional.
      {incident?' Los hallazgos actuales se muestran como información adicional; no sustituyen la revisión seleccionada.':''}</p>
    {status&&<p className="text-sm">Motor {status.habilitado&&status.version?'activo':'inactivo'} · Alertas en sensores autorizados: {status.alertas}
      {' · Pendientes: '}{status.trabajos?.pendiente??0}{' · Errores: '}{status.trabajos?.error??0}</p>}
    {status&&<p className="text-sm muted">Detecciones por gravedad: {levels.map(level=>`${level}: ${status.severidades?.[level]??0}`).join(' · ')}</p>}
    {!!pending&&incident&&<div className="border line rounded-lg p-3 space-y-2">
      <p role="status">{pending} detecciones pendientes de incorporar a la evaluación.</p>
      {session?.usuario.rol==='administrador'&&revision&&<form onSubmit={async e=>{
        e.preventDefault();if(busy)return;setBusy(true)
        try{await mutate('/incidentes/'+incident+'/incorporar-sigma',{revision_esperada:revision,motivo:new FormData(e.currentTarget).get('motivo')});setPending(0);onIncorporated?.();reload(n=>n+1)}
        catch(failure){setError((failure as Error).message)}finally{setBusy(false)}
      }}><p className="muted text-sm mb-2">Se abrirá una nueva revisión pendiente y el plan de respuesta deberá revisarse. La decisión anterior se conserva en el historial.</p>
        <label>Motivo<input className="input mt-1" name="motivo" required minLength={12} maxLength={2000}/></label>
        <button className="btn mt-2" disabled={busy}>Incorporar y reevaluar</button>
      </form>}
    </div>}
    {error&&<p role="alert">{error} <button className="btn-secondary" onClick={()=>reload(n=>n+1)}>Reintentar</button></p>}
    {status?.error&&<p role="alert">Sigma no pudo iniciarse: {status.error}. Revise la configuración del motor.</p>}
    <div className="flex flex-wrap gap-3 items-center">
      <label>Gravedad de regla <select className="input" value={level} onChange={e=>{setLevel(e.target.value);setPage(1)}}>
        <option value="">Todas</option>{levels.map(value=><option key={value}>{value}</option>)}</select></label>
      <label><input type="checkbox" checked={alerts} onChange={e=>{setAlerts(e.target.checked);setPage(1)}}/> Solo alertas</label>
    </div>
    {!data&&!error&&<p role="status">Cargando detecciones…</p>}
    {data?.items.length===0&&!error&&<p className="muted">Sin coincidencias para este filtro. Esto no demuestra ausencia de actividad maliciosa.</p>}
    {data?.items.map(d=><details key={d.detection_id} className="rounded-lg border line bg-[#102031] px-4 py-3 space-y-2 break-words">
      <summary className="cursor-pointer text-sm font-semibold">{d.id_alerta?'Alerta · ':''}<span className={d.id_alerta?"badge warn":"badge"}>{d.severity}</span> {d.title} <time className="muted text-xs font-normal">{dateTime(d.timestamp)}</time></summary>
      <p className="text-sm">{d.kind==='correlation'?'Correlación':'Detección individual'} · {d.modalities.join(', ')} · {d.mitre.join(', ')||'Sin técnica etiquetada'}</p>
      <p className="text-xs break-all muted">Regla {d.rule_id} · Detección {d.detection_id}</p>
      <ul className="text-sm">{d.session_ids.map(sid=><li key={sid}><Link className="accent underline" to={'/sesiones/'+sid}>Sesión {sid}</Link></li>)}</ul>
      <ul className="text-sm">{d.evidence.map(e=><li key={e.id_evento}>Evento {e.id_evento} · {e.eventid} · {dateTime(e.timestamp)}</li>)}</ul>
    </details>)}
    {(page>1||data?.hay_mas)&&<div className="flex gap-2"><button className="btn-secondary" disabled={page===1} onClick={()=>setPage(p=>p-1)}>Anterior</button>
      <span>Página {page}</span><button className="btn-secondary" disabled={!data?.hay_mas} onClick={()=>setPage(p=>p+1)}>Siguiente</button></div>}
    {sessionId&&session?.usuario.rol==='administrador'&&<details><summary>Reprocesar eventos históricos de esta sesión</summary>
      <form className="space-y-2 mt-2" onSubmit={async e=>{
        e.preventDefault();if(busy||next===null)return
        const form=new FormData(e.currentTarget);setBusy(true);setMessage('')
        try{
          const result=await mutate<{seleccionados:number;siguiente_desde_id:string|null}>('/sigma/reprocesar',{
            id_sesion:sessionId,motivo:form.get('motivo'),desde_id:next})
          setNext(result.siguiente_desde_id);setMessage(`${result.seleccionados} eventos seleccionados. Los ya completados se conservan.`);reload(n=>n+1)
        }catch(failure){setMessage((failure as Error).message)}finally{setBusy(false)}
      }}><label className="block">Justificación<input className="input w-full" name="motivo" required minLength={12} maxLength={1000}/></label>
        <button className="btn-secondary" disabled={busy||next===null||!status?.habilitado}>{busy?'Encolando…':next==='0'?'Encolar hasta 500 eventos':'Encolar siguiente lote'}</button>
        {message&&<p role="status">{message}</p>}</form></details>}
  </section>
}
