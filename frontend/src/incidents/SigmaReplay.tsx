import {useState} from 'react'
import {api,mutate} from '../auth/client'
import {useMonitorQuery} from '../monitoring/Realtime'

type Outcomes={detecciones:number;alertas:number;candidatos:number}
type Replay={seleccionados:number;elegibles:number;encolados:number;procesados:number;omitidos:number;
  pendientes:number;fallidos:number;sin_trabajo:number;hasta_id:string;siguiente_desde_id:string|null;
  iniciado_en:string|null;resultados_vinculados:Outcomes;generados_desde_inicio:Outcomes|null}
type Batch={from:string;initial:Replay}

export function SigmaReplay({sessionId,enabled,onQueued}:{sessionId:string;enabled:boolean;onQueued:()=>void}){
  const [open,setOpen]=useState(false),[busy,setBusy]=useState(false),[error,setError]=useState('')
  const [from,setFrom]=useState('0'),[batch,setBatch]=useState<Batch>(),[report,setReport]=useState<Replay>()
  useMonitorQuery(async signal=>{
    if(!open||!enabled)return
    const params=new URLSearchParams({id_sesion:sessionId,desde_id:batch?.from??from})
    if(batch){
      params.set('hasta_id',batch.initial.hasta_id)
      if(batch.initial.iniciado_en)params.set('iniciado_en',batch.initial.iniciado_en)
    }
    try{
      const result=await api<Replay>('/sigma/reprocesar?'+params,{signal})
      if(!signal.aborted){setReport(result);setError('')}
    }catch(failure){if(!signal.aborted)setError((failure as Error).message);throw failure}
  },5000,[sessionId,from,batch,open,enabled],['sigma'])
  const generated=report?.generados_desde_inicio
  return <details onToggle={event=>setOpen(event.currentTarget.open)}>
    <summary>Reprocesar eventos históricos de esta sesión</summary>
    {report&&<div className="mt-2 space-y-1 text-sm" aria-live="polite">
      <p>Seleccionados {report.seleccionados} · Elegibles {batch?.initial.elegibles??report.elegibles}
        {' · Encolados '}{batch?.initial.encolados??0}</p>
      <p>Procesados {report.procesados} · Omitidos {report.omitidos} · Pendientes {report.pendientes}
        {' · Fallidos '}{report.fallidos}{' · Sin trabajo '}{report.sin_trabajo}</p>
      <p>Resultados vinculados a la selección: {report.resultados_vinculados.detecciones} detecciones,
        {' '}{report.resultados_vinculados.alertas} alertas y {report.resultados_vinculados.candidatos} candidatos.</p>
      {generated&&<p>Desde el inicio de la solicitud: {generated.detecciones} detecciones,
        {' '}{generated.alertas} alertas y {generated.candidatos} candidatos nuevos vinculados.</p>}
    </div>}
    {error&&<p role="alert">{error}</p>}
    {!batch&&<form className="space-y-2 mt-2" onSubmit={async event=>{
      event.preventDefault();if(busy||!report?.elegibles)return
      const form=new FormData(event.currentTarget);setBusy(true);setError('')
      try{
        const result=await mutate<Replay>('/sigma/reprocesar',{id_sesion:sessionId,motivo:form.get('motivo'),desde_id:from})
        setBatch({from,initial:result});setReport(result);onQueued()
      }catch(failure){setError((failure as Error).message)}finally{setBusy(false)}
    }}><label className="block">Justificación<input className="input w-full" name="motivo" required minLength={12} maxLength={1000}/></label>
      <button className="btn-secondary" disabled={busy||!enabled||!report?.elegibles}>{busy?'Encolando…':'Confirmar reprocesamiento'}</button>
    </form>}
    {(batch?.initial.siguiente_desde_id??(!batch?report?.siguiente_desde_id:null))&&
      <button type="button" className="btn-secondary mt-2" disabled={busy} onClick={()=>{
        const next=batch?.initial.siguiente_desde_id??report?.siguiente_desde_id
        if(next){setFrom(next);setBatch(undefined);setReport(undefined)}
      }}>Ver siguiente selección</button>}
  </details>
}
