import {useState} from 'react'
import {useMonitorQuery} from '../../monitoring/Realtime'
import {api} from '../../presentation/analysisApi'
import {EvidenceLink} from './ActionEvidence'
import {actionStates,dateTime,planStates,type History,type Page} from './model'

const labels:Record<string,string>={
  apertura:'Plan abierto',propuesta:'Actuación propuesta',importar_borrador:'Actuaciones incorporadas de la propuesta',
  aprobar:'Actuación aprobada',rechazar:'Actuación rechazada',iniciar:'Actuación iniciada',avanzar:'Avance registrado',
  ejecutar:'Ejecución documentada',verificar:'Actuación verificada',devolver:'Actuación devuelta a aprobadas',
  ratificacion:'Actuación ratificada',revision_plan:'Plan revisado',resolver:'Respuesta resuelta',
  cerrar:'Respuesta cerrada',reabrir:'Respuesta reabierta',recomendaciones_solicitadas:'Recomendaciones solicitadas',
  recomendaciones_disponible:'Recomendaciones generadas',recomendaciones_fallido:'Falló la generación de recomendaciones',
}
const states:Record<string,string>={...actionStates,...planStates}
const humanize=(label:string)=>label.charAt(0).toLocaleUpperCase('es')+label.slice(1).replaceAll('_',' ')

function operationLabel(entry:History) {
  if(entry.operacion==='cancelar')return entry.id_accion?'Actuación cancelada':'Respuesta cancelada'
  if(entry.operacion==='asignar')return !entry.detalle.responsable_anterior?'Responsable asignado'
    :entry.detalle.responsable_anterior===entry.detalle.responsable?'Asignación actualizada':'Responsable reasignado'
  return labels[entry.operacion]??humanize(entry.operacion)
}

function ApprovedActions({items}:{items:unknown}) {
  if(!Array.isArray(items)||!items.length)return null
  return <ul className="space-y-1" aria-label="Actuaciones aprobadas">
    {items.map(item=><li className="break-words" key={item.clave}>
      <strong>{item.medida}</strong> · {item.responsable??'Sin responsable asignado'} · {' '}
      {states[item.estado_anterior]} → {states[item.estado]}
    </li>)}
  </ul>
}

function HistoryEntry({entry}:{entry:History}) {
  const {estado_anterior:previous,estado:next,resultado:result,referencia:reference,eventos}=entry.detalle
  const title=operationLabel(entry)
  const cited=new Map(entry.eventos_citados?.map(event=>[event.id_evento,event]))
  const ids=new Set(cited.keys())
  if(Array.isArray(eventos))for(const id of eventos){
    if((typeof id==='string'&&/^\d+$/.test(id))||Number.isSafeInteger(id))ids.add(String(id))
  }
  const resultLabel=entry.operacion==='avanzar'?'Avance':entry.operacion==='verificar'?'Resultado de la verificación':'Resultado'
  return <article className="border-b line py-3 text-sm space-y-1">
    <h4 className="font-semibold">{title}</h4>
    {entry.actuacion&&<p className="break-words">{entry.actuacion}</p>}
    <p className="muted"><span>{entry.actor||'Usuario no disponible'}</span> · <time dateTime={entry.creado_en}>{dateTime(entry.creado_en)}</time></p>
    {typeof next==='string'&&<p>
      {typeof previous==='string'&&previous!==next?<><span>Anterior </span><span className="badge">{states[previous]??humanize(previous)}</span>
        <span aria-hidden="true"> → </span><span>Nuevo </span><span className="badge">{states[next]??humanize(next)}</span></>
        :<>Estado <span className="badge">{states[next]??humanize(next)}</span></>}
    </p>}
    {entry.motivo&&entry.motivo!==title&&entry.motivo!==result&&<p className="break-words">{entry.motivo}</p>}
    <ApprovedActions items={entry.detalle.actuaciones_aprobadas}/>
    {typeof result==='string'&&<p className="break-words"><strong>{resultLabel}</strong> · {result}</p>}
    {entry.operacion==='verificar'&&!!entry.detalle.ejecucion_verificada&&<p className="muted">Se utilizaron las evidencias registradas en la ejecución.</p>}
    {typeof reference==='string'&&<p className="break-words"><strong>Referencia verificable</strong> · {reference}</p>}
    {ids.size>0&&<ul className="flex flex-wrap gap-3" aria-label="Eventos citados en esta operación">
      {[...ids].map(id=>{
        const event=cited.get(id)
        return <li key={id}>{event?<EvidenceLink event={id} session={event.id_sesion}/>:<>Evento #{id}</>}</li>
      })}
    </ul>}
  </article>
}

export function Timeline({path,active=true}:{path:string;active?:boolean}) {
  const [current,setCurrent]=useState<Page<History>>({items:[],cursor:null})
  const [depth,setDepth]=useState(1), [busy,setBusy]=useState(false), [error,setError]=useState('')
  useMonitorQuery(async signal=>{
    if(!active)return
    try {
      const items:History[]=[]
      let cursor:string|null=null
      for(let page=0;page<depth;page++){
        const next:string=cursor?path+(path.includes('?')?'&':'?')+'cursor='+cursor:path
        const result:Page<History>=await api(next,{signal})
        items.push(...result.items);cursor=result.cursor
        if(!cursor)break
      }
      if(!signal.aborted){setCurrent({items,cursor});setError('')}
    } catch(failure) {
      if(!signal.aborted){setCurrent({items:[],cursor:null});setError((failure as Error).message)}
      throw failure
    } finally {if(!signal.aborted)setBusy(false)}
  },5000,[path,active,depth],['respuesta_incidentes'])
  return <div className="space-y-2">
    {error&&<p role="alert">{error}</p>}
    {current.items.map(entry=><HistoryEntry key={entry.id_cambio} entry={entry}/>)}
    {current.cursor&&<button className="btn-secondary" disabled={busy} onClick={()=>{setBusy(true);setDepth(depth+1)}}>Ver más operaciones</button>}
  </div>
}
