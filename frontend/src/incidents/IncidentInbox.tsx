import {useEffect,useRef,useState} from 'react'
import {Bell,X} from 'lucide-react'
import {Link,useLocation} from 'react-router-dom'
import {api,ApiError,mutate} from '../presentation/analysisApi'
import {useMonitorQuery} from '../monitoring/Realtime'

const DOMAINS=['avisos_incidentes'] as const
const PATH='/respuestas-incidentes/avisos'
const SIGMA_DOMAINS=['incidentes'] as const

type SigmaAlert={id_alerta:string;title:string;severity:string;timestamp:string;session_ids:string[]}
type Notice={id_aviso:string;id_incidente:string;id_accion:string|null;titulo:string;creado_en:string;leido_en:string|null}
type Inbox={items:Notice[];no_leidos:number;hay_mas:boolean}

export function IncidentInbox(){
  const [open,setOpen]=useState(false),[unavailable,setUnavailable]=useState(false),[refresh,reload]=useState(0)
  const container=useRef<HTMLDivElement>(null)
  const trigger=useRef<HTMLButtonElement>(null)
  const location=useLocation()
  useEffect(()=>{setOpen(false)},[location.key])
  useEffect(()=>{
    if(!open)return
    function outside(event:PointerEvent){
      if(event.target instanceof Node&&!container.current?.contains(event.target))setOpen(false)
    }
    function escape(event:KeyboardEvent){
      if(event.key==='Escape'){setOpen(false);trigger.current?.focus()}
    }
    document.addEventListener('pointerdown',outside)
    document.addEventListener('keydown',escape)
    return ()=>{
      document.removeEventListener('pointerdown',outside)
      document.removeEventListener('keydown',escape)
    }
  },[open])
  const [inbox,setInbox]=useState<Inbox>({items:[],no_leidos:0,hay_mas:false}),[page,setPage]=useState(1),[error,setError]=useState('')
  useMonitorQuery(async signal=>{
    if(unavailable)return
    try {
      const result=await api<Inbox>(PATH+'?pagina='+page,{signal})
      if(!signal.aborted){setInbox(result);setError('')}
    }catch(failure){
      if(signal.aborted)return
      if(failure instanceof ApiError&&[403,404,503].includes(failure.status)){setUnavailable(true);return}
      setError((failure as Error).message)
      throw failure
    }
  },5000,[page,refresh,unavailable],DOMAINS)
  const [sigma,setSigma]=useState<{total:number;items:SigmaAlert[]}>({total:0,items:[]})
  const [sigmaError,setSigmaError]=useState('')
  useMonitorQuery(async signal=>{
    try{
      const [status,list]=await Promise.all([
        api<{alertas:number}>('/sigma/estado',{signal}),
        open?api<{items:SigmaAlert[]}>('/sigma/detecciones?solo_alertas=true',{signal}):Promise.resolve(null),
      ])
      if(!signal.aborted){
        setSigma(previous=>({total:status.alertas,items:list
          ? [...new Map(list.items.map(item=>[item.id_alerta,item])).values()].slice(0,5)
          :previous.items}))
        setSigmaError('')
      }
    }catch(failure){
      if(signal.aborted)return
      if(failure instanceof ApiError&&failure.status===503){setSigma({total:0,items:[]});setSigmaError('');return}
      setSigmaError('No se pudieron cargar las alertas Sigma.')
      throw failure
    }
  },10000,[open],SIGMA_DOMAINS)
  async function read(id?:string){
    try{await mutate(PATH+(id?'/'+id+'/leer':'/leer-todos'));reload(value=>value+1)}
    catch(failure){setError((failure as Error).message)}
  }
  return <div ref={container} className="inbox-anchor">
    <button ref={trigger} type="button" className="btn-secondary inline-flex items-center gap-2" aria-label={`Notificaciones. ${inbox.no_leidos} sin leer${sigma.total?` y ${sigma.total} alertas Sigma`: ''}`}
      aria-controls={open?"notification-history":undefined} aria-expanded={open} onClick={()=>setOpen(!open)}><Bell size={17}/>{inbox.no_leidos||null}{sigma.total>0&&<span className="badge warn">{sigma.total} Sigma</span>}</button>
    {open&&<section id="notification-history" className="panel inbox-panel" aria-label="Historial de notificaciones">
      <header className="inbox-heading"><h2 className="font-semibold">Notificaciones</h2>
        <button className="btn-secondary" aria-label="Cerrar notificaciones" onClick={()=>{setOpen(false);trigger.current?.focus()}}><X size={16}/></button></header>
      <div className="inbox-feed"><div>
        {!!inbox.no_leidos&&<button className="btn-secondary" onClick={()=>void read()}>Marcar todas como leídas</button>}</div>
      {error&&<p role="alert">{error}</p>}
      {sigmaError&&<p role="alert">{sigmaError}</p>}
      {sigma.total>0&&<div className="mt-3 border-b line pb-3">
        <h3 className="font-semibold text-sm">Alertas Sigma</h3>
        <ul>{sigma.items.map(item=><li key={item.id_alerta} className="py-2 text-sm">
          <Link className="accent underline" to={item.session_ids.length===1?'/sesiones/'+item.session_ids[0]+'#sigma':'/incidentes#sigma'}
            onClick={()=>setOpen(false)}>{item.title}</Link>
          <p className="muted text-xs">{item.severity} · {new Date(item.timestamp).toLocaleString('es-EC',{timeZone:'America/Guayaquil'})}</p>
        </li>)}</ul>
        <Link className="accent underline text-sm" to="/incidentes#sigma" onClick={()=>setOpen(false)}>Ver todas las alertas Sigma</Link>
      </div>}
      <ul>{inbox.items.map(item=><li key={item.id_aviso} className="border-b line py-2">
        <Link className="accent underline" to={'/incidentes/'+item.id_incidente+'/respuesta'+(item.id_accion?'?accion='+item.id_accion:'')}
          onClick={()=>{if(!item.leido_en)void read(item.id_aviso);setOpen(false)}}>{item.titulo}</Link>
        <div className="flex justify-between gap-2"><span className="muted text-xs">{new Date(item.creado_en).toLocaleString('es-EC',{timeZone:'America/Guayaquil'})}</span>
          {!item.leido_en&&<button className="text-xs accent" onClick={()=>void read(item.id_aviso)}>Marcar como leída</button>}</div>
      </li>)}</ul>
      {!inbox.items.length&&!sigma.total&&!sigmaError&&<p className="muted">Sin notificaciones.</p>}
      {(page>1||inbox.hay_mas)&&<div className="flex gap-2 mt-2"><button className="btn-secondary" disabled={page===1}
        onClick={()=>setPage(page-1)}>Anterior</button><button className="btn-secondary" disabled={!inbox.hay_mas}
        onClick={()=>setPage(page+1)}>Siguiente</button></div>}
      </div>
    </section>}
  </div>
}
