import {useState,type FormEvent} from 'react'
import {Link} from 'react-router-dom'
import {api,mutate} from '../presentation/analysisApi'
import {useAuth} from '../auth/context'
import {useMonitorQuery} from '../monitoring/Realtime'

type Relation={id_relacion:string;otro_incidente:string;estado:string;revision:number;motivo:string|null;
  evidencia:{eventos:string[];limitacion:string}}
const domains=['incidentes'] as const

export function IncidentRelations({incident}:{incident:string}){
  const {session}=useAuth()
  const [items,setItems]=useState<Relation[]>([]),[version,refresh]=useState(0)
  const [error,setError]=useState(''),[busy,setBusy]=useState(false)
  const path='/incidentes/'+incident+'/relaciones'
  useMonitorQuery(async signal=>{
    const result=await api<{items:Relation[]}>(path,{signal})
    if(!signal.aborted)setItems(result.items)
  },10000,[path,version],domains)
  async function decide(event:FormEvent<HTMLFormElement>,item:Relation){
    event.preventDefault()
    const data=new FormData(event.currentTarget)
    setBusy(true);setError('')
    try{
      await mutate(path+'/'+item.id_relacion,{revision_esperada:item.revision,estado:data.get('estado'),motivo:data.get('motivo')})
      refresh(n=>n+1)
    }catch(failure){setError((failure as Error).message)}finally{setBusy(false)}
  }
  if(!items.length)return null
  return <section className="panel p-4 space-y-4" aria-label="Expedientes relacionados">
    <div><h2 className="font-semibold">Expedientes relacionados</h2>
      <p className="muted text-sm">Revise el vínculo entre evidencias. Cada expediente conserva sus decisiones y su plan de respuesta.</p></div>
    {error&&<p role="alert">{error}</p>}
    {items.map(item=><article className="border-t line pt-3 space-y-2" key={item.id_relacion}>
      <Link className="accent underline break-all" to={'/incidentes/'+item.otro_incidente}>Abrir expediente relacionado</Link>
      <span className="badge ml-3">{item.estado}</span>
      <p className="text-sm">Eventos relacionados: {item.evidencia.eventos.join(', ')}</p>
      <p className="muted text-sm">{item.evidencia.limitacion}</p>{item.motivo&&<p className="text-sm">{item.motivo}</p>}
      {session?.usuario.rol==='administrador'&&<details><summary>Revisar relación</summary>
        <form className="grid gap-3 mt-3" onSubmit={event=>void decide(event,item)}>
          <label>Decisión<select className="input mt-1" name="estado"><option value="aceptada">Aceptar vínculo</option><option value="rechazada">Rechazar vínculo</option></select></label>
          <label>Fundamento<textarea className="input mt-1" name="motivo" minLength={12} maxLength={2000} required/></label>
          <button className="btn justify-self-start" disabled={busy}>Guardar revisión de relación</button>
        </form></details>}
    </article>)}
  </section>
}
