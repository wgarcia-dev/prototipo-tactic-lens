import {useEffect,useState} from 'react'
import {api} from '../../presentation/analysisApi'
import {EvidenceLink} from './ActionEvidence'
import {dateTime,type CitedEvent} from './model'

type EventChoice=CitedEvent&{descripcion:string|null;propuesta_inicial:boolean}
type Catalogue={items:EventChoice[];maximo:number}

export function ActionEventPicker({path,disabled,excluded}:{path:string;disabled:boolean;excluded?:ReadonlySet<string>}) {
  const [open,setOpen]=useState(false)
  const [catalogue,setCatalogue]=useState<Catalogue>(), [error,setError]=useState('')
  const [selected,setSelected]=useState<EventChoice[]>([]), [reload,retry]=useState(0)
  useEffect(()=>{
    if(!open||catalogue||disabled)return
    const controller=new AbortController()
    setError('')
    api<Catalogue>(path+'/eventos-citables',{signal:controller.signal})
      .then(data=>{if(!controller.signal.aborted)setCatalogue(data)})
      .catch(error=>{if(!controller.signal.aborted)setError(error.message)})
    return()=>controller.abort()
  },[path,open,catalogue,disabled,reload])

  const items=catalogue?.items.filter(item=>!excluded?.has(item.id_evento))??[]
  const selectedIds=new Set(selected.map(item=>item.id_evento))
  const full=catalogue!==undefined&&selected.length>=catalogue.maximo
  function toggle(item:EventChoice) {
    setSelected(current=>current.some(entry=>entry.id_evento===item.id_evento)
      ? current.filter(entry=>entry.id_evento!==item.id_evento)
      : catalogue&&current.length<catalogue.maximo?[...current,item]:current)
  }

  return <div className="space-y-2">
    <details className="panel p-2" onToggle={event=>setOpen(event.currentTarget.open)}>
      <summary className="cursor-pointer font-semibold">Seleccionar eventos citados</summary>
      {open&&<div className="mt-2 space-y-2">
        {error?<p role="alert">No se pudieron cargar los eventos. <button type="button" className="btn-secondary"
          onClick={()=>retry(value=>value+1)} disabled={disabled}>Reintentar</button></p>
          :catalogue===undefined?<p role="status">Cargando eventos citables…</p>
          :items.length===0?<p role="status" className="muted">{excluded?'No hay eventos adicionales citables.':'La evaluación vigente no tiene eventos citables.'}</p>
          :<ul className="max-h-56 overflow-y-auto overflow-x-hidden divide-y line" aria-label="Eventos citables">
            {items.map(item=><li key={item.id_evento} className="py-2 space-y-1">
              <label className="flex items-start gap-2">
                <input type="checkbox" className="mt-1 shrink-0" checked={selectedIds.has(item.id_evento)}
                  disabled={disabled||full&&!selectedIds.has(item.id_evento)} onChange={()=>toggle(item)}/>
                <span className="min-w-0 break-words"><strong>#{item.id_evento}</strong> · {item.tipo_evento} · {dateTime(item.fecha_hora)}
                  {item.propuesta_inicial&&<span className="badge ml-2">Propuesta inicial</span>}
                  {item.descripcion&&<span className="block muted text-sm">{item.descripcion}</span>}
                </span>
              </label>
              <div className="ml-6 text-sm"><EvidenceLink event={item.id_evento} session={item.id_sesion} newTab/></div>
            </li>)}
          </ul>}
      </div>}
    </details>
    <p className="muted text-sm" role="status">{selected.length} eventos seleccionados{catalogue&&` de ${catalogue.maximo} permitidos`}.</p>
    {selected.length>0&&<ul className="space-y-1 text-sm" aria-label="Eventos seleccionados para esta operación">
      {selected.map(item=><li key={item.id_evento} className="flex flex-wrap items-center gap-2">
        <input type="hidden" name="eventos" value={item.id_evento}/>
        <EvidenceLink event={item.id_evento} session={item.id_sesion} newTab/>
        <span>{item.tipo_evento}</span>{item.propuesta_inicial&&<span className="badge">Propuesta inicial</span>}
        <button type="button" className="btn-secondary" aria-label={'Quitar evento '+item.id_evento}
          onClick={()=>toggle(item)} disabled={disabled}>Quitar</button>
      </li>)}
    </ul>}
  </div>
}
