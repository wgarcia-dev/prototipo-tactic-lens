import {useEffect,useState,type FormEvent} from 'react'
import {Link} from 'react-router-dom'
import {useDraggable,useDroppable} from '@dnd-kit/core'
import {BoardDrawer,KanbanInteraction} from '../../analysis/safeguards/SafeguardBoard'
import {api,ApiError,mutate} from '../../presentation/analysisApi'
import {useAuth} from '../../auth/context'
import {useMonitorQuery} from '../../monitoring/Realtime'
import {ActionOperationForm} from './ActionOperationForm'
import {EvidenceLink,evidenceLabels,ExecutionEvidence} from './ActionEvidence'
import {Timeline} from './ActionHistory'
import {actionStates,available,columns,laneOf,lanes,laneStates,moves,origins,pathFor,phases,priorities,
  type Action,type Config,type Lane,type Operation,type Page,type Person} from './model'

const DOMAIN=['respuesta_incidentes'] as const
const emptyPage:Page<Action>={items:[],cursor:null}
const empty:Record<Lane,Page<Action>>={por_decidir:emptyPage,aprobadas:emptyPage,en_curso:emptyPage,
  por_verificar:emptyPage,finalizadas:emptyPage}
export const input='input w-full mt-1'
export const eventsFrom=(value:FormDataEntryValue|null)=>String(value??'').split(/[\s,]+/).filter(Boolean)

function Card({action,draggable,open}: {action:Action;draggable:boolean;open:()=>void}) {
  const drag=useDraggable({id:action.id_accion,data:{task:action,stage:laneOf(action.estado)},disabled:!draggable})
  return <article ref={drag.setNodeRef} className="kanban-card" data-dragging={drag.isDragging}>
    <div className="kanban-card-head">
      <button className="kanban-card-main text-left" aria-haspopup="dialog" onClick={open}>
        <strong className="accent block break-words">{action.medida}</strong>
        {action.codigo_accion&&<span className="kanban-card-meta">{action.codigo_incidente} · {action.codigo_accion}</span>}
        <span className="kanban-card-meta">{phases[action.fase]} · {actionStates[action.estado]}</span>
        {action.investigacion_preliminar&&<span className="badge">Investigación preliminar</span>}
        {action.prioridad&&<span className="kanban-card-meta">{priorities[action.prioridad]} · {origins[action.origen_plan??'manual']}</span>}
        <span className="kanban-card-meta muted">{action.responsable??'Sin asignar'}{action.vence_en&&' · Vence '+action.vence_en}</span>
        {action.vencida&&<span className="badge warn">Vencida</span>}
      </button>
      {draggable&&<button className="kanban-grip" type="button" ref={drag.setActivatorNodeRef} {...drag.attributes}
        {...drag.listeners} aria-label={'Mover '+action.medida}>⠿</button>}
    </div>
    <Link to={pathFor(action.id_incidente)} className="accent underline text-xs break-words">{action.incidente_titulo}</Link>
  </article>
}

function Column({lane,page,allowed,active,busy,open,more}:{
  lane:Lane;page:Page<Action>;allowed:(action:Action)=>Lane[];active:Action|null;busy:boolean;
  open:(action:Action)=>void;more:()=>void;
}) {
  const {setNodeRef,isOver}=useDroppable({id:lane})
  const target=!!active&&allowed(active).includes(lane)
  return <section ref={setNodeRef} className="panel kanban-column" data-target={target} data-over={target&&isOver}>
    <header className="kanban-column-header"><h3 className="font-semibold">{lanes[lane]}</h3></header>
    <div className="kanban-scroll" role="region" tabIndex={0} aria-label={'Tarjetas de '+lanes[lane]}>
      {page.items.map(item=><Card key={item.id_accion} action={item} open={()=>open(item)} draggable={allowed(item).length>0}/>)}
      {!page.items.length&&<p className="muted text-sm">Sin tarjetas.</p>}
      {page.cursor&&<button className="btn-secondary w-full" onClick={more} disabled={busy}>Cargar más</button>}
    </div>
  </section>
}

function ActionEditor({initial,requested,people,onClose,onSaved}:{
  initial:Action;requested?:Operation;people:Person[];onClose:()=>void;onSaved:()=>void;
}) {
  const {session}=useAuth()
  const admin=session?.usuario.rol==='administrador'
  const [action,setAction]=useState<Action>(initial)
  const [draft,setDraft]=useState({action:initial.revision_accion,evaluation:initial.revision_evaluacion_actual})
  const [busy,setBusy]=useState(false), [error,setError]=useState('')
  const [loadError,setLoadError]=useState('')
  const [confirmed,setConfirmed]=useState(false), [denied,setDenied]=useState(false)
  const path=pathFor(initial.id_incidente)+'/acciones/'+initial.id_accion
  useMonitorQuery(async signal=>{
    try {
      const result=await api<Action>(path,{signal})
      if(!signal.aborted){setAction(result);setLoadError('');setConfirmed(true);setDenied(false)}
    } catch(failure) {if(!signal.aborted)updateError(failure);throw failure}
  },5000,[path],DOMAIN)
  const choices=available(action,admin,session?.usuario.id_usuario)
  const showExecution=confirmed&&admin&&action.estado==='ejecutada'
  const originalEvidence=new Set(showExecution?action.ejecucion?.evidencia.map(item=>item.id_evidencia):[])
  const otherEvidence=action.evidencia?.filter(item=>!originalEvidence.has(item.id_evidencia))??[]
  const stale=draft.action!==action.revision_accion||draft.evaluation!==action.revision_evaluacion_actual
  function updateError(failure:unknown){
    if(failure instanceof ApiError&&[403,404].includes(failure.status))setDenied(true)
    setLoadError((failure as Error).message)
  }

  async function save(operation:Operation,form=new FormData()){
    if(!choices.includes(operation)||busy||stale||loadError||!confirmed)return
    setBusy(true);setError('')
    try {
      await mutate(path+'/transiciones',{operacion:operation,revision_evaluacion:draft.evaluation,
        revision_esperada:draft.action,motivo:form.get('motivo'),
        id_responsable:form.get('responsable')||null,vence_en:form.get('vence_en')||null,
        resultado:form.get('resultado')||null,referencia:form.get('referencia')||null,eventos:form.getAll('eventos').map(String)})
      onSaved();onClose()
    } catch(failure) {
      setError((failure as Error).message)
      api<Action>(path).then(setAction).catch(updateError)
    } finally {setBusy(false)}
  }
  if(denied)return <BoardDrawer title="Actuación no disponible" onClose={onClose}>
    <p role="alert">La actuación ya no está disponible para esta cuenta.</p>
  </BoardDrawer>
  return <BoardDrawer title={action.medida} onClose={onClose} className="response-action-drawer">
    <p className="text-sm muted">{phases[action.fase]} · {actionStates[action.estado]}</p>
    {action.investigacion_preliminar&&<p className="badge">Investigación preliminar</p>}
    <p className="text-sm muted">Revisión de evaluación validada · {action.revision_validada}</p>
    <p>{action.objetivo}</p><p>{action.justificacion}</p>
    {action.procedencia?.descripcion&&<p>{action.procedencia.descripcion}</p>}
    {action.procedencia?.resultado_esperado&&<p><strong>Resultado esperado</strong> {action.procedencia.resultado_esperado}</p>}
    {!!action.procedencia?.mitre?.length&&<p>MITRE {action.procedencia.mitre.join(', ')}</p>}
    {!!action.procedencia?.dependencias?.length&&<p>Acciones predecesoras {action.procedencia.dependencias.length}</p>}
    <p><strong>Criterio de verificación</strong> {action.criterio_verificacion}</p>
    {showExecution&&<ExecutionEvidence execution={action.ejecucion}/>}
    {action.desactualizada&&<p className="badge warn">Plan desactualizado</p>}
    {loadError&&<p role="alert">No se pudo verificar la revisión actual. {loadError}</p>}
    {error&&<p role="alert">{error}</p>}
    {stale&&<p role="status">La acción cambió. <button className="btn-secondary"
      onClick={()=>{setDraft({action:action.revision_accion,evaluation:action.revision_evaluacion_actual});setError('')}}>
      Revisar nueva versión</button></p>}
    {choices.length>0&&<ActionOperationForm key={draft.action+':'+draft.evaluation} action={action}
      choices={choices} requested={requested} people={people} busy={busy}
      disabled={stale||!!loadError||!confirmed} onApply={(operation,form)=>void save(operation,form)}/>}
    {(otherEvidence.length>0||action.hay_mas_evidencia)&&<section><h3 className="font-semibold">Evidencia</h3>
      <ul className="space-y-1 text-sm">{otherEvidence.map(item=><li key={item.id_evidencia}>
        {evidenceLabels[item.tipo]??item.tipo} · {item.id_evento&&item.id_sesion?<EvidenceLink event={item.id_evento} session={item.id_sesion}/>:item.referencia}</li>)}</ul>
      {action.hay_mas_evidencia&&<p className="muted">Se muestran las últimas 100 referencias. Consulte el historial y el informe para el alcance restante.</p>}
    </section>}
    <h3 className="font-semibold">Historial de la acción</h3>
    <Timeline path={pathFor(initial.id_incidente)+'/historial?id_accion='+initial.id_accion}/>
  </BoardDrawer>
}

function HistoricalDrafts({enabled}:{enabled:boolean}){
  const [preview,setPreview]=useState<{id_incidente:string}[]>(),[queued,setQueued]=useState<number>(),
    [error,setError]=useState(''),[busy,setBusy]=useState(false)
  async function submit(vista_previa:boolean){
    setBusy(true);setError('')
    try {
      const result=await mutate<{items:{id_incidente:string}[];total:number}>('/respuestas-incidentes/automatizacion/retrospectiva',
        {limite:21,vista_previa})
      if(vista_previa){setPreview(result.items);setQueued(undefined)}
      else{setQueued(result.total);setPreview(undefined)}
    }catch(failure){setError((failure as Error).message)}finally{setBusy(false)}
  }
  return <details className="panel p-3"><summary>Propuestas para candidatos históricos</summary>
    <div className="space-y-2 mt-2"><button className="btn-secondary" disabled={busy} onClick={()=>void submit(true)}>Previsualizar lote histórico</button>
      {preview&&<p>{preview.length} candidatos con evidencia verificable y sin propuesta.</p>}
      {!!preview?.length&&<ul className="text-sm max-h-48 overflow-auto">{preview.map(item=><li key={item.id_incidente}>
        <Link className="accent underline" to={pathFor(item.id_incidente)}>INC-{item.id_incidente.slice(0,8)}</Link></li>)}</ul>}
      {!!preview?.length&&<button className="btn" disabled={!enabled||busy} onClick={()=>void submit(false)}>Encolar propuestas en DeepSeek</button>}
      {!enabled&&<p className="muted">La generación con DeepSeek está deshabilitada.</p>}
      {queued!==undefined&&<p role="status">{queued} propuestas encoladas.</p>}
      {error&&<p role="alert">{error}</p>}</div>
  </details>
}

export function ResponseBoard({incident,actionId,refresh=0,onChanged}:{incident?:string;actionId?:string|null;refresh?:number;onChanged?:()=>void}) {
  const {session}=useAuth()
  const admin=session?.usuario.rol==='administrador', actor=session?.usuario.id_usuario
  const [pages,setPages]=useState(empty)
  const [depths,setDepths]=useState<Partial<Record<Lane,number>>>({})
  const [people,setPeople]=useState<Person[]>([]), [config,setConfig]=useState<Config>()
  const [error,setError]=useState(''), [loading,setLoading]=useState(true), [saving,setSaving]=useState(false)
  const [refreshLocal,reload]=useState(0)
  const [filter,setFilter]=useState({incident:incident??'',person:'',state:'',prioridad:'',origen:'',vencimiento:'',mias:false})
  const [selected,setSelected]=useState<{action:Action;operation?:Operation}>()
  const mine=!admin||filter.mias
  useEffect(()=>{
    if(!incident||!actionId)return
    const controller=new AbortController()
    api<Action>(pathFor(incident)+'/acciones/'+encodeURIComponent(actionId),{signal:controller.signal})
      .then(action=>{if(!controller.signal.aborted)setSelected({action})})
      .catch(failure=>{if(!controller.signal.aborted)setError(failure.message)})
    return ()=>controller.abort()
  },[incident,actionId])
  const boardPath='/respuestas-incidentes/acciones'
  function query(lane:Lane,cursor?:string) {
    const params=new URLSearchParams({limite:'12'})
    for(const state of laneStates[lane])if(!filter.state||filter.state===state)params.append('estado',state)
    if(filter.incident)params.set('id_incidente',filter.incident)
    if(admin&&!mine&&filter.person)params.set('id_responsable',filter.person)
    if(mine)params.set('mias','true')
    for(const key of ['prioridad','origen','vencimiento'] as const)if(filter[key])params.set(key,filter[key])
    if(cursor)params.set('cursor',cursor)
    return boardPath+'?'+params
  }
  useMonitorQuery(async signal=>{
    try {
      const results=await Promise.all(columns.map(async lane=>{
        if(filter.state&&!laneStates[lane].includes(filter.state as Action['estado']))return [lane,emptyPage] as const
        const items:Action[]=[]
        let cursor:string|null=null
        for(let index=0;index<(depths[lane]??1);index++){
          const result:Page<Action>=await api(query(lane,cursor??undefined),{signal})
          items.push(...result.items)
          cursor=result.cursor
          if(!cursor)break
        }
        return [lane,{items,cursor}] as const
      }))
      if(!signal.aborted){setPages(Object.fromEntries(results) as typeof pages);setError('')}
    } catch(failure) {if(!signal.aborted)setError((failure as Error).message);throw failure}
    finally {if(!signal.aborted)setLoading(false)}
  },5000,[filter,depths,refresh,refreshLocal,admin,actor],DOMAIN)
  useMonitorQuery(async signal=>{
    const values=await Promise.all([admin?api<Person[]>('/respuestas-incidentes/responsables',{signal}):Promise.resolve([]),
      api<Config>('/respuestas-incidentes/configuracion',{signal})])
    if(!signal.aborted){setPeople(values[0]);setConfig(values[1])}
  },5000,[admin],DOMAIN)
  function change(event:FormEvent<HTMLFormElement>){
    event.preventDefault()
    const form=new FormData(event.currentTarget)
    setPages(empty);setDepths({});setLoading(true)
    setFilter({...filter,incident:incident??String(form.get('incidente')??'').trim(),person:String(form.get('responsable')??''),
      state:String(form.get('estado')??''),prioridad:String(form.get('prioridad')??''),origen:String(form.get('origen')??''),
      vencimiento:String(form.get('vencimiento')??'')})
  }
  const allowed=(action:Action)=>Object.keys(moves(action,admin,actor)) as Lane[]
  async function saveConfig(event:FormEvent<HTMLFormElement>){
    event.preventDefault()
    if(!config)return
    const form=new FormData(event.currentTarget)
    setSaving(true)
    try {
      const saved=await mutate<Config>('/respuestas-incidentes/configuracion',{revision_esperada:config.revision_config,
        wip_activo:form.has('activo'),limite_wip:Number(form.get('limite'))},'PUT')
      setConfig({...config,...saved})
      setError('')
    } catch(failure) {setError((failure as Error).message)}
    finally {setSaving(false)}
  }
  return <section className="space-y-4">
    <div className="flex justify-between flex-wrap gap-3"><h2 className="font-semibold text-xl">{mine?'Mis acciones':'Tablero de respuesta'}</h2>
      {admin&&<button className="btn-secondary" aria-pressed={filter.mias} onClick={()=>{
        setLoading(true);setDepths({});setFilter({...filter,mias:!filter.mias})
      }}>{filter.mias?'Todas las acciones':'Mis acciones'}</button>}
      {config&&<span className="badge">{config.wip_activo?'Límite WIP '+config.limite_wip:'Sin límite WIP'}</span>}</div>
    <form onSubmit={change} className="response-filters panel grid">
      {!incident&&<label>Incidente<input className={input} name="incidente" placeholder="Identificador UUID"/></label>}
      {admin&&!mine&&<label>Responsable<select className={input} name="responsable"><option value="">Todos</option>
        {people.map(person=><option value={person.id_usuario} key={person.id_usuario}>{person.nombre_usuario}</option>)}</select></label>}
      <label>Estado<select className={input} name="estado"><option value="">Todos</option>
        {Object.entries(actionStates).map(([key,label])=><option key={key} value={key}>{label}</option>)}</select></label>
      <label>Prioridad<select className={input} name="prioridad"><option value="">Todas</option>
        {Object.entries(priorities).map(([key,label])=><option key={key} value={key}>{label}</option>)}</select></label>
      <label>Procedencia<select className={input} name="origen"><option value="">Todas</option>
        {Object.entries(origins).map(([key,label])=><option key={key} value={key}>{label}</option>)}</select></label>
      <label>Vencimiento<select className={input} name="vencimiento"><option value="">Todos</option>
        <option value="vencida">Vencida</option><option value="proxima">Próxima</option><option value="sin_fecha">Sin fecha</option></select></label>
      <button className="btn-secondary" disabled={saving}>Aplicar filtros</button>
    </form>
    {admin&&people.some(person=>person.carga!==undefined)&&<details className="panel p-3"><summary>Carga por responsable</summary>
      <ul className="mt-2">{people.map(person=><li key={person.id_usuario}>{person.nombre_usuario} · {person.carga} abiertas · {person.en_curso} en curso</li>)}</ul>
    </details>}
    {admin&&!incident&&config?.automatizacion_disponible&&<HistoricalDrafts enabled={!!config.generacion_habilitada}/>}
    {admin&&config&&!incident&&<details className="panel p-3"><summary>Configurar límite WIP</summary>
      <form key={config.revision_config} onSubmit={saveConfig} className="flex flex-wrap items-end gap-3 mt-2">
        <label><input type="checkbox" name="activo" defaultChecked={config.wip_activo}/> Límite activo</label>
        <label>Límite<input className={input} type="number" name="limite" min={1} max={10000} defaultValue={config.limite_wip} required/></label>
        <button className="btn-secondary" disabled={saving}>Guardar capacidad</button>
      </form></details>}
    {error&&<div role="alert">{error} <button className="btn-secondary" onClick={()=>reload(value=>value+1)}>Reintentar</button></div>}
    {loading&&<p role="status" className="muted">Cargando acciones…</p>}
    <KanbanInteraction columns={columns} labels={lanes} allowed={allowed} preview={(action:Action)=>action.medida}
      onMove={(action,lane)=>setSelected({action,operation:moves(action,admin,actor)[lane]})}>
      {(active,board)=><div ref={board} className="safeguard-kanban response-kanban" aria-label="Kanban de respuesta">
        {columns.map(lane=><Column key={lane} lane={lane} active={active} allowed={allowed} busy={loading}
          page={{...pages[lane],items:pages[lane].items.filter(item=>!mine||item.id_responsable===actor)}} open={action=>setSelected({action})}
          more={()=>{setLoading(true);setDepths(values=>({...values,[lane]:(values[lane]??1)+1}))}}/>)}
      </div>}
    </KanbanInteraction>
    {selected&&(admin||selected.action.id_responsable===actor)&&<ActionEditor key={selected.action.id_accion} initial={selected.action} requested={selected.operation} people={people}
      onClose={()=>setSelected(undefined)} onSaved={()=>{if(onChanged)onChanged();else reload(value=>value+1)}}/>}
  </section>
}
