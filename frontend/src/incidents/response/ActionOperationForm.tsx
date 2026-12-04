import {useState,type FormEvent} from 'react'
import {ActionEventPicker} from './ActionEventPicker'
import {operations,pathFor,type Action,type Operation,type Person} from './model'

const input='input w-full mt-1'
const justified=new Set<Operation>(['rechazar','devolver','cancelar'])
const results:Partial<Record<Operation,string>>={
  avanzar:'Descripción del avance', ejecutar:'Resultado de la ejecución', verificar:'Resultado de la verificación',
}

function EvidenceFields({action,disabled,additional=false}:{action:Action;disabled:boolean;additional?:boolean}) {
  const excluded=additional?new Set((action.ejecucion?.evidencia??[]).flatMap(item=>item.id_evento?[item.id_evento]:[])):undefined
  return <>
    <label className="block">Referencia documental externa
      <span className="block muted text-sm">Enlace o referencia a un informe, documento o registro externo que respalde el resultado de la actuación</span>
      <input className={input} name="referencia" minLength={8} maxLength={2000}/>
    </label>
    <ActionEventPicker path={pathFor(action.id_incidente)+'/acciones/'+action.id_accion} disabled={disabled} excluded={excluded}/>
  </>
}

export function ActionOperationForm({action,choices,requested,people,busy,disabled,onApply}:{
  action:Action;choices:Operation[];requested?:Operation;people:Person[];busy:boolean;disabled:boolean;
  onApply:(operation:Operation,data?:FormData)=>void;
}) {
  const [selection,setSelection]=useState(requested)
  const operation=selection&&choices.includes(selection)?selection:choices.length===1?choices[0]:undefined
  const [evidenceMissing,setEvidenceMissing]=useState(false)
  const [assignee,setAssignee]=useState(action.id_responsable??'')
  const resultLabel=operation&&results[operation]
  const cancelStarted=operation==='cancelar'&&['en_curso','ejecutada'].includes(action.estado)
  const label=(choice:Operation)=>choice==='asignar'&&action.id_responsable?'Reasignar responsable':operations[choice]

  function submit(event:FormEvent<HTMLFormElement>){
    event.preventDefault()
    if(!operation||disabled||busy)return
    const data=new FormData(event.currentTarget)
    if(operation==='ejecutar'&&!String(data.get('referencia')??'').trim()&&!data.has('eventos')){
      setEvidenceMissing(true)
      return
    }
    setEvidenceMissing(false)
    onApply(operation,data)
  }

  return <div className="space-y-3 border-t line pt-3">
    {(choices.length>1||operation==='iniciar')&&<div className="flex flex-wrap gap-2">
      {choices.map(choice=><button type="button" key={choice} className="btn-secondary"
        disabled={busy||disabled} aria-pressed={choice==='iniciar'?undefined:operation===choice}
        onClick={()=>{setEvidenceMissing(false);if(choice==='iniciar')onApply(choice);else setSelection(choice)}}>
        {choice==='iniciar'&&busy?'Guardando…':label(choice)}
      </button>)}
    </div>}
    {operation&&operation!=='iniciar'&&<form key={operation} onSubmit={submit} className="space-y-3">
      {operation==='asignar'&&<>
        <label className="block">Responsable<select className={input} name="responsable" required value={assignee}
          onChange={event=>setAssignee(event.target.value)}>
          <option value="">Seleccione</option>{people.map(person=><option value={person.id_usuario} key={person.id_usuario}>{person.nombre_usuario}</option>)}
        </select></label>
        <label className="block">Vence<input type="date" name="vence_en" className={input} defaultValue={action.vence_en??''}/></label>
      </>}
      {(justified.has(operation)||operation==='asignar'&&action.id_responsable&&assignee!==action.id_responsable)&&<label className="block">{cancelStarted?'Justificación y actuaciones realizadas':'Justificación'}
        <textarea className={input} name="motivo" required minLength={8} maxLength={2000}/></label>}
      {resultLabel&&<label className="block">{resultLabel}
        <textarea className={input} name="resultado" required minLength={8} maxLength={2000}/></label>}
      {(operation==='avanzar'||operation==='ejecutar')&&<fieldset className="space-y-2">
        <legend>{operation==='ejecutar'?'Evidencia obligatoria. Cita un evento o añade una referencia documental externa.':'Evidencia opcional'}</legend>
        <EvidenceFields action={action} disabled={busy||disabled}/>
        {evidenceMissing&&<p role="alert">Añade una referencia documental externa o cita al menos un evento.</p>}
      </fieldset>}
      {operation==='verificar'&&<details className="space-y-2">
        <summary className="cursor-pointer">Añadir evidencias adicionales (opcional)</summary>
        <EvidenceFields action={action} disabled={busy||disabled} additional/>
      </details>}
      <button className="btn" disabled={busy||disabled}>{busy?'Guardando…':operation==='aprobar'?'Confirmar aprobación':label(operation)}</button>
    </form>}
  </div>
}
