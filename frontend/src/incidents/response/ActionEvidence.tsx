import {Link} from 'react-router-dom'
import {eventEvidencePath} from '../../analysis/ioc/iocEvidence'
import {dateTime,type Execution} from './model'

export const evidenceLabels:Record<string,string>={
  propuesta:'Evidencia propuesta inicialmente',ratificacion:'Evidencia ratificada',avance:'Evidencia del avance',
  ejecucion:'Evidencia de ejecución',verificacion:'Evidencia de verificación',cancelacion:'Evidencia de cancelación',
}

export function EvidenceLink({event,session,newTab=false}:{event:string;session:string;newTab?:boolean}) {
  return <Link className="accent underline" to={eventEvidencePath(session,event)}
    target={newTab?'_blank':undefined} rel={newTab?'noopener noreferrer':undefined}>Evento #{event}</Link>
}

export function ExecutionEvidence({execution}:{execution:Execution|null|undefined}) {
  if(!execution)return <p className="muted">No hay una ejecución documentada para esta actuación.</p>
  return <section className="panel p-3 space-y-2" aria-label="Ejecución documentada">
    <h3 className="font-semibold">Ejecución documentada</h3>
    <dl className="text-sm space-y-1">
      <div><dt className="font-semibold">Resultado de la ejecución</dt><dd className="whitespace-pre-wrap">{execution.resultado??'Sin resultado registrado'}</dd></div>
      <div><dt className="inline font-semibold">Responsable </dt><dd className="inline">{execution.responsable??'Sin responsable registrado'}</dd></div>
      {execution.documentado_por&&execution.documentado_por!==execution.responsable&&
        <div><dt className="inline font-semibold">Documentó </dt><dd className="inline">{execution.documentado_por}</dd></div>}
      <div><dt className="inline font-semibold">Fecha de ejecución </dt><dd className="inline"><time dateTime={execution.fecha}>{dateTime(execution.fecha)}</time></dd></div>
    </dl>
    {execution.evidencia.length>0?<ul className="space-y-1 text-sm" aria-label="Evidencias originales de ejecución">
      {execution.evidencia.map(item=><li key={item.id_evidencia}>
        {item.id_evento&&item.id_sesion?<EvidenceLink event={item.id_evento} session={item.id_sesion} newTab/>:
          <><strong>Referencia documental externa</strong> · {item.referencia}</>}
      </li>)}
    </ul>:<p className="muted text-sm">La ejecución carece de evidencias registradas.</p>}
  </section>
}
