import {Link} from 'react-router-dom'
import type {Antecedent} from './model'

type ComparedAction={clave:string;medida:string;objetivo:string;eventos:string[];antecedente?:string|null}
export type ComparedDraft={vigente:boolean;estado:string;versiones:{version:number;propuesta:{plan?:{acciones:ComparedAction[]}}}[]}

const normalize=(value:string)=>value.normalize('NFD').replace(/\p{Diacritic}/gu,'').toLocaleLowerCase('es').trim()

export function SafeguardComparison({item,draft}:{item:Antecedent;draft?:ComparedDraft}){
  const cited=new Set(item.recomendacion.eventos?.map(String)??[])
  const version=draft?.versiones[0]
  const actions=version?.propuesta.plan?.acciones.filter(action=>
    !!item.id_salvaguarda&&action.antecedente===item.id_salvaguarda||action.eventos.some(id=>cited.has(id)))??[]
  return <div className="space-y-1 text-sm">
    {item.original&&<p>Salvaguarda #{item.original.codigo} · {item.original.estado.replaceAll('_',' ')} · {item.original.responsable??'Sin responsable'}</p>}
    {!!cited.size&&<p>Citas originales {Array.from(cited).map(id=>'#'+id).join(', ')}</p>}
    {item.recomendacion.validacion&&<p>{item.recomendacion.validacion}</p>}
    {item.id_salvaguarda&&<Link className="accent underline" to={'/salvaguardas?id='+item.id_salvaguarda}>Consultar historial original</Link>}
    {!!actions.length&&<ul className="space-y-1">{actions.map(action=>{
      const linked=!!item.id_salvaguarda&&action.antecedente===item.id_salvaguarda
      const sameTitle=!!item.recomendacion.salvaguarda&&normalize(item.recomendacion.salvaguarda)===normalize(action.medida)
      return <li key={action.clave}>{action.clave} · {action.medida} · {linked?'Vinculada a la propuesta':sameTitle?'Posible duplicado':'Citas compartidas'}
        <p className="muted">{action.objetivo}</p></li>
    })}</ul>}
    {version?.propuesta.plan&&actions.length===0&&<p className="muted">Sin correspondencia visible en la propuesta vigente. Revise si la medida es complementaria.</p>}
  </div>
}
