import {Link} from 'react-router-dom'

export type Assessment = {
  metodologia:string; clasificacion:string; estado:string; severidad:string;
  prioridad_triaje:string|null; fundamento_prioridad:string; snapshot_sha256:string;
  automatica?:{fundamento:string; decision_recomendada:string; eventos:string[]; recursos:string[];
    clasificacion?:string; severidad?:string; prioridad?:string|null};
  eventos?:string[]; eventos_evaluados:number; origen?:string; generado_en:string;
  criterios:{criterio:string; descripcion:string; cumplido:boolean; eventos:string[]}[];
  limitaciones:string[];
  revisiones:{decision:string; severidad:string; justificacion:string; criterio_incidente:string;
    impacto:string; alcance:string; responsable:string; medidas:string; estado:string;
    criterio_cierre:string; revisado_en:string; revisado_por:string; eventos:string[]}[];
}

export function IncidentAssessment({id,session,initial}:{id:string;session:string;initial?:Assessment}) {
  return <section className="panel p-4 space-y-3" aria-label="Evaluación del incidente">
    <h3 className="font-semibold">Evaluación del incidente</h3>
    <p className="muted text-sm">La clasificación, confirmación y revisión se registran en el expediente de incidentes. El tratamiento y cierre se realizan en su plan de respuesta.</p>
    <Link className="btn-secondary inline-flex" to={'/incidentes?'+new URLSearchParams({id_sesion:session,analisis:id})}>Abrir expediente de incidentes</Link>
    {!!initial?.revisiones.length&&<details><summary className="cursor-pointer text-sm">Revisiones históricas del análisis</summary>
      <p className="muted text-xs mt-2">Registro histórico conservado. Estas decisiones no sustituyen la evaluación vigente del expediente.</p>
      {initial.revisiones.map((review,index)=><article className="border-t line mt-3 pt-3 text-sm" key={index}>
        <strong>Revisión {index+1} · {review.decision.replaceAll('_',' ')}</strong>
        <p>{review.justificacion}</p><p className="muted">{review.estado.replaceAll('_',' ')} · {review.revisado_en}</p>
      </article>)}
    </details>}
  </section>
}
