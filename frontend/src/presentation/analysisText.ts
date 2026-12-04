import terms from './analysisTerms.json'
import responseTerms from './responseTerms.json'

const rules = terms.map(([pattern, replacement]) => [new RegExp(pattern, 'gi'), replacement] as const)
const responseRules = responseTerms.map(([pattern, replacement]) => [new RegExp(pattern, 'gi'), replacement] as const)
const links = /((?:https?:\/\/|mailto:)\S+)/gi
const technicalKeys = new Set(['datos_originales','input','comando','stdout','stderr','valor','sensor','eventid',
  'instance_type','nombre_usuario','cowrie_session_id','url','href','sha256','snapshot'])

function replaceTerms(value:string, replacements:typeof rules):string {
  return replacements.reduce((current,[pattern,replacement]) => current.replace(pattern, match =>
    /^[A-ZÁÉÍÓÚÑ]/.test(match) ? replacement[0].toUpperCase()+replacement.slice(1) : replacement), value)
}

export function analysisText(value: string): string {
  return replaceTerms(value,rules).split(links).map((part,index)=>index%2?part:replaceTerms(part,responseRules)).join('')
}

export function analysisPresentation<T>(value:T):T {
  if(typeof value==='string')return analysisText(value) as T
  if(Array.isArray(value))return value.map(analysisPresentation) as T
  if(value&&typeof value==='object')return Object.fromEntries(Object.entries(value).map(([key,item])=>[
    key,technicalKeys.has(key)||key.startsWith('id_')?item:analysisPresentation(item),
  ])) as T
  return value
}

export function evidenceGrade(value:string):string {
  return value==='resultado_en_honeypot'?'resultado observado en el sistema monitoreado':analysisText(value.replaceAll('_',' '))
}
