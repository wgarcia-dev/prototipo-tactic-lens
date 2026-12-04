import assert from 'node:assert/strict'
import {readFile,mkdir} from 'node:fs/promises'
import {extname,join,resolve} from 'node:path'
import {createRequire} from 'node:module'

const require=createRequire(resolve('backend/report_renderer/package.json'))
const browser=await require('puppeteer').launch({headless:'shell',pipe:true})
const build=resolve('frontend/dist')
const origin='http://respuesta-tacticlens.invalid'
const incident='00000000-0000-4000-8000-000000000011'
const id='00000000-0000-4000-8000-000000000012'
const historicalId='00000000-0000-4000-8000-000000000013'
const historicalAnalysis='00000000-0000-4000-8000-000000000014'
const historicalSession='00000000-0000-4000-8000-000000000015'
const draftId='00000000-0000-4000-8000-000000000016'
const historicalPath='/incidentes/'+historicalId+'/respuesta'
const noticeId='00000000-0000-4000-8000-000000000017'
const previewRevision='b4'.repeat(32)
const base='/incidentes/'+incident+'/respuesta'
const auth={csrf_token:'fixture',usuario:{id_usuario:'fixture',nombres:'Analista',apellidos:'Demo',
  nombre_usuario:'analista',correo:'test@example.invalid',rol:'administrador'},etapa:'completa'}
const evaluation={decision:'incidente_confirmado',titulo:'Incidente sintético',resumen:'Cobertura de laboratorio.',
  severidad:'S2',prioridad:'media',revision_actual:1,revision_evaluacion:1,evidencia_verificable:true,
  evaluado_en:'2026-11-28T12:00:00Z',clasificacion:'actividad_sospechosa',evidencia_sha256:'a3'.repeat(32),
  evidencias:[],detalle:{},alcance:{sesiones:[],recursos_confirmados:[]},eventos:[],historial:[],
  sesiones:[],iocs:[],mitre:[],analisis:[],correlaciones:[],limites:{hay_mas:false}}
let plan={id_incidente:incident,id_respuesta:null,estado:'sin_respuesta',elegible:true,desactualizada:false,
  revision_evaluacion_actual:1,revision_plan:null,revision_respuesta:null,evaluacion:evaluation}
let action={id_accion:id,id_incidente:incident,incidente_titulo:evaluation.titulo,fase:'verificacion',estado:'propuesta',
  medida:'Verificar registro sintético',objetivo:'Comprobar el alcance',justificacion:'Evidencia de laboratorio',
  criterio_verificacion:'Comparar las actas',id_responsable:null,responsable:null,revision_accion:1,
  revision_validada:1,revision_evaluacion_actual:1,estado_respuesta:'en_respuesta',desactualizada:false}
const history={items:[{id_cambio:'1',operacion:'aprobar',motivo:'Motivo sintético completo',actor:'analista',
  creado_en:'2026-11-28T12:00:00Z',revision_evaluacion:1,detalle:{}}],cursor:null}
const proposedEvent='9223372036854775601'
const selectedEvent='9223372036854775602'
const executionReference='Acta externa de ejecución de prueba'
const citations=[{id_evento:proposedEvent,id_sesion:historicalSession,tipo_evento:'cowrie.session.connect',
  fecha_hora:evaluation.evaluado_en,descripcion:'Conexión de prueba',propuesta_inicial:true},
  {id_evento:selectedEvent,id_sesion:historicalSession,tipo_evento:'cowrie.command.input',
    fecha_hora:evaluation.evaluado_en,descripcion:'Entrada de prueba '+ 'x'.repeat(140),propuesta_inicial:false}]
const generated={id_borrador:draftId,estado:'disponible',vigente:true,historico:true,creado_en:evaluation.evaluado_en,
  versiones:[{version:1,creado_en:evaluation.evaluado_en,motivo:'Borrador generado por IA',decisiones:{},propuesta:{plan:{
    titulo:'Revisión de evidencia generada',objetivo:'Verificar los registros de prueba',resumen:'Se observó una interacción en el señuelo',
    alcance:'Sesión de laboratorio aislada',estrategia:'Contrastar el registro original',prioridad:'media',
    resultado_esperado:'Actividad documentada',criterio_resolucion:'Validar las referencias',criterio_cierre:'Documentar resultados',
    eventos:['123'],acciones:[{clave:'A1',fase:'investigacion',medida:'Revisar registro original',descripcion:'Contrastar evidencia',
      objetivo:'Confirmar el registro',justificacion:'Evento verificable',prioridad:'media',rol_sugerido:'indistinto',
      plazo_dias:1,dependencias:[],mitre:[],eventos:['123'],resultado_esperado:'Evidencia confirmada',criterio_verificacion:'Citar el registro'}]
  }}}]}
const pages=[]
const errors=[]
const network=[]
const draftOnly=process.argv.includes('--borradores')
const pointerOnly=process.argv.includes('--mouse')

async function dragToApproved(page){
  const handle='button[aria-label="Mover Verificar registro sintético"]'
  await page.focus(handle)
  await page.keyboard.press('Space')
  await page.waitForSelector('.kanban-preview',{timeout:7000})
  await page.keyboard.press('ArrowRight')
  await page.waitForSelector('.kanban-column[data-over="true"]',{timeout:7000})
  await page.keyboard.press('Space')
}

async function dragWithMouse(page){
  const handle=await page.$('button[aria-label="Mover Verificar registro sintético"]')
  const target=await page.$('[aria-label="Tarjetas de Aprobadas"]')
  await handle.scrollIntoView()
  const from=await handle.boundingBox(), to=await target.boundingBox()
  const x=from.x+from.width/2, y=from.y+from.height/2
  assert.equal(await handle.evaluate((el,x,y)=>el.contains(document.elementFromPoint(x,y)),x,y),true)
  await page.mouse.move(x,y)
  await page.mouse.down()
  await page.mouse.move(x+12,y,{steps:3})
  await page.waitForSelector('.kanban-preview',{timeout:7000})
  await page.mouse.move(to.x+to.width/2,to.y+25,{steps:10})
  await page.waitForSelector('.kanban-column[data-over="true"]',{timeout:7000})
  await page.mouse.up()
}
const draftList='/api'+historicalPath+'/borradores'
const draftDetail=draftList+'/'+draftId
const failedId='00000000-0000-4000-8000-000000000018'
let listUnavailable=false
let actionReadUnavailable=false
let draftFixture=generated
let transitions=0
let draftApprovals=0
let recoveries=0
let readNotices=0
let ownQueries=0
try {
  async function newPage(role='administrador'){
    const page=await browser.newPage()
    pages.push(page)
    page.on('pageerror',error=>errors.push(error.message))
    page.on('response',response=>{
      const path=new URL(response.url()).pathname
      if(path.startsWith(draftList))network.push([response.request().method(),path,response.status()])
    })
    await page.setViewport({width:1440,height:1000})
    await page.evaluateOnNewDocument(()=>{
      Object.defineProperty(document,'visibilityState',{get:()=> 'visible'})
      window.WebSocket=class extends EventTarget {
        static OPEN=1
        readyState=0
        constructor(){super();window.fixtureSocket=this;queueMicrotask(()=>{
          this.readyState=1;this.dispatchEvent(new Event('open'))
          this.onmessage?.({data:JSON.stringify({tipo:'listo',epoca:'fixture',revision:0})})
        })}
        send(){}
        close(){this.readyState=3}
      }
    })
    await page.setRequestInterception(true)
    page.on('request',async req=>{
      const url=new URL(req.url())
      if(url.origin!==origin)return req.abort()
      const path=url.pathname
      if(!path.startsWith('/api/')){
        const file=path.startsWith('/assets/')?join(build,path):join(build,'index.html')
        const contentType={'.html':'text/html','.js':'text/javascript','.css':'text/css'}[extname(file)]??'application/octet-stream'
        return req.respond({status:200,contentType,body:await readFile(file)})
      }
      let value={}
      if(path==='/api/sigma/estado')value={habilitado:true,version:'fixture',error:null,alertas:0,trabajos:{},severidades:{}}
      if(path==='/api/sigma/detecciones')value={items:[],hay_mas:false}
      if(path.endsWith('/sigma-pendiente'))value={detecciones:0,eventos:[]}
      if(path.endsWith('/relaciones'))value={items:[]}
      if(path==='/api/auth/me'||path==='/api/auth/csrf')value={...auth,usuario:{...auth.usuario,rol:role}}
      if(path==='/api/incidentes')value={items:[{...evaluation,id_incidente:incident,modalidades:['cowrie_shell'],
        actualizado_en:evaluation.evaluado_en}],cursor:null}
      if(path==='/api/incidentes/resumen')value={total:1,distribucion:[{decision:evaluation.decision,total:1}],retrospectiva_disponible:true}
      if(path==='/api/incidentes/retrospectiva'){
        if(req.method()==='POST'){
          assert.equal(req.headers()['x-csrf-token'],'fixture')
          assert.equal(JSON.parse(req.postData()).revision_vista_previa,previewRevision)
          recoveries+=1
          value={incidentes:[historicalId]}
        }else{
          value={revision_vista_previa:previewRevision,resumen:{analisis_revisados:2,sesiones_revisadas:2,
            recuperable_directamente:0,recuperable_con_revision:1,requiere_reevaluacion:1,sesion_ya_registrada:0,
            sin_indicios_suficientes:0,salvaguardas_con_citas_compatibles:1},sesiones:[],seleccion:[{
            id_analisis:historicalAnalysis,id_sesion:historicalSession,actividad_desde:'2026-11-22T08:00:00Z',
            modalidad:'cowrie_shell',estado:'recuperable_con_revision',salvaguardas:[]}]}
        }
      }
      if(path==='/api/incidentes/'+incident)value={...evaluation,id_incidente:incident}
      if(path==='/api/incidentes/'+historicalId)value={...evaluation,id_incidente:historicalId,
        decision:'actividad_sospechosa',titulo:'Actividad histórica de prueba',registrado_en:'2026-11-28T12:00:00Z',
        detalle:{retrospectiva:[{id_analisis:historicalAnalysis,base_evidencia:'recibos_y_citas',
          actividad_desde:'2026-11-22T08:00:00Z',actividad_hasta:'2026-11-22T08:10:00Z'}]}}
      if(path==='/api'+historicalPath)value={...plan,id_incidente:historicalId,estado:'sin_respuesta',id_respuesta:null,
        automatizacion_disponible:true,elegible:false,investigacion_preliminar:draftOnly,
        fases_preliminares_aprobables:draftOnly?['investigacion']:[],
        evaluacion:{...evaluation,decision:'actividad_sospechosa',titulo:'Actividad histórica de prueba'}}
      const failed={...generated,id_borrador:failedId,estado:'fallido',error_codigo:'estructura_invalida',versiones:[]}
      if(path===draftList){
        if(listUnavailable)return req.respond({status:500})
        value={items:draftOnly?[draftFixture,failed]:[draftFixture],generacion_habilitada:true}
      }
      if(path===draftDetail){
        if(req.method()==='PUT'){
          const body=JSON.parse(req.postData())
          assert.equal(body.revision_esperada,1)
          assert.equal('motivo' in body,false)
          draftFixture={...draftFixture,versiones:[{
            ...generated.versiones[0],version:2,actor:'administrador',
            motivo:'Propuesta de respuesta actualizada por el administrador',propuesta:{plan:body.plan},
          },generated.versiones[0]]}
        }
        value=draftOnly?{...draftFixture,acciones_aprobables:['A1']}:draftFixture
      }
      if(path===draftDetail+'/aprobar'){
        assert.equal(req.method(),'POST')
        assert.deepEqual(JSON.parse(req.postData()),{revision_evaluacion:1,revision_esperada:2,acciones:['A1']})
        draftApprovals+=1
        draftFixture={...draftFixture,estado:'aprobado'}
        value={acciones:{A1:id}}
      }
      if(path===draftList+'/'+failedId)value=failed
      if(path==='/api/respuestas-incidentes/avisos')value={items:recoveries?[{id_aviso:noticeId,id_incidente:historicalId,id_accion:null,
        titulo:'Borrador generado por IA',creado_en:evaluation.evaluado_en,leido_en:readNotices?evaluation.evaluado_en:null}]:[],
        no_leidos:recoveries&&!readNotices?1:0,hay_mas:false}
      if(path==='/api/respuestas-incidentes/avisos/'+noticeId+'/leer'){
        assert.equal(req.headers()['x-csrf-token'],'fixture')
        readNotices+=1;value={actualizados:1}
      }
      if(path==='/api'+base){
        if(req.method()==='POST'){
          assert.equal(req.headers()['x-csrf-token'],'fixture')
          const body=JSON.parse(req.postData())
          assert.equal(body.revision_evaluacion,1)
          assert.equal(body.objetivo,'Comprobar evidencia')
          plan={...plan,id_respuesta:'fixture-plan',estado:'en_respuesta',revision_respuesta:1,revision_plan:1,...body}
        }
        value=plan
      }
      if(path==='/api/respuestas-incidentes/responsables')value=[]
      if(path==='/api/respuestas-incidentes/configuracion')value={wip_activo:true,limite_wip:5,revision_config:1}
      if(path==='/api/respuestas-incidentes/acciones'){
        if(url.searchParams.get('mias')==='true')ownQueries+=1
        const states=url.searchParams.getAll('estado')
        value={items:!states.length||states.includes(action.estado)?[action]:[],cursor:null}
      }
      if(path==='/api'+base+'/acciones/'+id){
        if(actionReadUnavailable)return req.respond({status:500})
        value={...action,evidencia:action.ejecucion?.evidencia??[]}
      }
      if(path==='/api'+base+'/acciones/'+id+'/eventos-citables')value={items:citations,maximo:20}
      if(path.endsWith('/historial'))value=history
      if(path.endsWith('/transiciones')){
        const body=JSON.parse(req.postData())
        const expected=role==='administrador'?(action.estado==='ejecutada'?'verificar':'aprobar'):
          action.estado==='aprobada'?'iniciar':'ejecutar'
        assert.equal(body.operacion,expected)
        assert.equal(body.revision_esperada,action.revision_accion)
        assert.equal(body.motivo,null)
        if(expected==='ejecutar'){
          assert.deepEqual(body.eventos,[selectedEvent])
          assert.equal(body.referencia,executionReference)
          action={...action,ejecucion:{resultado:body.resultado,fecha:evaluation.evaluado_en,
            responsable:'Analista de prueba',documentado_por:'Analista de prueba',evidencia:[
              {id_evidencia:'20',id_evento:selectedEvent,id_sesion:historicalSession,tipo:'ejecucion',referencia:null},
              {id_evidencia:'21',id_evento:null,id_sesion:null,tipo:'ejecucion',referencia:executionReference},
            ]}}
          history.items.unshift({id_cambio:'2',id_accion:id,operacion:'ejecutar',motivo:'Ejecución documentada',
            actor:'analista',actuacion:action.medida,creado_en:evaluation.evaluado_en,
            detalle:{estado_anterior:'en_curso',estado:'ejecutada',resultado:body.resultado,eventos:body.eventos},
            eventos_citados:[citations[1]]})
        }
        if(expected==='verificar'){
          assert.equal(body.resultado,'Verificación satisfactoria de prueba')
          assert.deepEqual(body.eventos,[])
          assert.equal(body.referencia,null)
        }
        action={...action,estado:{aprobar:'aprobada',iniciar:'en_curso',ejecutar:'ejecutada',verificar:'verificada'}[expected],revision_accion:action.revision_accion+1}
        plan={...plan,revision_respuesta:plan.revision_respuesta+1}
        transitions+=1
        value=action
      }
      await req.respond({status:200,contentType:'application/json',body:JSON.stringify(value)})
      if(path.endsWith('/transiciones'))await Promise.all(pages.map(tab=>tab.evaluate(()=>{
        window.fixtureSocket.onmessage?.({data:JSON.stringify({
          tipo:'cambio',epoca:'fixture',revision:1,dominios:['respuesta_incidentes']})})
      })))
    })
    return page
  }
  const first=await newPage()
  const wait=(page,selector,phrase)=>page.waitForFunction((s,p)=>document.querySelector(s)?.textContent.includes(p),
    {timeout:7000},selector,phrase)
  const click=(page,text)=>page.evaluate(value=>Array.from(document.querySelectorAll('button'))
    .find(node=>node.innerText.trim()===value)?.click(),text)
  if(draftOnly){
    const change=revision=>first.evaluate(value=>window.fixtureSocket.onmessage?.({data:JSON.stringify({
      tipo:'cambio',epoca:'fixture',revision:value,dominios:['respuesta_incidentes'],
    })}),revision)
    await first.goto(origin+historicalPath)
    await wait(first,'main','Revisión de evidencia generada')
    await wait(first,'main','Se observó una interacción en el sistema monitoreado')
    assert.doesNotMatch(await first.$eval('main',node=>node.innerText),/\bhoneypot\b|\bseñuelo\b/i)
    listUnavailable=true
    await change(1)
    await wait(first,'[role=alert]','HTTP 500')
    await wait(first,'main','Revisión de evidencia generada')
    listUnavailable=false
    await change(2)
    await first.waitForSelector('[role=alert]',{hidden:true,timeout:7000})
    const draftSelect='select:has(option[value="'+draftId+'"])'
    await first.select(draftSelect,failedId)
    await wait(first,'main','La propuesta no cumple la estructura requerida')
    await first.select(draftSelect,draftId)
    await click(first,'Editar propuesta y responsables')
    await first.waitForSelector('label textarea[required][maxlength="200"]')
    await first.$eval('label textarea[required][maxlength="200"]',node=>node.select())
    await first.keyboard.type('Título revisado de prueba')
    assert.equal(await first.$('textarea[name=motivo]'),null)
    await click(first,'Guardar cambios')
    await first.waitForSelector('select:has(option[value="2"])',{timeout:7000})
    await wait(first,'main','Título revisado de prueba')
    await wait(first,'main','Propuesta de respuesta actualizada por el administrador')
    await first.select('select:has(option[value="2"])','1')
    await wait(first,'main','Revisión de evidencia generada')
    await wait(first,'main','Propuesta generada por IA')
    await first.select('select:has(option[value="2"])','2')
    const canApprove=()=>first.waitForFunction(()=>Array.from(document.querySelectorAll('button')).some(
      button=>button.textContent.trim()==='Aprobar selección'&&!button.disabled))
    await canApprove()
    assert.equal(await first.$('textarea[name=motivo]'),null)
    for(const [label,confirmation] of [['Rechazar propuesta','Confirmar rechazo'],
      ['Solicitar nueva propuesta','Confirmar nueva propuesta']]){
      await click(first,label)
      await first.waitForSelector('textarea[name=motivo][required]')
      await click(first,confirmation)
      assert.equal(await first.$eval('textarea[name=motivo]',field=>field.validity.valueMissing),true)
      await click(first,'Cancelar')
      await first.waitForSelector('textarea[name=motivo]',{hidden:true})
    }
    await first.evaluate(()=>{
      const approve=Array.from(document.querySelectorAll('button')).find(button=>button.textContent.trim()==='Aprobar selección')
      approve.click();approve.click()
    })
    await first.waitForFunction(()=>Array.from(document.querySelectorAll('option')).some(
      option=>option.textContent.includes('Propuesta aprobada')))
    assert.equal(draftApprovals,1)
    assert.ok(network.some(([method,path,status])=>method==='PUT'&&path===draftDetail&&status===200))
    const listStatuses=network.filter(([method,path])=>method==='GET'&&path===draftList).map(([, ,status])=>status)
    assert.ok(listStatuses.slice(listStatuses.indexOf(500)+1).includes(200)&&listStatuses.includes(500))
    assert.deepEqual(errors,[])
    console.log('DevTools GET',draftList,listStatuses.join(' → '),'· selección y PUT verificados · versiones 1 y 2 conservadas')
  }else{
  await first.goto(origin+'/incidentes')
  await wait(first,'table[aria-label=Incidentes]',evaluation.titulo)
  await first.locator('a[href="/incidentes/'+incident+'"]').click()
  await wait(first,'main','Abrir plan de respuesta')
  await first.locator('a[href="'+base+'"]').click()
  await wait(first,'main','Crear plan')
  await click(first,'Crear plan')
  await first.waitForSelector('textarea[name=objetivo]')
  await first.type('textarea[name=objetivo]','Comprobar evidencia')
  await first.type('textarea[name=alcance]','Alcance de prueba autorizado')
  await first.type('textarea[name=criterio_cierre]','Contrastar los resultados')
  await click(first,'Abrir plan de respuesta')
  await wait(first,'main','Tablero de respuesta')
  const second=await newPage()
  await second.goto(origin+'/respuesta-incidentes')
  await wait(second,'[aria-label="Tarjetas de Por decidir"]',action.medida)
  await wait(first,'[aria-label="Tarjetas de Por decidir"]',action.medida)
  await first.bringToFront()
  actionReadUnavailable=true
  await (pointerOnly?dragWithMouse(first):dragToApproved(first))
  await first.waitForSelector('dialog[open] button.btn',{timeout:7000})
  await wait(first,'dialog [role=alert]','No se pudo verificar la revisión actual')
  const confirmation='dialog button.btn'
  assert.equal(await first.$eval(confirmation,button=>button.disabled),true)
  actionReadUnavailable=false
  await first.evaluate(()=>window.fixtureSocket.onmessage?.({data:JSON.stringify({
    tipo:'cambio',epoca:'fixture',revision:2,dominios:['respuesta_incidentes'],
  })}))
  await first.waitForSelector('dialog [role=alert]',{hidden:true,timeout:7000})
  assert.equal(await first.$eval(confirmation,button=>button.disabled),false)
  assert.equal(await first.$('dialog textarea[name=motivo]'),null)
  await click(first,'Confirmar aprobación')
  await wait(second,'[aria-label="Tarjetas de Aprobadas"]',action.medida)
  assert.equal(transitions,1)
  await click(second,'Mis acciones')
  await wait(second,'h2','Mis acciones')
  await second.waitForFunction(()=>document.querySelector('button[aria-pressed=true]')?.innerText==='Todas las acciones')
  await first.goto(origin+'/incidentes')
  await wait(first,'main','Recuperar actividad histórica')
  await first.evaluate(()=>Array.from(document.querySelectorAll('summary')).find(n=>n.innerText==='Recuperar actividad histórica').click())
  await click(first,'Generar vista previa')
  await wait(first,'table[aria-label="Candidatos históricos"]',historicalAnalysis)
  await wait(first,'main','1 pendientes de reevaluación')
  assert.equal(recoveries,0)
  await first.type('details[open] textarea[name=motivo]','Recuperación histórica sintética')
  await click(first,'Registrar candidatos de esta vista previa')
  await first.waitForSelector('a[href="/incidentes/'+historicalId+'"]')
  assert.equal(recoveries,1)
  await first.click('a[href="/incidentes/'+historicalId+'"]')
  await wait(first,'main','Actividad original')
  await wait(first,'main','Registro del incidente')
  await first.click('a[href="'+historicalPath+'"]')
  await wait(first,'main','Revisión de evidencia generada')
  assert.equal(await first.evaluate(()=>Array.from(document.querySelectorAll('button')).some(item=>item.innerText==='Aprobar selección')),false)
  await first.evaluate(()=>window.fixtureSocket.onmessage?.({data:JSON.stringify({tipo:'cambio',epoca:'fixture',revision:5,dominios:['avisos_incidentes']})}))
  await first.waitForSelector('button[aria-label="Notificaciones. 1 sin leer"]')
  const headingTop=()=>first.$eval('main h1',node=>node.getBoundingClientRect().top)
  const beforeInbox=await headingTop()
  await first.click('button[aria-label="Notificaciones. 1 sin leer"]')
  await wait(first,'[aria-label="Historial de notificaciones"]','Propuesta generada por IA')
  assert.equal(await headingTop(),beforeInbox,'Opening notifications moved the page heading')
  await click(first,'Marcar como leída')
  await first.waitForSelector('button[aria-label="Notificaciones. 0 sin leer"]')
  assert.equal(readNotices,1)
  await first.keyboard.press('Escape')
  await first.waitForSelector('#notification-history',{hidden:true})
  assert.ok(ownQueries>0)
  const analyst=await newPage('analista')
  await analyst.goto(origin+'/respuesta-incidentes')
  await wait(analyst,'h2','Mis acciones')
  await wait(analyst,'[aria-label="Tarjetas de Aprobadas"]','Sin tarjetas')
  assert.equal(await analyst.$('select[name=responsable]'),null)
  action={...action,id_responsable:auth.usuario.id_usuario}
  await analyst.evaluate(()=>window.fixtureSocket.onmessage?.({data:JSON.stringify({
    tipo:'cambio',epoca:'fixture',revision:20,dominios:['respuesta_incidentes'],
  })}))
  await wait(analyst,'[aria-label="Tarjetas de Aprobadas"]',action.medida)
  await analyst.click('[aria-label="Tarjetas de Aprobadas"] .kanban-card-main')
  await analyst.waitForFunction(()=>Array.from(document.querySelectorAll('dialog button'))
    .some(button=>button.textContent.trim()==='Iniciar'&&!button.disabled))
  assert.equal(await analyst.$('dialog textarea[name=motivo]'),null)
  await click(analyst,'Iniciar')
  await wait(analyst,'[aria-label="Tarjetas de En curso"]',action.medida)
  assert.equal(transitions,2)
  const checkReference=async page=>{
    await wait(page,'dialog form','Referencia documental externa')
    const field=await page.$eval('dialog input[name=referencia]',element=>({
      label:element.labels[0].textContent,required:element.required,
    }))
    assert.match(field.label,/Enlace o referencia a un informe, documento o registro externo que respalde el resultado de la actuación/)
    assert.equal(field.required,false)
    assert.equal(await page.$('dialog input[type=search]'),null)
  }
  action={...action,criterio_verificacion:'https://example.invalid/'+ 'x'.repeat(250)}
  await analyst.click('[aria-label="Tarjetas de En curso"] .kanban-card-main')
  await analyst.waitForFunction(()=>Array.from(document.querySelectorAll('dialog button'))
    .some(button=>button.textContent.trim()==='Documentar ejecución'&&!button.disabled))
  await click(analyst,'Registrar avance')
  await checkReference(analyst)
  await analyst.setViewport({width:320,height:700})
  await click(analyst,'Documentar ejecución')
  await checkReference(analyst)
  await analyst.type('dialog textarea[name=resultado]','Resultado de ejecución comprobado')
  await analyst.click('dialog form button.btn')
  await wait(analyst,'dialog [role=alert]','al menos un evento')
  await analyst.click('dialog form details summary')
  await wait(analyst,'[aria-label="Eventos citables"]','Propuesta inicial')
  await wait(analyst,'[aria-label="Eventos citables"]','Entrada de prueba')
  assert.equal(await analyst.$('dialog input[type=search]'),null)
  assert.equal(await analyst.$$('dialog [aria-label="Eventos citables"] input:checked').then(items=>items.length),0)
  const options=await analyst.$$('dialog [aria-label="Eventos citables"] input[type=checkbox]')
  assert.equal(options.length,2)
  for(const option of options)await option.click()
  assert.equal(await analyst.$$('dialog input[name=eventos]').then(items=>items.length),2)
  assert.ok(await analyst.$('dialog [aria-label="Eventos citables"] a[href$="?evento='+selectedEvent+'"]'))
  const overflows=await analyst.$$eval('dialog[open], dialog .safeguard-drawer-content, dialog fieldset, dialog ul',
    panels=>panels.filter(panel=>panel.scrollWidth>panel.clientWidth+1).map(panel=>panel.className))
  assert.deepEqual(overflows,[],'El panel de actuación desborda a 320 px')
  await analyst.click('dialog button[aria-label="Quitar evento '+proposedEvent+'"]')
  await analyst.type('dialog input[name=referencia]',executionReference)
  await analyst.click('dialog form button.btn')
  await wait(analyst,'[aria-label="Tarjetas de Por verificar"]',action.medida)
  await analyst.click('[aria-label="Tarjetas de Por verificar"] .kanban-card-main')
  await wait(analyst,'dialog','Resultado de ejecución comprobado')
  assert.ok(await analyst.$('dialog [aria-label="Eventos citados en esta operación"] a[href$="?evento='+selectedEvent+'"]'))
  assert.equal(transitions,3)
  await first.goto(origin+'/respuesta-incidentes')
  await wait(first,'[aria-label="Tarjetas de Por verificar"]',action.medida)
  await first.click('[aria-label="Tarjetas de Por verificar"] .kanban-card-main')
  await first.waitForFunction(()=>Array.from(document.querySelectorAll('dialog button'))
    .some(button=>button.textContent.trim()==='Verificar'&&!button.disabled))
  await wait(first,'[aria-label="Ejecución documentada"]','Resultado de ejecución comprobado')
  await wait(first,'[aria-label="Ejecución documentada"]','Analista de prueba')
  await wait(first,'[aria-label="Ejecución documentada"]',executionReference)
  assert.ok(await first.$('[aria-label="Ejecución documentada"] time[datetime="'+evaluation.evaluado_en+'"]'))
  assert.ok(await first.$('[aria-label="Evidencias originales de ejecución"] a[href$="?evento='+selectedEvent+'"]'))
  await wait(first,'dialog','Criterio de verificación')
  for(const operation of ['Devolver a aprobadas','Cancelar']){
    await click(first,operation)
    await first.waitForSelector('dialog form textarea[name=motivo][required]')
    assert.equal(await first.$('dialog form :is(input[name=referencia],textarea[name=resultado])'),null)
  }
  await click(first,'Verificar')
  await first.waitForSelector('dialog form textarea[name=resultado][required]')
  assert.deepEqual(await first.$$eval('dialog form [required]',fields=>fields.map(field=>field.name)),['resultado'])
  const optional='dialog form > details'
  assert.equal(await first.$eval(optional,section=>section.open),false)
  await first.click(optional+' > summary')
  await first.click(optional+' details summary')
  await wait(first,'dialog [aria-label="Eventos citables"]',proposedEvent)
  assert.equal(await first.$('dialog [aria-label="Eventos citables"] a[href$="?evento='+selectedEvent+'"]'),null)
  await first.click(optional+' > summary')
  await first.type('dialog textarea[name=resultado]','Verificación satisfactoria de prueba')
  await first.click('dialog form button.btn')
  await wait(first,'[aria-label="Tarjetas de Finalizadas"]',action.medida)
  assert.equal(transitions,4)
  assert.deepEqual(errors,[])
  await mkdir('.local/screenshots',{recursive:true})
  await first.goto(origin+'/respuesta-incidentes')
  await wait(first,'main','Tablero de respuesta')
  await first.screenshot({path:'.local/screenshots/response-desktop.png',fullPage:true})
  await first.setViewport({width:390,height:844})
  await first.screenshot({path:'.local/screenshots/response-mobile.png',fullPage:true})
  assert.equal(await first.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),true,'Mobile horizontal overflow')
  console.log(`Chromium: Kanban (${pointerOnly?'mouse':'teclado'}), sincronización, Mis acciones, recuperación histórica, borrador y campana.`)
  }
} finally {
  await browser.close()
}
