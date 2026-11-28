"""Real PostgreSQL, rollback-only synthetic fixtures, no shell/network/model execution."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sys
from unittest import TestCase
from uuid import UUID, uuid4
from unittest.mock import patch

from dotenv import load_dotenv
from sqlalchemy import MetaData, Table, select, func
from backend.db import database_engine
from backend.detection.postgres import compile_rules, evaluate, RULES
from backend.detection.incident_policy import Policy, identify
from backend.detection.service import initialize, discover, process
from tacticlens_sigma.pipeline import analyze
from tacticlens_sigma.loader import load_events


class SigmaPostgresTests(TestCase):
    @classmethod
    def setUpClass(cls):
        load_dotenv('.env')
        cls.engine=database_engine()
        cls.compiled=compile_rules()
        metadata=MetaData()
        names=('evento','sesion','sigma_version','sigma_trabajo','sigma_deteccion','sigma_evidencia','sigma_alerta',
               'sigma_incidente','incidente','incidente_evaluacion','incidente_sesion','incidente_evidencia','incidente_analisis')
        cls.tables={n:Table(n,metadata,schema='honeypot',autoload_with=cls.engine) for n in names}
        cls.sensor=UUID(os.environ['HONEYPOT_ID'])

    @classmethod
    def tearDownClass(cls):
        cls.engine.dispose()

    def setUp(self):
        self.conn=self.engine.connect()
        self.tx=self.conn.begin()
        self.addCleanup(self.conn.close)
        self.addCleanup(self.tx.rollback)

    def assert_parity(self,records):
        expected=analyze(records,RULES)['detections']
        actual,_=evaluate(self.conn,records,self.compiled)
        signature=lambda ds: sorted((d['rule_id'],sorted(d['event_ids']),d['severity']) for d in ds)
        self.assertEqual(signature(actual),signature(expected))
        return actual

    def test_real_private_corpus_matches_sqlite(self):
        path=RULES.parent/'data/cowrie_events.json'
        if not path.exists():
            self.skipTest('Private real corpus absent')
        self.assertEqual(len(self.assert_parity(load_events(path))),10)

    def test_verified_hash_requires_external_provenance_and_transfer(self):
        from dataclasses import replace
        catalog=[{'sha256':'ab'*32,'verified':True,'source':'synthetic-fixture',
                  'reference':'fixture-only','verified_at':'2099-01-01T00:00:00+00:00'}]
        records=[{'id_evento':'1','id_sesion':'fixture','id_honeypot':'fixture','instance_type':'shell',
                  'eventid':'cowrie.session.file_download','timestamp':'2099-01-01T00:00:00+00:00',
                  'shasum':'ab'*32,'verified_malware':True}]
        without,_=evaluate(self.conn,records,self.compiled)
        self.assertFalse(any(d['verified_ioc'] for d in without))
        with_catalog,_=evaluate(self.conn,records,replace(self.compiled,catalog=catalog))
        self.assertTrue(any(d['verified_ioc'] and d['severity']=='critical' for d in with_catalog))
        self.assertEqual(len(identify(with_catalog,[],Policy())),1)
        records[0]['eventid']='cowrie.log.closed'
        terminal,_=evaluate(self.conn,records,replace(self.compiled,catalog=catalog))
        self.assertFalse(any(d['verified_ioc'] for d in terminal))

    def test_all_synthetic_scenarios_three_modes_match_sqlite(self):
        sys.path.insert(0,str(RULES.parent))
        try:
            from exercises.catalog import catalog
            from exercises.replay import build_replay
            plans=[]
            for mi,mode in enumerate(('shell','proxy','llm')):
                for ci,case in enumerate(catalog('TL-'+'a'*20)):
                    plans.append({'case':case,'marcador':f'TL-{mi:010d}{ci:010d}','modalidad':mode})
            events,_,_=build_replay(plans)
            self.assertEqual(len(events),99)
            self.assertEqual(len(self.assert_parity(events)),78)
        finally:
            sys.path.pop(0)

    def telemetry(self, commands, mode='shell', offset=0):
        when=datetime(2099,1,1,tzinfo=timezone.utc)+timedelta(seconds=offset)
        session=self.tables['sesion']
        sid=self.conn.scalar(session.insert().values(id_honeypot=self.sensor,cowrie_session_id=uuid4().hex,
            fecha_inicio=when,ip_origen='192.0.2.123').returning(session.c.id_sesion))
        event=self.tables['evento']
        ids=[]
        for i,command in enumerate(commands):
            ids.append(self.conn.scalar(event.insert().values(id_sesion=sid,numero_secuencia=i+1,
                tipo_evento='cowrie.command.input',fecha_hora=when+timedelta(seconds=i),
                datos_originales={'eventid':'cowrie.command.input','input':command,'password':'synthetic-secret'},
                procedencia_cowrie={'estado':'verificada','modalidad':'cowrie_'+mode})
                .returning(event.c.id_evento)))
        return sid,ids

    def test_persistence_idempotence_candidate_and_evidence(self):
        initialize(self.conn,self.tables,[self.sensor],self.compiled)
        sid,ids=self.telemetry(['cat /etc/shadow','sudo id'])
        discover(self.conn,self.tables,[self.sensor],self.compiled)
        for _ in range(2):
            for eid in ids:
                process(self.conn,self.tables,[self.sensor],{'cowrie_shell':self.sensor},self.compiled,eid,Policy())
        detections=self.tables['sigma_deteccion']
        results=self.conn.scalars(select(detections.c.resultado)).all()
        self.assertEqual(len(results),2)
        self.assertNotIn('synthetic-secret',json.dumps(results))
        self.assertEqual(self.conn.scalar(select(func.count()).select_from(self.tables['sigma_alerta'])),2)
        self.assertEqual(self.conn.scalar(select(func.count()).select_from(self.tables['incidente'])),1)
        revision=self.conn.execute(select(self.tables['incidente_evaluacion'])).mappings().one()
        self.assertEqual(revision.decision,'actividad_sospechosa')
        self.assertIsNone(revision.severidad)
        self.assertEqual(revision.detalle['sigma']['severidad'],'high')
        self.assertIsNone(revision.detalle['impacto_confirmado'])
        self.assertEqual(self.conn.scalar(select(func.count()).select_from(self.tables['incidente_evidencia'])),2)
        event=self.tables['evento']
        critical=self.conn.scalar(event.insert().values(id_sesion=sid,numero_secuencia=3,
            tipo_evento='cowrie.command.input',fecha_hora=datetime(2099,1,1,0,0,2,tzinfo=timezone.utc),
            datos_originales={'input':'rm -rf /'},
            procedencia_cowrie={'estado':'verificada','modalidad':'cowrie_shell'}).returning(event.c.id_evento))
        process(self.conn,self.tables,[self.sensor],{'cowrie_shell':self.sensor},self.compiled,critical,Policy())
        evaluation=self.tables['incidente_evaluacion']
        latest=self.conn.execute(select(evaluation).order_by(evaluation.c.revision_evaluacion.desc()).limit(1)).mappings().one()
        self.assertEqual(latest.prioridad,'inmediata')
        self.assertIsNone(latest.severidad)

    def test_isolated_rule_never_creates_incident(self):
        initialize(self.conn,self.tables,[self.sensor],self.compiled)
        _,ids=self.telemetry(['cat /etc/shadow'])
        process(self.conn,self.tables,[self.sensor],{'cowrie_shell':self.sensor},self.compiled,ids[0],Policy())
        self.assertEqual(self.conn.scalar(select(func.count()).select_from(self.tables['incidente'])),0)
        self.assertEqual(self.conn.scalar(select(func.count()).select_from(self.tables['sigma_alerta'])),1)

    def test_repeated_rule_groups_alert_but_preserves_each_event(self):
        initialize(self.conn,self.tables,[self.sensor],self.compiled)
        _,ids=self.telemetry(['cat /etc/shadow','cat /etc/shadow'])
        discover(self.conn,self.tables,[self.sensor],self.compiled)
        process(self.conn,self.tables,[self.sensor],{'cowrie_shell':self.sensor},self.compiled,ids[0],Policy())
        self.assertEqual(self.conn.scalar(select(func.count()).select_from(self.tables['sigma_deteccion'])),2)
        self.assertEqual(self.conn.scalar(select(func.count()).select_from(self.tables['sigma_alerta'])),1)
        self.assertEqual(self.conn.scalar(select(func.count()).select_from(self.tables['incidente'])),0)

    def test_baseline_and_late_commit_discovery_use_receipts(self):
        _,old=self.telemetry(['id'])
        initialize(self.conn,self.tables,[self.sensor],self.compiled)
        _,new=self.telemetry(['whoami'],offset=600)
        discover(self.conn,self.tables,[self.sensor],self.compiled)
        job=self.tables['sigma_trabajo']
        rows=dict(self.conn.execute(select(job.c.id_evento,job.c.estado).where(job.c.id_evento.in_(old+new))).all())
        self.assertEqual(rows[old[0]],'omitido')
        self.assertEqual(rows[new[0]],'pendiente')

    def test_same_ip_different_sessions_not_enough(self):
        ds=[dict(detection_id=str(i),rule_id=str(i),severity='high',kind='event',event_ids=[str(i)],
                 timestamp=f'2099-01-01T00:00:0{i}+00:00',session_ids=[str(i)]) for i in range(2)]
        self.assertEqual(identify(ds,[],Policy()),[])

    def test_cross_mode_hash_relation_keeps_transfer_evidence(self):
        ds=[dict(detection_id=str(i),rule_id=str(i),severity='high',kind='event',event_ids=[str(i)],
                 timestamp=f'2099-01-01T00:00:0{i}+00:00',session_ids=[str(i)]) for i in range(2)]
        events=[{'id_evento':10+i,'id_sesion':str(i),'tipo_evento':'cowrie.session.file_download',
                 'modalidad':mode,'fecha_hora':datetime(2099,1,1,0,0,i,tzinfo=timezone.utc),
                 'datos_originales':{'shasum':'ab'*32}} for i,mode in enumerate(('cowrie_shell','cowrie_proxy'))]
        groups=identify(ds,events,Policy())
        self.assertEqual(len(groups),1)
        self.assertEqual({eid for d in groups[0] for eid in d['related_event_ids']},{'10','11'})


from test_auth import AuthFixture
from backend.api import app


class SigmaApiTests(AuthFixture):
    def setUp(self):
        super().setUp()
        self.compiled=compile_rules()
        self.conn,self.tables,self.sensor=self.connection,app.state.tables,app.state.honeypot_id
        initialize(self.conn,self.tables,[self.sensor],self.compiled)
        setting=patch.dict(os.environ,{'SIGMA_ENABLED':'true'})
        setting.start(); self.addCleanup(setting.stop)
        rules=patch.object(app.state,'sigma_rules',self.compiled,create=True)
        rules.start(); self.addCleanup(rules.stop)

    telemetry=SigmaPostgresTests.telemetry

    def test_new_alert_queues_one_email_and_renders_session_link(self):
        from backend.detection.service import tick
        from backend.auth.notifications import message_for
        from starlette.requests import Request
        admin,*_=self.enroll(850007,admin=True)
        sid,_=self.telemetry(['sudo id','sudo id'])
        for _ in range(2):
            self.assertTrue(tick(app,self.compiled,Policy()))
        q,a=self.tables['auth_notificacion'],self.tables['auth_auditoria']
        row=self.conn.execute(select(q).join(a,q.c.id_auditoria==a.c.id_auditoria).where(
            a.c.tipo=='sigma_alerta_correo',a.c.id_usuario==admin)).mappings().one()
        request=Request({'type':'http','app':app,'headers':[]})
        _,subject,body,_=message_for(self.conn,request,row)
        self.assertIn('high',subject)
        self.assertIn('/sesiones/'+str(sid)+'#sigma',body)

    def test_prepare_versions_policy_and_filters_validate_dates(self):
        from backend.detection.service import prepare
        with patch.dict(os.environ,{'SIGMA_HASH_CATALOG':'','SIGMA_RISK_WEIGHTS':'{}'}):
            compiled,policy=prepare(app)
        self.assertEqual(len(compiled.rules),16)
        self.assertNotEqual(compiled.version,self.compiled.version)
        self.enroll(850005,admin=True)
        reply=self.client.get('/api/incidentes?desde=2026-11-29&hasta=2026-11-28')
        self.assertEqual(reply.status_code,422,reply.text)
        self.assertEqual(self.client.get('/api/incidentes?desde=2099-01-01&clasificacion=sigma').status_code,200)
        self.assertEqual(self.client.get('/api/incidentes/resumen').status_code,200)

    def test_routes_require_auth_and_replay_requires_admin(self):
        self.assertEqual(self.client.get('/api/sigma/detecciones').status_code,401)
        self.enroll(850001)
        self.assertEqual(self.client.get('/api/sigma/estado').status_code,200)
        sid,_=self.telemetry(['id'])
        response=self.client.post('/api/sigma/reprocesar',json={'id_sesion':str(sid),'motivo':'Revisión de prueba sintética'})
        self.assertEqual(response.status_code,403,response.text)
        body={'revision_esperada':1,'motivo':'Revisión sintética de permisos'}
        self.assertEqual(self.client.post(f'/api/incidentes/{uuid4()}/incorporar-sigma',json=body).status_code,403)
        self.assertEqual(self.client.post(f'/api/incidentes/{uuid4()}/relaciones/'+('a'*64),
            json={**body,'estado':'aceptada'}).status_code,403)

    def test_admin_replay_is_bounded_audited_and_idempotent(self):
        self.enroll(850002,admin=True)
        sid,ids=self.telemetry(['cat /etc/shadow','sudo id'])
        for _ in range(2):
            result=self.client.post('/api/sigma/reprocesar',json={'id_sesion':str(sid),'motivo':'Revisión de prueba sintética'})
            self.assertEqual(result.status_code,202,result.text)
        jobs=self.tables['sigma_trabajo']
        self.assertEqual(self.conn.scalar(select(func.count()).select_from(jobs).where(jobs.c.id_evento.in_(ids))),2)
        self.assertEqual(self.client.get('/api/sigma/detecciones?id_sesion='+str(sid)).status_code,200)
        self.assertEqual(self.client.post('/api/sigma/reprocesar',json={'id_sesion':str(uuid4()),'motivo':'Revisión de prueba sintética'}).status_code,404)

    def test_new_sigma_evidence_preserves_human_revision_and_response_contract(self):
        self.enroll(850003,admin=True)
        sid,ids=self.telemetry(['cat /etc/shadow','sudo id'])
        discover(self.conn,self.tables,[self.sensor],self.compiled)
        with patch('backend.incident_automation.enqueue_draft'):
            process(self.conn,self.tables,[self.sensor],{'cowrie_shell':self.sensor},self.compiled,ids[0],Policy())
        link=self.tables['incidente_sesion']
        iid=self.conn.scalar(select(link.c.id_incidente).where(link.c.id_sesion==sid))
        detail=self.client.get('/api/incidentes/'+str(iid))
        self.assertEqual(detail.status_code,200,detail.text)
        current=detail.json()
        reply=self.client.post('/api/incidentes/'+str(iid)+'/revisiones',json={
            'revision_esperada':current['revision_actual'],'decision':'incidente_confirmado',
            'clasificacion':'acceso_credenciales_revisado',
            'severidad':'S2','prioridad':'alta','motivo':'Ejercicio sintético autorizado para probar Sigma',
            'resumen':'La actividad corresponde a un ejercicio autorizado.',
            'eventos':[str(eid) for eid in ids]})
        self.assertEqual(reply.status_code,201,reply.text)
        reviewed=reply.json()
        self.assertEqual(reviewed['clasificacion'],'acceso_credenciales_revisado')
        plan=self.client.post('/api/incidentes/'+str(iid)+'/respuesta',json={
            'revision_evaluacion':reviewed['revision_actual'],'objetivo':'Verificar evidencia Sigma',
            'alcance':'Solo laboratorio sintético','criterio_cierre':'Contrastar evidencia y documentar resultado'})
        self.assertEqual(plan.status_code,201,plan.text)
        event=self.tables['evento']
        eid=self.conn.scalar(event.insert().values(id_sesion=sid,numero_secuencia=3,
            tipo_evento='cowrie.command.input',fecha_hora=datetime(2099,1,1,0,0,2,tzinfo=timezone.utc),
            datos_originales={'input':'iptables -F'},
            procedencia_cowrie={'estado':'verificada','modalidad':'cowrie_shell'}).returning(event.c.id_evento))
        process(self.conn,self.tables,[self.sensor],{'cowrie_shell':self.sensor},self.compiled,eid,Policy())
        after=self.client.get('/api/incidentes/'+str(iid)).json()
        self.assertEqual(after['revision_actual'],reviewed['revision_actual'])
        self.assertEqual(after['decision'],'incidente_confirmado')
        self.assertEqual(after['evidencia_sha256'],reviewed['evidencia_sha256'])
        findings=self.client.get('/api/sigma/detecciones?id_incidente='+str(iid)).json()
        self.assertEqual(len(findings['items']),3)
        from backend.detection.context import context_for
        sealed=context_for(self.conn,self.tables,after)
        self.assertEqual(len(sealed['detecciones']),2)
        self.assertNotIn(str(eid),{e for d in sealed['detecciones'] for e in d['event_ids']})
        path='/api/incidentes/'+str(iid)
        self.assertEqual(self.client.get(path+'/sigma-pendiente').json()['detecciones'],1)
        body={'revision_esperada':after['revision_actual'],'motivo':'Incorporar evidencia nueva para una revisión explícita'}
        expanded=self.client.post(path+'/incorporar-sigma',json=body)
        self.assertEqual(expanded.status_code,200,expanded.text)
        fresh=expanded.json()
        self.assertEqual(fresh['revision_actual'],after['revision_actual']+1)
        self.assertEqual(fresh['decision'],'actividad_sospechosa')
        self.assertEqual({e['id_evento'] for e in fresh['evidencias']},{str(e) for e in ids+[eid]})
        self.assertEqual(self.client.get(path+'/sigma-pendiente').json()['detecciones'],0)
        self.assertEqual(len(context_for(self.conn,self.tables,fresh)['detecciones']),3)
        self.assertTrue(self.client.get(path+'/respuesta').json()['desactualizada'])
        self.assertEqual(self.client.post(path+'/incorporar-sigma',json=body).status_code,409)
        body['revision_esperada']=fresh['revision_actual']
        self.assertEqual(self.client.post(path+'/incorporar-sigma',json=body).json()['revision_actual'],fresh['revision_actual'])
        historical=self.client.get(path+'/evaluaciones/'+str(after['revision_actual'])).json()
        self.assertEqual(historical['decision'],'incidente_confirmado')
        self.assertEqual(len(context_for(self.conn,self.tables,historical)['detecciones']),2)

    def test_related_aggregates_are_reviewed_without_merging_plans(self):
        from backend.detection.bridge import register
        self.enroll(850006,admin=True)
        for offset in (0,600):
            _,ids=self.telemetry(['cat /etc/shadow','sudo id'],offset=offset)
            discover(self.conn,self.tables,[self.sensor],self.compiled)
            process(self.conn,self.tables,[self.sensor],{'cowrie_shell':self.sensor},self.compiled,ids[0],Policy())
        incidents=list(self.conn.scalars(select(self.tables['incidente'].c.id_incidente)))
        self.assertEqual(len(incidents),2)
        detections=list(self.conn.scalars(select(self.tables['sigma_deteccion'].c.resultado)))
        for _ in range(2):
            register(self.conn,self.tables,[self.sensor],{'cowrie_shell':self.sensor},detections,Policy())
        path='/api/incidentes/'+str(incidents[0])+'/relaciones'
        reply=self.client.get(path)
        self.assertEqual(reply.status_code,200,reply.text)
        self.assertEqual(len(reply.json()['items']),1)
        relation=reply.json()['items'][0]
        body={'estado':'aceptada','revision_esperada':1,'motivo':'Transferencia sintética relacionada y contrastada'}
        self.assertEqual(self.client.post(path+'/'+relation['id_relacion'],json=body).status_code,200)
        self.assertEqual(self.client.post(path+'/'+relation['id_relacion'],json=body).status_code,409)
        self.assertEqual(self.conn.scalar(select(func.count()).select_from(self.tables['incidente'])),2)
        with patch('backend.incident_relations.sensor_ids',return_value=(uuid4(),)):
            self.assertEqual(self.client.get(path).status_code,404)

    def test_worker_records_failures_and_retry_limit(self):
        from backend.detection.service import tick
        sid,ids=self.telemetry(['id'])
        with patch('backend.detection.service.process',side_effect=ValueError('sigma_context_limit')), \
             patch('backend.api.sensor_ids',return_value=(self.sensor,)):
            for _ in range(3):
                self.assertTrue(tick(app,self.compiled,Policy()))
        job=self.tables['sigma_trabajo']
        row=self.conn.execute(select(job).where(job.c.id_evento==ids[0],job.c.version==self.compiled.version)).mappings().one()
        self.assertEqual((row.estado,row.intentos,row.error_codigo),('error',3,'limite_contexto'))

    def test_scope_filter_never_exposes_foreign_sensor_detections(self):
        self.enroll(850004,admin=True)
        _,ids=self.telemetry(['cat /etc/shadow'])
        process(self.conn,self.tables,[self.sensor],{'cowrie_shell':self.sensor},self.compiled,ids[0],Policy())
        self.assertEqual(len(self.client.get('/api/sigma/detecciones').json()['items']),1)
        with patch('backend.detection.routes.sensor_ids',return_value=(uuid4(),)):
            self.assertEqual(self.client.get('/api/sigma/detecciones').json()['items'],[])
