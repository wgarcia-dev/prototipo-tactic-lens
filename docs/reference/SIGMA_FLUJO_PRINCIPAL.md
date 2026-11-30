# Sigma en el flujo principal — continuidad del trabajo

Actualizado el 28 de noviembre de 2026. Este documento sustituye las instrucciones
de integración futura del registro histórico de `LEE_ESTE_README.md`.

## Cambios recuperados y compatibilidad

Se revisaron los commits recientes antes de reanudar. Ya incorporaban incidentes,
evaluaciones versionadas, revisión humana, respuesta y automatización D2.
Se conservaron `backend/incidents/incidents.py`, sus rutas, contratos y pantallas. Se retiraron
dos archivos pendientes incompatibles: el paquete `backend/incidents/__init__.py`
que ocultaba ese módulo, y `016_sigma_incidentes.sql`, que duplicaba sus tablas.

Se restauraron el empaquetado del núcleo del laboratorio, la separación de carga
de reglas y compilación, y el adaptador PostgreSQL. No se traduce SQL de SQLite.
Las migraciones existentes 016–018 se conservan; 019 añade únicamente las entidades
Sigma y se aplicó mediante el migrador oficial, con permisos mínimos.
La migración 020 añade relaciones revisables entre expedientes y también está
aplicada en la base local. No altera las evaluaciones ni los planes existentes.

## Archivos y responsabilidades

| Archivo | Responsabilidad |
|---|---|
| `tacticlens-sigma-lab/pyproject.toml` | Instala `tacticlens_sigma` desde el núcleo existente; no duplica detectores |
| `tacticlens-sigma-lab/src/rule_loader.py` | Carga y valida pySigma; conserva compilación SQLite para el laboratorio |
| `backend/detection/postgres.py` | Compila el catálogo a predicados y correlaciones PostgreSQL nativas |
| `backend/detection/service.py` | Recibos por evento/versión, descubrimiento, worker, reintentos, alertas |
| `backend/detection/incident_policy.py` | Criterios de candidato, correlación de artefactos, severidad, confianza, riesgo |
| `backend/detection/bridge.py` | Evidencia sellada y vínculos con el agregado de incidentes existente |
| `backend/detection/routes.py` | Consultas autorizadas y reprocesamiento administrativo auditado |
| `database/migrations/016-023/019_sigma.sql` | Versiones, trabajos, detecciones, evidencia, alertas y relaciones con incidentes |
| `frontend/src/incidents/SigmaPanel.tsx` | Panel reutilizado en incidentes, detalle, sesión y análisis, incluso sin resultado LLM |
| `frontend/src/incidents/IncidentInbox.tsx` | Indicador global de alertas Sigma junto a los avisos existentes |
| `tests/test_sigma_integration.py` | PostgreSQL real con fixtures sintéticos y rollback |
| `backend/detection/context.py` | Contexto Sigma limitado a las detecciones y citas de la revisión aceptada |
| `backend/detection/review.py` | Incorporación explícita de evidencia nueva y publicación de revisión pendiente |
| `backend/incidents/incident_relations.py` | Consulta y revisión autorizada de vínculos entre expedientes |
| `database/migrations/016-023/020_relaciones_incidentes.sql` | Relaciones propuestas, decisión, versión y responsable |
| `scripts/quality/test_incidents_isolated.py` | Base PostgreSQL desechable para validar conjuntamente D1, D2 y Sigma |

La ingesta no ejecuta Sigma ni llama al LLM. El worker descubre eventos confirmados
en transacciones separadas. La identidad, fecha y procedencia relacionales prevalecen
sobre campos del JSON Cowrie. No se interpreta un puerto como identidad suficiente.

## Instalación y activación

Desde la raíz del repositorio, con Python 3.13 y el entorno del proyecto:

```powershell
.venv/Scripts/python.exe -m pip install -r requirements.txt
.venv/Scripts/python.exe -m scripts.database.migrate
```

El segundo comando requiere las credenciales de migración ya definidas por el
proyecto. No utiliza ni concede privilegios administrativos al rol operativo.

Configurar `SIGMA_ENABLED=true` en el `.env` del backend y reiniciar el servicio
habitual. El valor predeterminado es `false`, para desplegar sin un reprocesamiento
accidental. Comprobar `/api/sigma/estado` con una sesión autenticada: `habilitado`,
`version`, `error`, trabajos pendientes/error/completados y alertas.
En esta máquina ya se activó y reinició el backend local. `.env.example` conserva
el valor desactivado para que cada instalación haga su activación explícita.
La comprobación posterior al reinicio encontró una versión de reglas registrada,
1.901 eventos históricos marcados `omitido`, ninguna relación entre expedientes y
permisos operativos válidos. El registro de arranque no mostró errores Sigma.
Esos históricos todavía no generan resultados Sigma: se reprocesan desde la UI;
no confundir el estado omitido con ausencia de coincidencias.

La primera activación de una versión registra los eventos existentes como
`omitido`; solo lo confirmado después entra normalmente en la cola. Se registra
cada ID, en vez de avanzar un máximo que podría saltarse commits fuera de orden.
La versión incorpora reglas, adaptador, política, catálogo opcional y sensores.
Cambiar esa configuración inicia una nueva versión y requiere reprocesamiento
explícito si se desea evaluar históricos con ella.

Si las reglas o la configuración son inválidas, el flujo principal sigue disponible
y el estado muestra el error de arranque de Sigma. No se publica una evaluación vacía
como si hubiese procesado correctamente. Revisar configuración y reiniciar.

## Reprocesamiento histórico y recuperación tras cortes

En una sesión o en la sección de análisis, el administrador puede abrir
«Reprocesar eventos históricos», justificar y encolar hasta 500 eventos por lote.
El botón permite continuar con el siguiente lote. No necesita análisis LLM previo.

API equivalente: `POST /api/sigma/reprocesar` con `id_sesion`, `motivo` y
`desde_id` opcional (0 inicialmente). Usar `siguiente_desde_id` como siguiente
cursor. El ID se devuelve como texto para conservar bigint en JavaScript.
Requiere autenticación, administrador y CSRF del cliente existente.

Los trabajos completados de la misma versión no se vuelven a encolar. Los omitidos
y los que terminaron en error sí pueden reintentarse. Cada evento se completa
atómicamente junto con sus detecciones, evidencias, alertas y vínculos. Tras un corte
la transacción incompleta revierte y el trabajo permanece pendiente. Se usan bloqueos
`SKIP LOCKED`, hasta tres intentos y estados visibles; nunca se registran comandos
ni credenciales en los errores del worker.

## Semántica y contrato de incidentes

- Evento: registro original persistido; detección: regla y evidencia exacta.
- Alerta: umbral configurable, por defecto high/critical. Se agrupa por versión,
  política, regla, sesiones y ventana UTC fija de 300 segundos. Cada detección
  original se conserva; una ventana fija puede separar actividad en su límite.
- Candidato: correlación Sigma, o dos reglas graves sobre dos eventos distintos
  dentro de la ventana, o una detección critical con hash externamente verificado.
  Un comando grave aislado genera alerta, pero no confirma un incidente.
- Entre sesiones/modalidades: coincidencia contextual de SHA256 de transferencias
  con comportamiento grave dentro de la ventana. Se citan también los eventos de
  transferencia que sustentan la relación. IP compartida por sí sola no agrupa.
- Incidente confirmado: exclusivamente la revisión vigente del módulo existente.
  Sigma no confirma, cierra, ejecuta contención ni reconstruye D2.

La severidad Sigma permanece en informational/low/medium/high/critical, en
`detalle.sigma`; no se convierte automáticamente a S0–S4. Un candidato nuevo tiene
S por determinar, prioridad alta o inmediata según la política, y conserva
confianza e impactos separados. Shell emula, LLM genera respuestas y Proxy necesita
evidencia independiente de efectos en el backend. Ningún comando acredita por sí
solo ejecución exitosa ni compromiso organizacional.

Se usa `publish()` y la evidencia sellada del módulo existente. Una evaluación
humana no se sobrescribe por nuevos hallazgos Sigma: estos aparecen en el panel como
información adicional y no cambian su checksum ni revisión. Los análisis LLM
posteriores conservan el contexto Sigma. Las relaciones persistentes permiten
consultarlo aunque cambie la evaluación. Los IoCs, MITRE y análisis existentes se
consultan mediante las citas originales, sin volver a invocar proveedores.

No se fusionan automáticamente dos incidentes ya existentes ni sus planes D2.
La notificación y generación de borradores D2 siguen su contrato preexistente;
detectar y persistir no depende de que ese proveedor esté disponible.

El administrador puede usar «Incorporar y reevaluar» en el expediente. Se verifica
su versión y la integridad de sus citas, se amplían las evidencias selladas y se
publica una revisión de actividad sospechosa. La decisión previa sigue consultable
y el plan de respuesta requiere revisión. El contexto de recomendaciones e informes
incluye exclusivamente detecciones admitidas en la evaluación correspondiente;
una detección posterior no aparece retroactivamente en un informe histórico.

La revisión antigua `POST /api/analisis/{id}/evaluacion-incidente` devuelve 409 con
el destino canónico. Sus decisiones históricas se conservan como consulta. Confirmar
un incidente corresponde a D1; resolver, cerrar o reabrir su tratamiento corresponde
a D2. La clasificación automática Sigma es orientativa y puede corregirse al revisar.

## API, UI y notificaciones

- `GET /api/sigma/estado`: estado operativo y contadores.
- `GET /api/sigma/detecciones`: páginas de 50, severidad, solo alertas, sesión o
  incidente. Una detección con evidencia de sensores ajenos no se devuelve.
- `POST /api/sigma/reprocesar`: lotes acotados, idempotencia y auditoría.
- `GET /api/incidentes/{id}/sigma-pendiente`: evidencia pendiente de incorporación.
- `POST /api/incidentes/{id}/incorporar-sigma`: administrador, motivo y revisión esperada.
- `GET /api/incidentes/{id}/relaciones`: vínculos visibles entre expedientes autorizados.
- `POST /api/incidentes/{id}/relaciones/{relacion}`: aceptar/rechazar con motivo y versión.
- Las rutas de incidentes existentes conservan revisión, detalle y contrato D2;
  se añaden filtros por clasificación y fechas de actualización (Ecuador).
- Indicador global, panel de incidentes y sección de análisis reciben invalidaciones
  del WebSocket autenticado existente, más reconciliación periódica. Se evaluó SSE:
  duplicaría transporte y autorización; no se introdujo un segundo canal.

Las respuestas Sigma contienen IDs, reglas, etiquetas y hashes de evidencia, nunca
credenciales ni comandos originales. La consulta de los comandos permanece en las
vistas existentes con redacción por sesión.

## Configuración y límites explícitos

`SIGMA_ALERT_THRESHOLD`, `SIGMA_INCIDENT_THRESHOLD`, `SIGMA_WINDOW_SECONDS`
controlan la política. La puntuación está apagada (`SIGMA_RISK_WEIGHTS={}`): si se
habilita, solo admite severity/correlation/verified_ioc, pesos enteros no negativos
con suma <=100 y `SIGMA_RISK_JUSTIFICATION` de al menos 30 caracteres. Esa validación
estructural no equivale a validar empíricamente los pesos; hace falta un conjunto
etiquetado independiente antes de usarla para decisiones operativas.

`SIGMA_HASH_CATALOG` permite un JSON local curado con sha256, verified=true, source,
reference y verified_at con zona horaria. No hay un feed real configurado por
defecto, ni se considera malware un hash de terminal o un observable confirmado
por existir. La regla verified_malware requiere ese catálogo y una transferencia.

El adaptador soporta los campos/modificadores del catálogo actual, event_count y
temporal_ordered de dos etapas. No es un backend PostgreSQL general para cualquier
regla Sigma. Rechaza construcciones no admitidas antes de procesar.
El contexto se limita a 5000 eventos por ventana y 30 segundos por consulta; excederlo
produce un error visible y reintentable, sin truncar silenciosamente evidencia.
Faltan pruebas de carga representativas y campañas reales adicionales. El conjunto
real disponible sigue siendo de 50 eventos y no valida ataques sofisticados reales.

## Pruebas y resultados comprobados

```powershell
.venv/Scripts/python.exe -m pip install -r requirements-test.txt
.venv/Scripts/python.exe -m scripts.quality.test_incidents_isolated
# Desde tacticlens-sigma-lab:
.venv/Scripts/python.exe -m pytest tests -q
# Desde frontend:
npm.cmd test
npm.cmd run build
# Desde la raíz, con frontend/dist compilado y Puppeteer instalado:
node frontend/src/incidents/response/response.browser.mjs
```

PostgreSQL y SQLite coincidieron en las 10 detecciones de los 50 eventos reales y
las 78 detecciones de los 99 eventos sintéticos (tres modalidades). El laboratorio
pasó **91 pruebas**; frontend pasó **37 pruebas** y compilación de producción.
La ejecución conjunta aislada pasó **47 pruebas**, sin omisiones, de incidentes,
respuesta, automatización y Sigma. Comprueba permisos, privacidad, idempotencia,
agrupación, revisión humana, incorporación explícita, relaciones, contexto aceptado,
concurrencia WIP, notificaciones tras commit, cierre/reapertura e informes PDF/DOCX.
Registro: `.local/incidents-test-6hqnu5qa/tests.log` (local, no versionado).

El ejecutor aislado requiere PostgreSQL 18 con pgvector y puerto 56591 libre; puede
configurarse `PG_BIN`. Crea el esquema y todas las migraciones en una base nueva,
sin copiar datos reales, y detiene el servidor al finalizar. La muestra privada de
50 eventos se compara en memoria; el resto de fixtures es sintético. El análisis
LLM usa respuestas simuladas y una fixture RAG explícita: no certifica disponibilidad
ni calidad de un proveedor externo, ni la recuperación sobre el catálogo completo.

Chromium completó el recorrido de creación de plan, Kanban, sincronización entre
clientes, Mis acciones, recuperación histórica, borrador y campana. Se inspeccionaron
las capturas `.local/screenshots/response-desktop.png` y `response-mobile.png`, con
controles estilizados, menú móvil plegable y sin desbordamiento horizontal.

La ejecución general anterior NO estaba verde: 411 pruebas, 20 fallos, 33 errores y
38 omitidas en esta máquina. Hay fixtures que requieren escribir catálogos con
credenciales administrativas, un catálogo MITRE privado ausente y expectativas
de correo/informes incompatibles con el entorno o contrato actual. No se ampliaron
permisos operativos ni se revirtieron módulos nuevos para hacerla pasar. El informe
local está en `.local/sigma-regression.txt`. No se repitió esa suite completa en esta
fase. Las pruebas D2 que antes se omitían sí se ejecutaron ahora en la base aislada,
con el resultado indicado arriba. No se declara validación integral de todos los
módulos ajenos a este alcance.

## Ejecutor de escenarios y siguiente trabajo

Sigue disponible `tacticlens-sigma-lab/run_exercises.py`, con modos plan/replay/ssh
y su guía `tacticlens-sigma-lab/exercises/README.md`. Los escenarios destructivos
solo generan eventos sintéticos por replay. No se ejecutaron ataques peligrosos
ni una nueva campaña SSH real durante esta integración.

Siguiente validación: con Sigma ya activo localmente, ejecutar escenarios SSH
permitidos contra las tres instancias autorizadas, medir demora/falsos positivos,
revisar las alertas y confirmar manualmente un caso con evidencia. Separar esos
datos de los sintéticos. Ampliar el corpus y las pruebas de carga; resolver los
fixtures restantes de la suite general antes de declarar validación integral del proyecto.
