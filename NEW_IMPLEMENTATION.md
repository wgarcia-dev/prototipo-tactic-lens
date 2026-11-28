# TacticLens — Identificación, evaluación y clasificación de incidentes

## 1. Contexto

TacticLens es un sistema de detección, análisis y gestión de amenazas
basado en tres modalidades de Cowrie:

- Cowrie Shell (2222).
- Cowrie Proxy (2223).
- Cowrie LLM (2224).

El sistema actualmente utiliza FastAPI, React, TypeScript, PostgreSQL,
análisis mediante LLM, IoCs, MITRE ATT&CK y un módulo de salvaguardas.

Adicionalmente, existe un prototipo independiente de detección mediante
Sigma (tacticlens-sigma-lab), basado en pySigma, reglas YAML, SQLite,
correlación de eventos y generación de alertas según su severidad.

## 2. Objetivo

Implementar el módulo de identificación, evaluación, clasificación y
priorización de incidentes de seguridad, aprovechando el flujo Sigma
existente y complementándolo con las capacidades actuales de TacticLens.

La detección de amenazas graves debe funcionar independientemente
del LLM y de la modalidad de Cowrie involucrada.

## 3. Análisis previo obligatorio

Antes de implementar:

1. Revisar la arquitectura y el código actual de TacticLens.
2. Inspeccionar el esquema real de PostgreSQL, sus restricciones,
   relaciones, migraciones y modelos.
3. Revisar el prototipo Sigma existente, sus reglas, componentes,
   pruebas, correlaciones y mecanismos de generación de alertas.
4. Identificar qué componentes pueden reutilizarse directamente,
   cuáles necesitan adaptaciones y cuáles todavía no existen.
5. Revisar los módulos actuales de sesiones, eventos, análisis LLM,
   IoCs, MITRE ATT&CK y salvaguardas.
6. Elaborar un plan de integración antes de modificar el código.

No reconstruir funcionalidades que ya estén implementadas correctamente
ni asumir que todas las funcionalidades del prototipo están validadas.

## 4. Flujo funcional propuesto

Cowrie Shell / Proxy / LLM
→ Collector
→ Ingesta y persistencia de eventos
→ Normalización
→ Motor de detección Sigma
→ Correlación de eventos y sesiones
→ Evaluación preliminar de severidad
→ Generación de alertas
→ Enriquecimiento mediante LLM, IoCs y MITRE ATT&CK
→ Identificación de potenciales incidentes
→ Evaluación de severidad, impacto y confianza
→ Clasificación y priorización
→ Revisión del analista
→ Entrega al módulo de respuesta a incidentes

Diferenciar explícitamente los siguientes conceptos:

- Evento: actividad registrada por Cowrie.
- Detección: coincidencia con una regla de seguridad.
- Alerta: notificación de una actividad que requiere atención.
- Incidente potencial: conjunto de evidencias que requiere evaluación.
- Incidente confirmado: incidente validado según criterios definidos
  y sujeto a revisión cuando corresponda.

Una coincidencia Sigma no implica automáticamente un incidente confirmado.

## 5. Tareas del Desarrollador 1

### D1-01 — Modelo de datos principal

- Diseñar las entidades necesarias para incidentes, detecciones,
  alertas y sus evidencias.
- Reutilizar las entidades existentes cuando corresponda.
- Establecer relaciones con sesiones, eventos, análisis LLM,
  IoCs, acciones identificadas y técnicas MITRE ATT&CK.
- Incorporar restricciones, índices, campos de auditoría y migraciones.
- Evitar redundancia de información y modificaciones destructivas.

### D1-02 — Identificación de incidentes

- Implementar un enfoque híbrido basado en Sigma, correlación,
  IoCs y análisis LLM.
- Reutilizar el motor Sigma del prototipo.
- Establecer criterios verificables para identificar incidentes.
- Permitir detectar amenazas graves sin esperar al análisis LLM.
- Evitar generar incidentes a partir de comportamientos aislados
  que no proporcionen evidencia suficiente.

### D1-03 — Correlación de sesiones

- Correlacionar eventos, detecciones y sesiones mediante ventanas
  temporales, observables y patrones de comportamiento.
- Permitir correlaciones entre Shell, Proxy y LLM.
- Agrupar evidencias relacionadas en un mismo incidente.
- Implementar idempotencia y deduplicación.
- No considerar una IP compartida como evidencia concluyente
  de que se trata del mismo atacante.

### D1-04 — Clasificación de incidentes

- Clasificar los incidentes según los comportamientos identificados.
- Aprovechar MITRE ATT&CK y los mapeos existentes.
- Permitir asociar múltiples técnicas y tácticas a un incidente.
- Mantener evidencia y justificación de cada clasificación.
- No utilizar MITRE ATT&CK como escala automática de gravedad.

### D1-05 — Evaluación de severidad

- Utilizar inicialmente los niveles de Sigma:
  informational, low, medium, high y critical.
- Implementar criterios configurables de evaluación de severidad.
- Considerar reglas activadas, IoCs verificados, correlaciones
  y evidencias disponibles.
- Preparar un mecanismo configurable de puntuación de riesgo
  de 0 a 100, cuyos pesos deberán justificarse y validarse.
- Evitar contabilizar repetidamente una misma evidencia.

### D1-06 — Evaluación de impacto

Diferenciar:

- Peligrosidad del comportamiento observado.
- Confianza de la detección.
- Impacto observado dentro del honeypot.
- Impacto potencial sobre una organización.

Considerar las particularidades de cada modalidad:

- Shell: entorno emulado.
- Proxy: entorno backend real y aislado.
- LLM: respuestas generadas artificialmente.

No interpretar la introducción de un comando ni una respuesta simulada
como evidencia suficiente de ejecución exitosa o compromiso real.

### D1-07 — Priorización

- Determinar el orden de atención de los incidentes.
- Considerar severidad, impacto, confianza y evidencia disponible.
- Diferenciar prioridad operativa de severidad técnica.
- Permitir revisar y justificar cambios de prioridad.

### D1-08 — Integración LLM

- Adaptar el análisis LLM existente para enriquecer los incidentes.
- Generar resultados estructurados, explicaciones y contexto.
- Vincular las conclusiones con evidencias verificables.
- Evitar analizar repetidamente sesiones ya procesadas,
  salvo que existan nuevos eventos relevantes.
- Mantener operativo el motor Sigma cuando el LLM no esté disponible.
- Tratar todos los registros Cowrie como datos no confiables
  para prevenir ataques de prompt injection.

### D1-09 — Evidencias técnicas

Vincular cada incidente con:

- Sesiones y eventos originales.
- Comandos observados.
- Reglas Sigma activadas.
- Detecciones y alertas relacionadas.
- IoCs y observables.
- Técnicas y tácticas MITRE ATT&CK.
- Resultados del análisis LLM.
- Justificaciones de severidad, clasificación e impacto.

Mantener trazabilidad completa hasta el evento original.

### D1-10 — Procedencia del incidente

- Identificar los honeypots y modalidades involucradas.
- Reutilizar id_honeypot, id_sesion e id_evento.
- Permitir que un incidente incluya evidencias de múltiples instancias.
- Evitar depender exclusivamente de los puertos para identificar
  la procedencia cuando exista información relacional disponible.

### D1-11 — Panel de incidentes

Implementar indicadores como:

- Total de incidentes.
- Incidentes por severidad y prioridad.
- Incidentes por modalidad.
- Incidentes pendientes de evaluación.
- Alertas graves.
- Evolución temporal.
- Técnicas MITRE ATT&CK identificadas.
- Reglas Sigma activadas.

Reutilizar el sistema de diseño y componentes visuales existentes.

### D1-12 — Listado de incidentes

Implementar una interfaz con:

- Búsqueda y paginación.
- Filtros por severidad, prioridad, estado y modalidad.
- Filtros por fechas, clasificación e identificadores.
- Ordenamiento.
- Acceso al detalle del incidente.

### D1-13 — Vista de evaluación

Presentar:

- Identificación y descripción del incidente.
- Clasificación, severidad, confianza, impacto y prioridad.
- Cronología de evidencias.
- Sesiones y eventos relacionados.
- Reglas Sigma activadas.
- IoCs y técnicas MITRE ATT&CK.
- Interpretación del análisis LLM.
- Justificaciones de las decisiones.
- Mecanismos de revisión por parte del analista.

### D1-14 — API y seguridad

- Implementar endpoints siguiendo la arquitectura actual de FastAPI.
- Aplicar autenticación, autorización, permisos y validaciones.
- Reutilizar los roles existentes.
- Implementar paginación y filtros eficientes.
- Evitar exponer credenciales capturadas por Cowrie.
- Registrar operaciones relevantes mediante auditoría.
- Preparar contratos de integración para el módulo de respuesta.

### D1-15 — Pruebas

Implementar pruebas unitarias, de integración y funcionales para:

- Identificación de incidentes.
- Evaluación de reglas Sigma.
- Correlación temporal y entre instancias.
- Generación y deduplicación de alertas.
- Clasificación, severidad, impacto y prioridad.
- Trazabilidad de evidencias.
- Funcionamiento sin conexión al LLM.
- Compatibilidad con las tres modalidades de Cowrie.
- Falsos positivos y falsos negativos.
- Seguridad, permisos y rendimiento.

Utilizar registros reales y eventos sintéticos claramente diferenciados.
No ejecutar comandos peligrosos para generar datos de prueba.

## 6. Integración específica de Sigma

El prototipo existente debe constituir la base del motor de detección.

- Reutilizar las reglas Sigma YAML y pySigma.
- Adaptar el almacenamiento y mecanismo de evaluación a PostgreSQL.
- No asumir compatibilidad directa entre el SQL generado para SQLite
  y PostgreSQL.
- Evaluar un backend Sigma compatible o un adaptador debidamente validado.
- Mantener las reglas desacopladas de la lógica de negocio.
- Validar y compilar las reglas antes de utilizarlas.
- Procesar únicamente los eventos nuevos durante la operación normal.
- Permitir reprocesamientos históricos controlados e idempotentes.
- Conservar versiones e identificadores de las reglas.
- Implementar procesamiento asíncrono y persistente sin bloquear
  la ingesta de Cowrie.
- Incorporar agrupación y deduplicación de alertas.
- Generar notificaciones de gravedad alta y crítica en tiempo real.
- Evaluar SSE para las notificaciones hacia React.

## 7. Consideraciones del modelo de datos existente

El sistema utiliza el esquema honeypot de PostgreSQL.

Entidades relevantes:

- HONEYPOT
- SESION
- EVENTO
- ANALISIS_LLM
- ACCION_IDENTIFICADA
- ACCION_EVENTO
- IOC
- DETECCION_IOC
- MAPEO_MITRE
- TECNICA_MITRE
- TACTICA_MITRE
- USUARIO
- ROL

La columna honeypot.evento.datos_originales contiene el JSONB
original de Cowrie.

Considerar los hallazgos del prototipo:

- Las tres modalidades comparten una estructura JSON similar.
- id_evento identifica individualmente cada evento.
- uuid de Cowrie no identifica individualmente cada evento.
- id_sesion permite relacionar eventos de una sesión.
- numero_secuencia no garantiza el orden cronológico.
- Utilizar fecha_hora o timestamp para la correlación temporal.
- Cowrie LLM puede registrar comandos vacíos.
- Cowrie Proxy contiene eventos específicos de su backend.
- Los hashes de cowrie.log.closed pertenecen a registros de
  terminal y no implican necesariamente presencia de malware.

Verificar estos hallazgos contra el código y esquema vigentes.

## 8. Arquitectura y buenas prácticas

Mantener la arquitectura por funcionalidades del proyecto.

Separar claramente las responsabilidades de:

- Detection: evaluación de reglas Sigma.
- Correlation: correlación de eventos y sesiones.
- Alerts: generación y notificación de alertas.
- Incidents: identificación y clasificación de incidentes.
- Risk assessment: severidad, impacto y priorización.

Evitar acoplamiento excesivo, duplicación de código, archivos
innecesariamente extensos y sobreingeniería.

Respetar las convenciones actuales del backend, frontend y base de datos.

## 9. Límites de responsabilidad

Este desarrollo corresponde exclusivamente al Desarrollador 1.

No implementar todavía las funcionalidades asignadas al Desarrollador 2:

- Planes de respuesta.
- Acciones de contención, erradicación y recuperación.
- Asignación y seguimiento de acciones de respuesta.
- Adaptación del Kanban para tratamiento de incidentes.
- Aprobación de recomendaciones.
- Resolución y cierre formal de incidentes.
- Informes finales del tratamiento.

Sin embargo, definir y documentar los contratos, relaciones y datos
que permitirán integrar ambos desarrollos posteriormente.

## 10. Orden de implementación

Fase 1: análisis del sistema y del prototipo Sigma.
Fase 2: diseño del modelo de datos y contratos de integración.
Fase 3: integración del motor Sigma.
Fase 4: detecciones, correlaciones y alertas.
Fase 5: identificación y clasificación de incidentes.
Fase 6: evaluación de severidad, impacto y prioridad.
Fase 7: enriquecimiento mediante LLM, IoCs y MITRE ATT&CK.
Fase 8: API, permisos y auditoría.
Fase 9: interfaces de usuario y notificaciones.
Fase 10: pruebas, optimización y documentación.

## 11. Entregables y criterios de aceptación

- Motor Sigma integrado y funcional.
- Detecciones independientes del LLM.
- Generación automática de alertas graves.
- Correlación de eventos y sesiones.
- Incidentes identificados, clasificados y priorizados.
- Evaluación justificable de severidad, confianza e impacto.
- Evidencias técnicas trazables.
- Interfaces consistentes con TacticLens.
- Migraciones de base de datos no destructivas.
- Pruebas automatizadas ejecutadas correctamente.
- Documentación técnica de las decisiones y limitaciones.
- Contratos de integración con el módulo del Desarrollador 2.

El entregable final debe ser un incidente identificado y evaluado,
con toda la información técnica necesaria para iniciar su tratamiento.

Implementar las funcionalidades progresivamente, ejecutar las pruebas,
corregir los errores y documentar los resultados reales.

No limitarse a presentar código ilustrativo o una propuesta teórica.
No afirmar que una funcionalidad está validada sin haberla probado.
