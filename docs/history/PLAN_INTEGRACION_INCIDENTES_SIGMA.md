# Plan de integración D1 — NEW_IMPLEMENTATION.md

## Reanudación tras cambios concurrentes (2026-11-28)

Los commits incorporados incluyen `backend/incidents/incidents.py`, evaluaciones inmutables,
revisión humana, UI de incidentes y respuesta D2 con automatización (migraciones
016, 017 y 018). Se reutilizan estos contratos; D2 se conserva sin reconstruirlo.
La base local inspeccionada todavía está en 015. La nueva migración de Sigma será
019, exclusivamente aditiva. Se retiraron el paquete `backend/incidents/` que
ocultaba el módulo existente y la migración pendiente 016_sigma_incidentes.

Sigma añadirá trabajos por evento/versión, detecciones y evidencia inmutable,
alertas y vínculos al incidente existente. Las detecciones posteriores a una
revisión humana se anexan como información por revisar, sin cambiar decisiones.
La severidad Sigma se presenta separada de S0–S4; no se convierte un intento
crítico en impacto organizacional confirmado. La API y UI existentes se amplían.
El worker consulta eventos confirmados y registra recibos por ID, sin depender
de un watermark que pudiera saltarse transacciones confirmadas fuera de orden.

El siguiente análisis describe la inspección inicial anterior a esos commits;
las decisiones anteriores sobre crear incidentes o numerar la migración 016
quedan sustituidas por esta actualización.

## Análisis previo completado

Se inspeccionaron código, migraciones 001–015, tablas, columnas y restricciones de
PostgreSQL 18.4. El proyecto utiliza SQLAlchemy Core/reflexión, no modelos ORM/Alembic.
`evento.id_evento` es bigint, `sesion.id_sesion` UUID y `datos_originales` JSONB;
el contador de revisión de sesión ya permite invalidar análisis LLM. No existen
tablas persistentes de incidentes. Hay evaluación histórica en JSON del análisis LLM;
se preservará, pero no será la fuente de estado del nuevo módulo.

Se reutilizan autenticación/CSRF/roles, auditoría, redacción de secretos, correlaciones
de observables, catálogo MITRE, resultados LLM y WebSocket autenticado con invalidación
por dominios. SSE se evaluó: duplicaría el transporte y la autorización ya disponibles;
se extenderá el canal existente con lectura de alertas persistidas y reconciliación.

La PoC tiene 91 pruebas (datos reales y sintéticos), no una campaña SSH real validada.
Se reutilizarán sus YAML, cargador pySigma, normalización y formato de detección.
El nuevo adaptador compilará predicados PostgreSQL mediante pySigma; las correlaciones
soportadas se convertirán explícitamente a SQL nativo con ventanas y evidencia.
Se rechazará una regla incompatible, sin reutilizar SQL de SQLite.

## Implementación por etapas

1. Empaquetar el núcleo existente y separar carga/compilación. Añadir adaptador PG
   para los operadores del catálogo y correlaciones event_count/temporal_ordered.
   Comparar contra SQLite y probar directamente en PostgreSQL.
2. Migración aditiva 016: trabajos durables, reglas versionadas, detecciones/eventos,
   alertas, incidentes, relaciones de evidencia y revisiones del analista.
   Extender permisos mínimos y probar migración transaccional sin eliminar históricos.
3. Worker asíncrono independiente: descubrir eventos no procesados, reservar trabajos,
   recuperar ventanas adyacentes (incluye llegadas tardías), persistir resultados
   idempotentes y reintentar fallos. La ingesta no ejecuta Sigma ni llama al LLM.
4. Separar política de incidentes y riesgo: una coincidencia aislada no confirma un
   incidente. Exigir correlación o evidencia múltiple para crear potenciales; confirmación
   humana con justificación/evidencia. IP sola no une sesiones. Severidad, confianza,
   prioridad e impacto se mantienen como campos diferentes. Puntuación opcional y versionada.
5. Enriquecer con relaciones a análisis existentes/acciones/observables/mapeos. No volver
   a llamar al proveedor ni aceptar sus conclusiones como evidencia independiente.
6. API autenticada con filtros/paginación, revisión optimista, auditoría y contrato
   de entrega D2. Restringir revisión/reprocesamiento al rol administrador existente.
   No añadir respuesta, contención, Kanban, resolución o cierre.
7. React: panel, listado, detalle con cronología y evaluación; integración en navegación
   y análisis de sesiones. Reutilizar componentes/diseño y actualización WebSocket.
8. Pruebas reales PostgreSQL, roles, CSRF, idempotencia, correlación entre modalidades,
   LLM caído, redacción y compilación frontend. Documentar resultados y limitaciones.

## Contratos y límites

La regla Sigma y su hash de contenido identifican una versión; las coincidencias
incluyen IDs originales. Las alertas se agrupan persistentemente. La evidencia original
permanece en EVENTO y se proyecta redactada al API. El estado del incidente nunca se
deduce de la existencia de una alerta. La revisión histórica LLM no sustituye la nueva
revisión D1. No se ejecutan comandos Cowrie ni se evalúan instrucciones contenidas en logs.

Activación mediante configuración y migración previa. Los análisis incompletos/fallidos
se muestran como tales. El contrato D2 es de lectura y solo declara listo un incidente
confirmado por analista; no ejecuta acciones de tratamiento.
