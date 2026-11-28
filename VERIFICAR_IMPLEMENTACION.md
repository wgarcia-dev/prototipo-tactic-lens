# TacticLens — Verificación de funcionalidades implementadas

## 1. Desarrollador 1 — Identificación, evaluación y clasificación de incidentes

**Objetivo:** transformar los resultados del análisis de Cowrie en incidentes identificados, clasificados y priorizados, con evidencias técnicas verificables.

| ID    | Tarea                        | Descripción                                                                                       |
| ----- | ---------------------------- | ------------------------------------------------------------------------------------------------- |
| D1-01 | Modelo de datos principal    | Diseñar la entidad incidente, sus atributos y relaciones con sesiones y análisis.                 |
| D1-02 | Identificación de incidentes | Definir e implementar los criterios para identificar incidentes a partir de los análisis LLM.     |
| D1-03 | Correlación de sesiones      | Agrupar sesiones relacionadas con un mismo incidente y evitar registros duplicados.               |
| D1-04 | Clasificación                | Clasificar los incidentes según los comportamientos identificados.                                |
| D1-05 | Evaluación de severidad      | Determinar la gravedad considerando las evidencias disponibles.                                   |
| D1-06 | Evaluación de impacto        | Diferenciar el impacto observado en el honeypot del impacto potencial sobre una organización.     |
| D1-07 | Priorización                 | Establecer el orden de atención de los incidentes.                                                |
| D1-08 | Integración LLM              | Adaptar el análisis existente para proporcionar información estructurada sobre los incidentes.    |
| D1-09 | Evidencias técnicas          | Vincular sesiones, eventos, comandos, IoCs y técnicas MITRE ATT&CK.                               |
| D1-10 | Procedencia del incidente    | Identificar si las evidencias provienen de Cowrie Shell, Proxy o LLM.                             |
| D1-11 | Panel de incidentes          | Implementar indicadores generales de identificación, clasificación y severidad.                   |
| D1-12 | Listado de incidentes        | Desarrollar la interfaz de consulta, búsqueda, filtrado y paginación.                             |
| D1-13 | Vista de evaluación          | Presentar la descripción, clasificación, impacto, prioridad y evidencias del incidente.           |
| D1-14 | API y seguridad              | Implementar endpoints, validaciones y permisos correspondientes a la identificación y evaluación. |
| D1-15 | Pruebas                      | Validar la identificación, correlación, clasificación y trazabilidad de los incidentes.           |

**Entregable:** un incidente identificado y evaluado, con toda la información técnica necesaria para iniciar su tratamiento.

---

## 2. Desarrollador 2 — Respuesta, seguimiento y cierre de incidentes

**Objetivo:** gestionar las acciones necesarias para atender los incidentes identificados, verificar su cumplimiento y documentar su resolución.

| ID    | Tarea                        | Descripción                                                                                                    |
| ----- | ---------------------------- | -------------------------------------------------------------------------------------------------------------- |
| D2-01 | Modelo de datos de respuesta | Diseñar las entidades relacionadas con acciones, planes de respuesta, responsables e historial.                |
| D2-02 | Ciclo de vida                | Implementar los estados, transiciones y validaciones del incidente.                                            |
| D2-03 | Plan de respuesta            | Generar un plan de atención específico según las características del incidente.                                |
| D2-04 | Recomendaciones mediante LLM | Generar recomendaciones fundamentadas en las evidencias, IoCs y técnicas MITRE.                                |
| D2-05 | Acciones de contención       | Gestionar medidas propuestas para limitar el impacto potencial.                                                |
| D2-06 | Acciones de erradicación     | Gestionar medidas propuestas para eliminar las causas del incidente.                                           |
| D2-07 | Acciones de recuperación     | Registrar medidas orientadas al restablecimiento y verificación de los sistemas afectados, cuando corresponda. |
| D2-08 | Gestión de responsables      | Asignar incidentes y acciones a los usuarios autorizados.                                                      |
| D2-09 | Seguimiento mediante Kanban  | Adaptar el tablero existente para gestionar las acciones de respuesta.                                         |
| D2-10 | Aprobación de acciones       | Implementar la revisión, aprobación o rechazo de recomendaciones.                                              |
| D2-11 | Historial y auditoría        | Registrar cambios de estado, responsables, decisiones y acciones realizadas.                                   |
| D2-12 | Verificación y cierre        | Establecer condiciones para resolver, cerrar o reabrir incidentes.                                             |
| D2-13 | Interfaz de respuesta        | Desarrollar las vistas de tratamiento, seguimiento y cierre.                                                   |
| D2-14 | Informes de incidentes       | Generar informes PDF y DOCX con evidencias, evaluación, acciones y resultados.                                 |
| D2-15 | API, seguridad y pruebas     | Implementar endpoints, permisos y pruebas del proceso de respuesta.                                            |

**Entregable:** un incidente atendido, con acciones de respuesta documentadas, seguimiento, evidencias de cumplimiento y cierre formal.

---

## 3. Instrucciones para la auditoría de implementación

Analiza exhaustivamente el estado actual de TacticLens y determina cuáles de las funcionalidades anteriores están realmente implementadas.

Inspecciona:

- Código fuente del backend.
- Código fuente del frontend.
- Esquema real de PostgreSQL.
- Modelos, entidades, relaciones, restricciones y migraciones.
- Endpoints y servicios.
- Autenticación, autorización y permisos.
- Motor de detección Sigma.
- Correlación de eventos y sesiones.
- Generación de alertas.
- Integración con LLM, IoCs y MITRE ATT&CK.
- Interfaces y flujos de usuario.
- Pruebas automatizadas existentes.

### 3.1. Clasificación del estado

Asigna a cada tarea uno de los siguientes estados:

- IMPLEMENTADO: funcionalidad completa, integrada y verificada.
- PARCIAL: funcionalidad existente, pero incompleta.
- NO IMPLEMENTADO: funcionalidad inexistente.
- NO VERIFICADO: existe código relacionado, pero no se ha podido comprobar su funcionamiento.

No consideres una tarea implementada únicamente porque existe una entidad, un endpoint, un componente visual o una prueba aislada. Verifica su integración y funcionamiento de extremo a extremo.

### 3.2. Formato del informe

Genera una tabla independiente para cada desarrollador:

| ID  | Tarea | Estado | Evidencia técnica | Funcionalidades pendientes |
| --- | ----- | ------ | ----------------- | -------------------------- |

En la columna de evidencia técnica, incluye referencias concretas a archivos, clases, funciones, endpoints, tablas y pruebas que sustenten el estado asignado.

### 3.3. Verificación adicional de Sigma

Considerando que TacticLens incorpora un enfoque híbrido de detección mediante Sigma y LLM, verifica adicionalmente:

- Integración efectiva de pySigma.
- Carga y validación de reglas Sigma.
- Procesamiento de eventos de Cowrie Shell, Proxy y LLM.
- Detección independiente del LLM.
- Correlación temporal y entre instancias.
- Generación automática de alertas graves.
- Deduplicación e idempotencia.
- Trazabilidad entre eventos, detecciones, alertas e incidentes.
- Evaluación de severidad, confianza e impacto.
- Enriquecimiento de incidentes mediante LLM.
- Funcionamiento ante errores o indisponibilidad del LLM.
- Notificaciones de seguridad en tiempo real.

Diferencia claramente las funcionalidades existentes en el prototipo Sigma de aquellas efectivamente integradas en TacticLens.

### 3.4. Resumen de cumplimiento

Presenta por separado para cada desarrollador:

- Total de tareas.
- Tareas implementadas.
- Tareas parcialmente implementadas.
- Tareas no implementadas.
- Tareas no verificadas.
- Porcentaje de cumplimiento completo.
- Principales deficiencias encontradas.
- Dependencias pendientes.
- Recomendaciones de implementación.

Calcula el porcentaje de cumplimiento completo mediante:

Cumplimiento = (tareas implementadas / total de tareas) × 100

No contabilices las tareas parciales como completamente implementadas.

### 3.5. Conclusiones

Determina:

1. Si el Desarrollador 1 ha cumplido su entregable.
2. Si el Desarrollador 2 ha cumplido su entregable.
3. Qué funcionalidades requieren correcciones.
4. Qué funcionalidades todavía deben implementarse.
5. Si existen problemas de integración entre ambos desarrollos.
6. Si el flujo Sigma está correctamente integrado con el módulo de incidentes.
7. En qué orden deberían resolverse las funcionalidades pendientes.

## 4. Restricciones

- No modificar el código fuente durante esta auditoría.
- No modificar el esquema ni los registros de PostgreSQL.
- No implementar funcionalidades pendientes todavía.
- No inventar evidencias ni resultados.
- No asumir que una funcionalidad opera correctamente por su mera existencia.
- Ejecutar las pruebas existentes cuando sea posible y seguro.
- Documentar cualquier limitación que impida verificar una funcionalidad.
- Fundamentar todas las conclusiones con evidencias técnicas verificables.

El objetivo de esta solicitud es obtener un diagnóstico preciso del estado actual de TacticLens antes de continuar con su desarrollo.
