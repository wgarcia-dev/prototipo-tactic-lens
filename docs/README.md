# Mapa de TacticLens

## Documentación

- [Guías](guides/) para instalación, administración, autenticación y uso.
- [Referencia](reference/) para contratos de datos, reglas de análisis e integración.
- [Historial](history/) para registros de cambios, implementaciones y resultados.

## Código y datos

- `backend/` contiene la API. Los paquetes `analysis/`, `incidents/` y `controls/` separan el análisis, la gestión de incidentes y las salvaguardas. Los catálogos que carga el servicio viven en `backend/resources/`.
- `frontend/` contiene la interfaz, organizada por funcionalidad.
- `collector/` contiene la ingesta y exportación de telemetría.
- `database/` alberga el esquema y las migraciones numeradas.
- `scripts/` agrupa los comandos por función. Desde la raíz, usa por ejemplo `python -m scripts.evaluation.evaluate_mitre --help`. En Windows, los lanzadores principales están en `scripts/windows/runtime/`. Los accesos de inicio y parada siguen en la raíz del proyecto.

## Verificación local

Desde la raíz, aplica el formato con `ruff format backend collector scripts tests` y compruébalo con `ruff format --check backend collector scripts tests`. Para forzar una entrada por línea en un diccionario o una tupla, deja una coma después del último elemento.

Ejecuta las pruebas de humo con `python -m unittest discover -s tests`. Para la interfaz, ejecuta `npm test` y `npm run build` desde `frontend/`.

La vigencia de un análisis guardado depende de una huella del código fuente. Un cambio de formato puede cambiar esa huella aunque no cambie el resultado de la lógica.
