-- Sigma is independent of LLM. Existing incident evaluations remain authoritative.
CREATE TABLE honeypot.sigma_version (
 version text PRIMARY KEY CHECK (length(version)=64),
 reglas jsonb NOT NULL CHECK (jsonb_typeof(reglas)='array'),
 creado_en timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE honeypot.sigma_trabajo (
 version text NOT NULL REFERENCES honeypot.sigma_version,
 id_evento bigint NOT NULL REFERENCES honeypot.evento,
 estado text NOT NULL CHECK (estado IN ('omitido','pendiente','completado','error')),
 intentos integer NOT NULL DEFAULT 0 CHECK (intentos>=0),
 error_codigo text,
 actualizado_en timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(version,id_evento)
);
CREATE INDEX sigma_trabajo_pendiente ON honeypot.sigma_trabajo(version,estado,id_evento);
CREATE TABLE honeypot.sigma_deteccion (
 id_deteccion text PRIMARY KEY CHECK(length(id_deteccion)=64),
 version text NOT NULL REFERENCES honeypot.sigma_version,
 id_regla uuid NOT NULL,
 severidad text NOT NULL CHECK(severidad IN ('informational','low','medium','high','critical')),
 fecha_hora timestamptz NOT NULL,
 resultado jsonb NOT NULL CHECK(jsonb_typeof(resultado)='object'),
 creado_en timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX sigma_deteccion_fecha ON honeypot.sigma_deteccion(fecha_hora DESC,id_deteccion);
CREATE TABLE honeypot.sigma_evidencia (
 id_deteccion text NOT NULL REFERENCES honeypot.sigma_deteccion,
 id_evento bigint NOT NULL REFERENCES honeypot.evento,
 PRIMARY KEY(id_deteccion,id_evento)
);
CREATE INDEX sigma_evidencia_evento ON honeypot.sigma_evidencia(id_evento);
CREATE TABLE honeypot.sigma_alerta (
 id_alerta text PRIMARY KEY CHECK(length(id_alerta)=64),
 id_deteccion text NOT NULL UNIQUE REFERENCES honeypot.sigma_deteccion,
 politica text NOT NULL,
 creado_en timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE honeypot.sigma_incidente (
 id_incidente uuid NOT NULL REFERENCES honeypot.incidente,
 id_deteccion text NOT NULL REFERENCES honeypot.sigma_deteccion,
 PRIMARY KEY(id_incidente,id_deteccion)
);
CREATE TRIGGER sigma_deteccion_inmutable BEFORE UPDATE OR DELETE ON honeypot.sigma_deteccion
 FOR EACH ROW EXECUTE FUNCTION honeypot.impedir_cambio_auditoria();
CREATE TRIGGER sigma_evidencia_inmutable BEFORE UPDATE OR DELETE ON honeypot.sigma_evidencia
 FOR EACH ROW EXECUTE FUNCTION honeypot.impedir_cambio_auditoria();
