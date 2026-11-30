CREATE TABLE honeypot.incidente_relacion (
 id_relacion text PRIMARY KEY CHECK(length(id_relacion)=64),
 id_origen uuid NOT NULL REFERENCES honeypot.incidente,
 id_destino uuid NOT NULL REFERENCES honeypot.incidente,
 evidencia jsonb NOT NULL CHECK(jsonb_typeof(evidencia)='object'),
 estado text NOT NULL DEFAULT 'propuesta' CHECK(estado IN ('propuesta','aceptada','rechazada')),
 revision integer NOT NULL DEFAULT 1 CHECK(revision>0),
 id_actor uuid REFERENCES honeypot.usuario,
 motivo text,
 creado_en timestamptz NOT NULL DEFAULT clock_timestamp(),
 actualizado_en timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK(id_origen<id_destino)
);
CREATE INDEX incidente_relacion_origen ON honeypot.incidente_relacion(id_origen);
CREATE INDEX incidente_relacion_destino ON honeypot.incidente_relacion(id_destino);
