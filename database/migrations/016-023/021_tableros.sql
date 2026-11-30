-- Preserve both independent WIP limits and the response concurrency token.
LOCK TABLE honeypot.salvaguarda_config, honeypot.incidente_respuesta_config IN ACCESS EXCLUSIVE MODE;
CREATE TABLE honeypot.tablero (
    codigo text PRIMARY KEY,
    wip_activo boolean NOT NULL DEFAULT true,
    limite_wip integer NOT NULL DEFAULT 5 CHECK (limite_wip BETWEEN 1 AND 10000),
    revision_config integer NOT NULL DEFAULT 1 CHECK (revision_config > 0)
);
INSERT INTO honeypot.tablero
SELECT 'salvaguardas', wip_activo, limite_wip, 1 FROM honeypot.salvaguarda_config
UNION ALL
SELECT 'respuesta', wip_activo, limite_wip, revision_config FROM honeypot.incidente_respuesta_config;
DO $$ BEGIN
    IF (SELECT count(*) FROM honeypot.tablero) <> 2 THEN
        RAISE EXCEPTION 'Falta una configuración de tablero';
    END IF;
END $$;
ALTER TABLE honeypot.salvaguarda ADD COLUMN codigo_tablero text NOT NULL DEFAULT 'salvaguardas'
    REFERENCES honeypot.tablero CHECK (codigo_tablero = 'salvaguardas');
ALTER TABLE honeypot.incidente_accion ADD COLUMN codigo_tablero text NOT NULL DEFAULT 'respuesta'
    REFERENCES honeypot.tablero CHECK (codigo_tablero = 'respuesta');
DROP TABLE honeypot.salvaguarda_config, honeypot.incidente_respuesta_config;
