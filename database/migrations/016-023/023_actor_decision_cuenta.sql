-- Preserve legacy attribution even when the installation predates audit events.
LOCK TABLE honeypot.usuario IN ACCESS EXCLUSIVE MODE;
INSERT INTO honeypot.auth_auditoria (id_usuario, actor_id, tipo, fecha_evento, metadatos)
SELECT id_usuario, rechazado_por, 'atribucion_rechazo_historica',
       COALESCE(rechazado_en, actualizado_en), jsonb_build_object('origen','usuario.rechazado_por')
FROM honeypot.usuario WHERE rechazado_por IS NOT NULL;
INSERT INTO honeypot.auth_auditoria (id_usuario, actor_id, tipo, fecha_evento, metadatos)
SELECT id_usuario, restriccion_por, 'atribucion_restriccion_historica',
       COALESCE(restriccion_en, actualizado_en), jsonb_build_object('origen','usuario.restriccion_por')
FROM honeypot.usuario WHERE restriccion_por IS NOT NULL;
ALTER TABLE honeypot.usuario DROP COLUMN rechazado_por, DROP COLUMN restriccion_por;
