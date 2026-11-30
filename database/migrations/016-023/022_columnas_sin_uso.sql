-- Older installations may have populated optional fields outside TacticLens.
-- Never discard those values silently.
LOCK TABLE honeypot.sesion, honeypot.analisis_llm IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM honeypot.sesion WHERE metadatos <> '{}'::jsonb)
       OR EXISTS (SELECT 1 FROM honeypot.analisis_llm
                  WHERE embedding_resumen IS NOT NULL OR id_modelo_embedding IS NOT NULL) THEN
        RAISE EXCEPTION 'Existen metadatos o embeddings históricos. Conservarlos antes de migrar.';
    END IF;
END $$;
ALTER TABLE honeypot.sesion DROP COLUMN metadatos;
ALTER TABLE honeypot.analisis_llm DROP COLUMN embedding_resumen, DROP COLUMN id_modelo_embedding;
