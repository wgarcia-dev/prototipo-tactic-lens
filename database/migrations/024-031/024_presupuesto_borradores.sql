CREATE TABLE honeypot.incidente_borrador_consumo (
    token_ejecucion uuid PRIMARY KEY,
    id_borrador uuid NOT NULL REFERENCES honeypot.incidente_borrador(id_borrador),
    modelo text NOT NULL,
    dia date NOT NULL,
    reservado_nano bigint NOT NULL CHECK (reservado_nano > 0),
    consumo_nano bigint CHECK (consumo_nano >= 0),
    entrada integer CHECK (entrada >= 0),
    entrada_cache integer CHECK (entrada_cache >= 0 AND entrada_cache <= entrada),
    salida integer CHECK (salida >= 0),
    creado_en timestamptz NOT NULL DEFAULT clock_timestamp(),
    contabilizado_en timestamptz,
    CHECK ((consumo_nano IS NULL) = (contabilizado_en IS NULL))
);

CREATE INDEX incidente_borrador_consumo_dia_idx ON honeypot.incidente_borrador_consumo(dia);
CREATE INDEX incidente_borrador_consumo_trabajo_idx ON honeypot.incidente_borrador_consumo(id_borrador);

CREATE TABLE honeypot.incidente_presupuesto_aviso (
    periodo text NOT NULL CHECK (periodo IN ('diario', 'mensual')),
    inicio date NOT NULL,
    creado_en timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (periodo, inicio)
);
