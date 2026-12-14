-- +goose Up
-- Hallazgos de vulnerabilidades por equipo. El endpoint 2 registra las remediadas (REMEDIATED) y la
-- importación de Grype agrega las abiertas (OPEN). Ver docs/DESIGN.md.
CREATE TABLE findings (
    id             UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    cve_id         TEXT        NOT NULL CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,19}$'),
    team           TEXT        NOT NULL CHECK (team ~ '^[a-z0-9-]{2,32}$'),
    severity       TEXT        NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')),
    status         TEXT        NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'REMEDIATED')),
    source         TEXT,                   -- Imagen de origen cuando el hallazgo viene de Grype
    notes          TEXT        CHECK (char_length(notes) <= 1000),
    created_by     TEXT,                   -- Se llena desde el token cuando exista autenticación; nunca desde el body
    remediated_by  TEXT,
    remediated_at  TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (team, cve_id),
    -- Un hallazgo remediado siempre tiene fecha de remediación, y uno abierto nunca la tiene
    CHECK ((status = 'REMEDIATED') = (remediated_at IS NOT NULL))
);

-- Conteos por estado y severidad (endpoint 3 y tablero)
CREATE INDEX idx_findings_status_severity ON findings (status, severity);

-- +goose Down
DROP TABLE findings;
