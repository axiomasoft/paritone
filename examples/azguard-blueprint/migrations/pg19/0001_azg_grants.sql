CREATE TABLE IF NOT EXISTS azg_panel_state (
    panel       TEXT PRIMARY KEY,
    panel_epoch BIGINT NOT NULL DEFAULT 1 CHECK (panel_epoch >= 1),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS azg_roles (
    panel       TEXT NOT NULL REFERENCES azg_panel_state(panel) ON DELETE CASCADE,
    role_key    TEXT NOT NULL,
    permissions JSONB NOT NULL DEFAULT '[]'::jsonb,
    PRIMARY KEY (panel, role_key)
);

CREATE TABLE IF NOT EXISTS azg_grants (
    id          TEXT PRIMARY KEY,
    panel       TEXT NOT NULL REFERENCES azg_panel_state(panel) ON DELETE CASCADE,
    subject_id  TEXT NOT NULL,
    role_key    TEXT NOT NULL,
    scope_path  TEXT NOT NULL,
    expires_at  TIMESTAMPTZ,
    revoked_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (panel, role_key) REFERENCES azg_roles(panel, role_key) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS azg_grants_subject_panel_idx
    ON azg_grants (panel, subject_id)
    WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS azg_audit_log (
    id          BIGSERIAL PRIMARY KEY,
    panel       TEXT NOT NULL REFERENCES azg_panel_state(panel) ON DELETE CASCADE,
    panel_epoch BIGINT NOT NULL,
    op_key      TEXT NOT NULL,
    event_type  TEXT NOT NULL,
    payload     JSONB NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    UNIQUE (panel, op_key)
);
