-- Phase 6 Teleport Parity Schema:
-- 1) Allow `redis` protocol in `assets` and `sessions`, plus `native_redis` in `sessions.client_source`
-- 2) Machine ID (`machine_bots`) for `picket-agent bot` (`tbot`-style continuous short-lived cert renewal)

DO $$
DECLARE
    con_name TEXT;
BEGIN
    SELECT c.conname INTO con_name
    FROM pg_constraint c
    JOIN pg_class t ON t.oid = c.conrelid
    WHERE t.relname = 'assets'
      AND c.contype = 'c'
      AND pg_get_constraintdef(c.oid) ILIKE '%postgres%'
    LIMIT 1;
    IF con_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE assets DROP CONSTRAINT %I', con_name);
    END IF;
    ALTER TABLE assets
        ADD CONSTRAINT assets_protocol_check
        CHECK (protocol IN ('ssh', 'postgres', 'mysql', 'redis', 'rdp', 'k8s'));
END $$;

DO $$
DECLARE
    con_name TEXT;
BEGIN
    SELECT c.conname INTO con_name
    FROM pg_constraint c
    JOIN pg_class t ON t.oid = c.conrelid
    WHERE t.relname = 'sessions'
      AND c.contype = 'c'
      AND pg_get_constraintdef(c.oid) ILIKE '%postgres%'
    LIMIT 1;
    IF con_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE sessions DROP CONSTRAINT %I', con_name);
    END IF;
    ALTER TABLE sessions
        ADD CONSTRAINT sessions_protocol_check
        CHECK (protocol IN ('ssh', 'postgres', 'mysql', 'redis', 'rdp', 'k8s'));
END $$;

DO $$
DECLARE
    con_name TEXT;
BEGIN
    SELECT c.conname INTO con_name
    FROM pg_constraint c
    JOIN pg_class t ON t.oid = c.conrelid
    WHERE t.relname = 'sessions'
      AND c.contype = 'c'
      AND pg_get_constraintdef(c.oid) ILIKE '%native_ssh%'
    LIMIT 1;
    IF con_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE sessions DROP CONSTRAINT %I', con_name);
    END IF;
    ALTER TABLE sessions
        ADD CONSTRAINT sessions_client_source_check
        CHECK (client_source IN ('web', 'native_ssh', 'mcp_agent', 'native_pg', 'native_mysql', 'native_redis', 'k8s_proxy'));
END $$;

CREATE TABLE IF NOT EXISTS machine_bots (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    principal_username TEXT NOT NULL,
    allowed_principals JSONB NOT NULL DEFAULT '[]'::jsonb,
    token_hash BYTEA NOT NULL UNIQUE,
    ttl_secs INTEGER NOT NULL DEFAULT 3600 CHECK (ttl_secs >= 60 AND ttl_secs <= 86400),
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    last_renewed_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_machine_bots_enabled
    ON machine_bots (is_enabled, created_at DESC);
