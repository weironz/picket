-- Phase 5 Enterprise Parity Schema:
-- 1) Allow `review` (suspend & hold for approval) action in `command_rules`
-- 2) Scheduled remote credential rotation (`rotation_schedules`)
-- 3) Live high-risk command approval holds (`command_approvals`)
-- 4) Zero-Trust internal Web Applications proxy (`web_apps`)
-- 5) Fine-grained Kubernetes API verb/namespace audit (`k8s_audit_events`)

DO $$
DECLARE
    con_name TEXT;
BEGIN
    SELECT c.conname INTO con_name
    FROM pg_constraint c
    JOIN pg_class t ON t.oid = c.conrelid
    WHERE t.relname = 'command_rules'
      AND c.contype = 'c'
      AND pg_get_constraintdef(c.oid) ILIKE '%audit_high%'
    LIMIT 1;
    IF con_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE command_rules DROP CONSTRAINT %I', con_name);
    END IF;
    ALTER TABLE command_rules
        ADD CONSTRAINT command_rules_action_check
        CHECK (action IN ('audit_high', 'review', 'block', 'terminate_session'));
END $$;

CREATE TABLE IF NOT EXISTS rotation_schedules (
    id UUID PRIMARY KEY,
    asset_id UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    asset_account_id UUID NOT NULL REFERENCES asset_accounts(id) ON DELETE CASCADE,
    interval_hours INTEGER NOT NULL DEFAULT 168 CHECK (interval_hours >= 1 AND interval_hours <= 8760),
    apply_to_target BOOLEAN NOT NULL DEFAULT TRUE,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    last_run_at TIMESTAMPTZ,
    next_run_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_status TEXT NOT NULL DEFAULT 'pending',
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (asset_account_id)
);

CREATE TABLE IF NOT EXISTS command_approvals (
    id UUID PRIMARY KEY,
    session_id UUID NOT NULL,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    asset_id UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    rule_name TEXT NOT NULL,
    command_text TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied', 'expired')),
    decided_by UUID REFERENCES users(id) ON DELETE SET NULL,
    decision_note TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    decided_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_command_approvals_status
    ON command_approvals (status, created_at DESC);

CREATE TABLE IF NOT EXISTS web_apps (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    slug TEXT NOT NULL UNIQUE,
    upstream_url TEXT NOT NULL,
    agent_id UUID REFERENCES agents(id) ON DELETE SET NULL,
    env TEXT NOT NULL DEFAULT 'dev' CHECK (env IN ('dev', 'staging', 'prod')),
    description TEXT NOT NULL DEFAULT '',
    dek_id UUID REFERENCES vault_keys(id),
    encrypted_headers BYTEA,
    nonce BYTEA,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS k8s_audit_events (
    id UUID PRIMARY KEY,
    session_id UUID NOT NULL,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    asset_id UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    namespace TEXT NOT NULL DEFAULT '',
    resource_kind TEXT NOT NULL DEFAULT '',
    resource_name TEXT NOT NULL DEFAULT '',
    verb TEXT NOT NULL,
    request_path TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    client_ip TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_k8s_audit_events_asset_time
    ON k8s_audit_events (asset_id, created_at DESC);
