-- Picket Phase 2 Schema: Reverse Tunnel Agents, JIT Access Requests, Webhooks, PAM for AI (MCP), WebAuthn metadata

CREATE TABLE IF NOT EXISTS agents (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    mode TEXT NOT NULL DEFAULT 'host' CHECK (mode IN ('host', 'subnet')),
    allowed_cidrs JSONB NOT NULL DEFAULT '["127.0.0.1/32", "::1/128"]'::jsonb,
    status TEXT NOT NULL DEFAULT 'offline' CHECK (status IN ('online', 'offline', 'revoked')),
    version TEXT NOT NULL DEFAULT '',
    cert_fingerprint TEXT NOT NULL UNIQUE,
    auth_token_hash BYTEA NOT NULL UNIQUE,
    last_heartbeat_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_agents_status ON agents(status);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'assets_agent_id_fkey'
    ) THEN
        ALTER TABLE assets
            ADD CONSTRAINT assets_agent_id_fkey
            FOREIGN KEY (agent_id) REFERENCES agents(id) ON DELETE SET NULL;
    END IF;
END
$$;
CREATE INDEX IF NOT EXISTS idx_assets_agent_id ON assets(agent_id);

CREATE TABLE IF NOT EXISTS agent_enrollment_tokens (
    id UUID PRIMARY KEY,
    token_hash BYTEA NOT NULL UNIQUE,
    name_hint TEXT NOT NULL DEFAULT '',
    mode TEXT NOT NULL DEFAULT 'host' CHECK (mode IN ('host', 'subnet')),
    allowed_cidrs JSONB NOT NULL DEFAULT '["127.0.0.1/32", "::1/128"]'::jsonb,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    used_by_agent_id UUID REFERENCES agents(id) ON DELETE SET NULL,
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_agent_enrollment_tokens_expires_at
    ON agent_enrollment_tokens(expires_at);

CREATE TABLE IF NOT EXISTS access_requests (
    id UUID PRIMARY KEY,
    requester_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    asset_id UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    asset_account_id UUID REFERENCES asset_accounts(id) ON DELETE SET NULL,
    os_username TEXT NOT NULL,
    action TEXT NOT NULL DEFAULT 'ssh:connect',
    reason TEXT NOT NULL,
    duration_mins INTEGER NOT NULL CHECK (duration_mins BETWEEN 5 AND 1440),
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'approved', 'denied', 'expired', 'revoked')),
    approver_id UUID REFERENCES users(id) ON DELETE SET NULL,
    decision_note TEXT NOT NULL DEFAULT '',
    approved_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_access_requests_active_lookup
    ON access_requests(requester_id, asset_id, status, expires_at);
CREATE INDEX IF NOT EXISTS idx_access_requests_status_created
    ON access_requests(status, created_at DESC);

CREATE TABLE IF NOT EXISTS webhook_channels (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    provider TEXT NOT NULL CHECK (provider IN ('wecom', 'feishu', 'dingtalk', 'generic')),
    webhook_url_enc BYTEA NOT NULL,
    webhook_nonce BYTEA NOT NULL,
    webhook_dek_id UUID NOT NULL REFERENCES vault_keys(id),
    signing_secret_enc BYTEA,
    signing_nonce BYTEA,
    signing_dek_id UUID REFERENCES vault_keys(id),
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS mcp_tokens (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    sponsor_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    token_hash BYTEA NOT NULL UNIQUE,
    allowed_tools JSONB NOT NULL DEFAULT '["list_authorized_assets", "ssh_exec_readonly"]'::jsonb,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_mcp_tokens_user_id ON mcp_tokens(user_id);

CREATE TABLE IF NOT EXISTS mcp_approval_requests (
    id UUID PRIMARY KEY,
    mcp_token_id UUID NOT NULL REFERENCES mcp_tokens(id) ON DELETE CASCADE,
    agent_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    sponsor_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    asset_id UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    os_username TEXT NOT NULL,
    command_text TEXT NOT NULL,
    rationale TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'approved', 'denied', 'expired', 'executed')),
    decided_by UUID REFERENCES users(id) ON DELETE SET NULL,
    decision_note TEXT NOT NULL DEFAULT '',
    decided_at TIMESTAMPTZ,
    executed_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_mcp_approval_requests_status_created
    ON mcp_approval_requests(status, created_at DESC);

ALTER TABLE webauthn_credentials
    ADD COLUMN IF NOT EXISTS label TEXT NOT NULL DEFAULT 'Passkey',
    ADD COLUMN IF NOT EXISTS sign_count BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS last_used_at TIMESTAMPTZ;
