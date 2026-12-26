-- Picket Zero-Trust PAM Initial Schema (PostgreSQL 16+, Zero-Redis Architecture)

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    email TEXT,
    principal_type TEXT NOT NULL DEFAULT 'human' CHECK (principal_type IN ('human', 'service', 'ai_agent')),
    sponsor_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    password_hash TEXT,
    totp_secret_enc BYTEA,
    totp_nonce BYTEA,
    totp_dek_id UUID,
    totp_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    oidc_subject TEXT UNIQUE,
    ssh_public_key TEXT,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'locked')),
    role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('admin', 'auditor', 'member')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS user_sessions (
    id UUID PRIMARY KEY,
    token_hash BYTEA NOT NULL UNIQUE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    mfa_verified BOOLEAN NOT NULL DEFAULT FALSE,
    client_ip TEXT NOT NULL,
    user_agent TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_user_sessions_user_id ON user_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_user_sessions_expires_at ON user_sessions(expires_at);

CREATE TABLE IF NOT EXISTS user_groups (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS user_group_members (
    group_id UUID NOT NULL REFERENCES user_groups(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (group_id, user_id)
);

CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id BYTEA NOT NULL UNIQUE,
    passkey_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS vault_keys (
    id UUID PRIMARY KEY,
    key_version INTEGER NOT NULL UNIQUE,
    encrypted_dek BYTEA NOT NULL,
    nonce BYTEA NOT NULL,
    state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'decrypt_only')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ca_keypairs (
    id UUID PRIMARY KEY,
    ca_type TEXT NOT NULL CHECK (ca_type IN ('ssh_user', 'ssh_host', 'x509_internal')),
    public_key TEXT NOT NULL,
    encrypted_private_key BYTEA NOT NULL,
    nonce BYTEA NOT NULL,
    dek_id UUID NOT NULL REFERENCES vault_keys(id),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ca_keypairs_type_active ON ca_keypairs(ca_type, is_active);

CREATE TABLE IF NOT EXISTS assets (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    protocol TEXT NOT NULL DEFAULT 'ssh' CHECK (protocol IN ('ssh', 'postgres', 'mysql', 'rdp')),
    host TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 22 CHECK (port BETWEEN 1 AND 65535),
    auth_mode TEXT NOT NULL DEFAULT 'ssh_ca' CHECK (auth_mode IN ('ssh_ca', 'vault')),
    agent_id UUID,
    host_key_fingerprint TEXT,
    tags JSONB NOT NULL DEFAULT '{}'::jsonb,
    env TEXT NOT NULL DEFAULT 'dev' CHECK (env IN ('dev', 'staging', 'prod')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_assets_tags_gin ON assets USING GIN (tags);

CREATE TABLE IF NOT EXISTS asset_accounts (
    id UUID PRIMARY KEY,
    asset_id UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    os_username TEXT NOT NULL,
    secret_type TEXT NOT NULL DEFAULT 'none_ca' CHECK (secret_type IN ('none_ca', 'password', 'ssh_key')),
    dek_id UUID REFERENCES vault_keys(id),
    ciphertext BYTEA,
    nonce BYTEA,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (asset_id, os_username)
);

CREATE TABLE IF NOT EXISTS policies (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    cedar_text TEXT NOT NULL,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    version INTEGER NOT NULL DEFAULT 1,
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS command_rules (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    pattern_type TEXT NOT NULL DEFAULT 'regex' CHECK (pattern_type IN ('regex', 'prefix', 'exact')),
    pattern TEXT NOT NULL,
    action TEXT NOT NULL DEFAULT 'block' CHECK (action IN ('audit_high', 'block', 'terminate_session')),
    apply_tags JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS sessions (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id),
    principal_type TEXT NOT NULL DEFAULT 'human',
    sponsor_user_id UUID REFERENCES users(id),
    asset_id UUID NOT NULL REFERENCES assets(id),
    asset_account_id UUID REFERENCES asset_accounts(id) ON DELETE SET NULL,
    os_username TEXT NOT NULL,
    protocol TEXT NOT NULL DEFAULT 'ssh',
    client_source TEXT NOT NULL DEFAULT 'web' CHECK (client_source IN ('web', 'native_ssh', 'mcp_agent')),
    client_ip TEXT NOT NULL,
    gateway_node_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'closed', 'terminated')),
    ai_risk_summary JSONB,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ended_at TIMESTAMPTZ,
    close_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_status_started ON sessions(status, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_user_started ON sessions(user_id, started_at DESC);

CREATE TABLE IF NOT EXISTS session_commands (
    id UUID NOT NULL,
    session_id UUID NOT NULL,
    executed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    offset_ms BIGINT NOT NULL DEFAULT 0,
    channel_type TEXT NOT NULL DEFAULT 'pty' CHECK (channel_type IN ('pty', 'exec', 'sftp')),
    command_text TEXT NOT NULL,
    risk_action TEXT NOT NULL DEFAULT 'allow',
    PRIMARY KEY (id, executed_at)
) PARTITION BY RANGE (executed_at);

CREATE TABLE IF NOT EXISTS session_commands_default
    PARTITION OF session_commands DEFAULT;

CREATE INDEX IF NOT EXISTS idx_session_commands_session
    ON session_commands (session_id, executed_at);
CREATE INDEX IF NOT EXISTS idx_session_commands_fts
    ON session_commands USING GIN (to_tsvector('simple', command_text));

CREATE TABLE IF NOT EXISTS recordings (
    session_id UUID PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
    format TEXT NOT NULL DEFAULT 'asciinema_v2_zst',
    object_key TEXT NOT NULL,
    size_bytes BIGINT NOT NULL,
    duration_ms BIGINT NOT NULL,
    sha256_checksum TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_events (
    id UUID NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_id UUID,
    event_type TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT,
    client_ip TEXT,
    decision TEXT NOT NULL DEFAULT 'allow',
    detail JSONB NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (id, occurred_at)
) PARTITION BY RANGE (occurred_at);

CREATE TABLE IF NOT EXISTS audit_events_default
    PARTITION OF audit_events DEFAULT;

CREATE INDEX IF NOT EXISTS idx_audit_events_actor
    ON audit_events (actor_id, occurred_at DESC);

-- Zero-Redis high-throughput one-time WebSocket connection tickets (no WAL overhead)
CREATE UNLOGGED TABLE IF NOT EXISTS connection_tickets (
    ticket_hash BYTEA PRIMARY KEY,
    user_id UUID NOT NULL,
    asset_id UUID NOT NULL,
    asset_account_id UUID NOT NULL,
    client_ip TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_connection_tickets_expires ON connection_tickets(expires_at);

-- Zero-Redis ACID background job queue (driven by FOR UPDATE SKIP LOCKED)
CREATE TABLE IF NOT EXISTS background_jobs (
    id UUID PRIMARY KEY,
    job_type TEXT NOT NULL,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'completed', 'failed')),
    run_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    locked_by TEXT,
    locked_at TIMESTAMPTZ,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_background_jobs_pending
    ON background_jobs (run_at) WHERE status = 'pending';
