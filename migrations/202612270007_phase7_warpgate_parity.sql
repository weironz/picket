-- Phase 7 Warpgate Parity Schema:
-- 1) Allow `vnc` protocol in `assets` and `sessions`, plus `web_vnc` in `sessions.client_source`
-- 2) Per-target `custom_ca_pem` and `pqc_mode` on `assets`
-- 3) Native LDAP / Active Directory providers (`ldap_providers`)
-- 4) External Secret Managers (`external_secret_providers`: Infisical / HashiCorp Vault / OpenBao)
-- 5) Global system settings (`system_settings`, e.g. global PQC SSH KEX policy)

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
        CHECK (protocol IN ('ssh', 'postgres', 'mysql', 'redis', 'rdp', 'vnc', 'k8s'));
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
        CHECK (protocol IN ('ssh', 'postgres', 'mysql', 'redis', 'rdp', 'vnc', 'k8s'));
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
        CHECK (client_source IN ('web', 'native_ssh', 'mcp_agent', 'native_pg', 'native_mysql', 'native_redis', 'k8s_proxy', 'web_vnc'));
END $$;

ALTER TABLE assets
    ADD COLUMN IF NOT EXISTS custom_ca_pem TEXT,
    ADD COLUMN IF NOT EXISTS pqc_mode TEXT NOT NULL DEFAULT 'preferred';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'assets_pqc_mode_check'
    ) THEN
        ALTER TABLE assets
            ADD CONSTRAINT assets_pqc_mode_check
            CHECK (pqc_mode IN ('default', 'preferred', 'required'));
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS ldap_providers (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    server_url TEXT NOT NULL,
    use_starttls BOOLEAN NOT NULL DEFAULT FALSE,
    bind_dn TEXT NOT NULL,
    bind_password_enc BYTEA,
    bind_nonce BYTEA,
    bind_dek_id UUID,
    base_dn TEXT NOT NULL,
    user_filter TEXT NOT NULL DEFAULT '(|(uid={username})(sAMAccountName={username})(userPrincipalName={username}))',
    group_filter TEXT NOT NULL DEFAULT '(member={user_dn})',
    username_attr TEXT NOT NULL DEFAULT 'uid',
    email_attr TEXT NOT NULL DEFAULT 'mail',
    default_role TEXT NOT NULL DEFAULT 'member' CHECK (default_role IN ('admin', 'auditor', 'member')),
    auto_provision BOOLEAN NOT NULL DEFAULT TRUE,
    custom_ca_pem TEXT,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS external_secret_providers (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    slug TEXT NOT NULL UNIQUE,
    provider_type TEXT NOT NULL CHECK (provider_type IN ('infisical', 'vault', 'openbao')),
    base_url TEXT NOT NULL,
    mount_or_workspace TEXT NOT NULL DEFAULT 'secret',
    environment TEXT NOT NULL DEFAULT 'prod',
    secret_path TEXT NOT NULL DEFAULT '/',
    namespace TEXT,
    token_enc BYTEA,
    token_nonce BYTEA,
    token_dek_id UUID,
    custom_ca_pem TEXT,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT PRIMARY KEY,
    value JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO system_settings (key, value)
VALUES ('pqc_policy', '{"ssh_kex_mode": "preferred"}'::jsonb)
ON CONFLICT (key) DO NOTHING;
