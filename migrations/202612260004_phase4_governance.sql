-- Phase 4 (A2): Asset Groups (Cedar AssetGroup), Enterprise SSO Providers, and Vault Credential Rotation Logs

CREATE TABLE IF NOT EXISTS asset_groups (
    id          UUID PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS asset_group_members (
    group_id    UUID NOT NULL REFERENCES asset_groups(id) ON DELETE CASCADE,
    asset_id    UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, asset_id)
);

CREATE INDEX IF NOT EXISTS idx_asset_group_members_asset
    ON asset_group_members (asset_id);

CREATE TABLE IF NOT EXISTS sso_providers (
    id                      UUID PRIMARY KEY,
    name                    TEXT NOT NULL UNIQUE,
    provider_type           TEXT NOT NULL CHECK (provider_type IN ('oidc', 'keycloak', 'feishu', 'wecom', 'dingtalk')),
    issuer_url              TEXT NOT NULL,
    client_id               TEXT NOT NULL,
    dek_id                  UUID NOT NULL REFERENCES vault_keys(id),
    encrypted_client_secret BYTEA NOT NULL,
    nonce                   BYTEA NOT NULL,
    redirect_url            TEXT NOT NULL,
    default_role            TEXT NOT NULL DEFAULT 'member' CHECK (default_role IN ('admin', 'auditor', 'member')),
    auto_provision          BOOLEAN NOT NULL DEFAULT TRUE,
    is_enabled              BOOLEAN NOT NULL DEFAULT TRUE,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS credential_rotation_logs (
    id               UUID PRIMARY KEY,
    asset_id         UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    asset_account_id UUID NOT NULL REFERENCES asset_accounts(id) ON DELETE CASCADE,
    rotated_by       UUID REFERENCES users(id) ON DELETE SET NULL,
    rotation_mode    TEXT NOT NULL CHECK (rotation_mode IN ('manual', 'auto_generated')),
    status           TEXT NOT NULL CHECK (status IN ('succeeded', 'failed')),
    detail           TEXT NOT NULL DEFAULT '',
    rotated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_credential_rotation_logs_account
    ON credential_rotation_logs (asset_account_id, rotated_at DESC);
