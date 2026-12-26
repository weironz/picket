-- Picket Phase 3 Protocol Extensions: PostgreSQL, MySQL, Kubernetes API, and AI/MCP/SQL/K8s command channels

ALTER TABLE assets DROP CONSTRAINT IF EXISTS assets_protocol_check;
ALTER TABLE assets
    ADD CONSTRAINT assets_protocol_check
    CHECK (protocol IN ('ssh', 'postgres', 'mysql', 'rdp', 'k8s'));

ALTER TABLE asset_accounts DROP CONSTRAINT IF EXISTS asset_accounts_secret_type_check;
ALTER TABLE asset_accounts
    ADD CONSTRAINT asset_accounts_secret_type_check
    CHECK (secret_type IN ('none_ca', 'password', 'ssh_key', 'bearer_token'));

ALTER TABLE sessions DROP CONSTRAINT IF EXISTS sessions_client_source_check;
ALTER TABLE sessions
    ADD CONSTRAINT sessions_client_source_check
    CHECK (client_source IN ('web', 'native_ssh', 'mcp_agent', 'native_pg', 'native_mysql', 'k8s_proxy'));

ALTER TABLE session_commands DROP CONSTRAINT IF EXISTS session_commands_channel_type_check;
ALTER TABLE session_commands
    ADD CONSTRAINT session_commands_channel_type_check
    CHECK (channel_type IN ('pty', 'exec', 'sftp', 'mcp_readonly', 'mcp_write', 'sql', 'k8s_api'));
