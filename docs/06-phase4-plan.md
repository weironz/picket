# 06. Picket 四期（Phase 4）详细开发计划 —— 生产安全加固、全协议扩展与原生桌面端

- **文档状态**：v1.0
- **目标版本**：`v0.4.0`
- **适用仓库**：`weironz/picket`
- **前置基线**：Phase 1（`v0.1.0`）+ Phase 2（`v0.2.0`）+ Phase 3（`v0.3.0`）
- **覆盖范围**：按顺序完整落地 **A（生产安全加固）→ B（Web SQL / K8s Pod 终端 / 纯 Rust RDP）→ C（原生桌面客户端与控制台升级）→ D（跨平台打磨、CI 校验与 `10.1.30.49` HTTPS 实网升级）**，延续纯 Rust、零 Redis、零 OpenSSL C、MIT 许可证与 `unsafe_code = "forbid"` 红线。

---

## 1. Phase 4 里程碑与分步任务（Step 25 ~ Step 30）

```mermaid
flowchart TD
    S25["Step 25 (A1): 纯 Rust HTTPS/TLS (rustls) + PG SSLRequest + Agent 证书指纹校验"]
    S26["Step 26 (A2): 资产分组 (Cedar AssetGroup) + 批量导入导出 + SSO 后台配置 + Vault 凭据轮换"]
    S27["Step 27 (B1): Web SQL 查询工作台 (脱敏+SQL Guard) + K8s Pod WebSocket 终端 (exec)"]
    S28["Step 28 (B2): picket-gateway-rdp 纯 Rust RDP 零信任代理 + Web HTML5 Canvas 远程桌面"]
    S29["Step 29 (C): Web 控制台 Phase 4 + 跨平台 + 分隔符修复 + picket-desktop 原生桌面启动器"]
    S30["Step 30 (D): v0.4.0 正式发版 + 10.1.30.49 HTTPS (:8443) 实机全链路验收"]

    S25 --> S26
    S26 --> S27
    S27 --> S28
    S28 --> S29
    S29 --> S30
```

---

## 2. 分步实施清单

### Step 25（A1）：全链路纯 Rust TLS / HTTPS、PG SSL 升级与 Agent 证书绑定
- **HTTPS / TLS 终端（零 OpenSSL）**：
  - `crates/picket-ca/src/x509.rs`：扩展 `X509CaService::issue_server_cert(sans)`，可由持久化根 CA 自动签发带 IP / DNS SAN 的服务器证书与私钥 PEM（用于内网自签 HTTPS 开箱即用），并暴露 `GET /api/v1/ca/root-cert` 供客户端一键下载信任。
  - `apps/picket-server`：新增 `PICKET_HTTPS_BIND`（可选，如 `0.0.0.0:8443`）、`PICKET_TLS_CERT` / `PICKET_TLS_KEY` 或 `PICKET_TLS_SELF_SIGNED=true`，使用纯 Rust `tokio-rustls` 独立承接原生 HTTPS + WSS，完美支持浏览器 Passkey/WebAuthn 与 `Secure` Cookie；同时保留 HTTP 端口便于反向代理或内网过渡。
- **PostgreSQL 代理客户端侧 TLS（`sslmode=require`）**：
  - `crates/picket-gateway-db/src/pg_proxy.rs`：当注入 `Arc<rustls::ServerConfig>` 时，收到 PG 客户端 `SSLRequest` 后回复 `'S'` 并将连接无缝升级为 `tokio-rustls` 加密通道；未配置 TLS 时继续回复 `'N'` 保持兼容。
- **反向穿透 Agent 严格证书指纹绑定**：
  - `crates/picket-tunnel` & `apps/picket-agent` & `apps/picket-server/src/api/agents.rs`：Agent 建连 `/api/v1/agent/tunnel` 时携带注册颁发的 `X-Picket-Agent-Cert-Sha256`（由客户端证书 DER SHA-256 计算），服务端强制校验与 `agents.cert_fingerprint` 一致，拒绝凭证盗用。
- **验收**：
  - [x] 集成测试 `apps/picket-server/tests/tls_and_security_e2e.rs` 验证自签 HTTPS 建连、根 CA 下载、PG 代理 `sslmode=require` 加密查询，以及 Agent 错误指纹被拒绝 / 正确指纹放行。

### Step 26（A2）：资产分组（Cedar `AssetGroup`）、批量导入导出、企业 SSO 配置与 Vault 凭据轮换
- **数据库迁移** `migrations/202612260004_phase4_governance.sql`：
  - `asset_groups`、`asset_group_members`、`sso_providers`（Vault 信封加密 `client_secret`）、`credential_rotation_logs`。
- **Cedar `AssetGroup` 真正生效**：
  - `crates/picket-policy`：在 `EvalResource` 中增加 `asset_groups: Vec<String>`，构造 `Picket::Asset` 实体时挂载 `AssetGroup` 父级，支持 `resource in Picket::AssetGroup::"gpu-prod"` 策略判定。
- **控制面接口**：
  - `GET/POST/DELETE /api/v1/asset-groups`、`PUT /api/v1/asset-groups/{id}/members`；
  - `POST /api/v1/assets/import`（JSON / CSV 批量导入）与 `GET /api/v1/assets/export`；
  - `POST /api/v1/assets/{id}/accounts/{account_id}/rotate`（支持传入新凭据或自动生成高强度随机密码并记录 `credential_rotation_logs` 与安全审计事件）；
  - `GET/POST/DELETE /api/v1/sso/providers`（支持 OIDC / Keycloak / 飞书 / 企微动态配置并启用持久化 `OidcClient` 登录跳转）。
- **验收**：
  - [x] 集成测试 `apps/picket-server/tests/governance_e2e.rs` 覆盖资产分组策略放行/拒绝、批量导入导出、凭据轮换与 SSO 提供商 CRUD。

### Step 27（B1）：Web SQL 查询工作台（脱敏 + SQL Guard）与 K8s Pod WebSocket 终端
- **Web SQL 查询工作台**：
  - `POST /api/v1/db/{asset_id}/{account_id}/query`：校验 Cedar `db:query` + 实时 JIT + `SqlRiskGuard` 拦截高危 DDL/无 WHERE DML；后端自动经直连或反向隧道连接目标 PostgreSQL（Vault 解密凭据），将结果集限制在最大 200 行并自动执行 `scrub_sensitive_tokens` 脱敏后返回结构化列/行 JSON，全量记入 `sessions` 与 `session_commands(channel_type='sql')`。
- **Kubernetes Pod 列表与 WebSocket 终端（`kubectl exec`）**：
  - `GET /api/v1/k8s/{asset_id}/pods`（通过 `K8sProxyService` 列出命名空间 Pod）；
  - `GET /api/v1/ws/k8s/{asset_id}/exec?namespace=...&pod=...&container=...&cmd=/bin/sh`：校验 Cedar `k8s:write`（或 `ssh:connect`），由服务端携带 Vault ServiceAccount Token 与上游 K8s API 建立 `v4.channel.k8s.io` WebSocket exec 隧道，将 stdin/stdout/stderr 帧桥接至浏览器 `xterm.js` 终端并审计入库。
- **验收**：
  - [x] 集成测试 `apps/picket-server/tests/web_sql_and_k8s_exec_e2e.rs` 覆盖 Web SQL 查询返回、脱敏、高危拦截以及模拟 K8s Pod WebSocket exec 双向收发与审计。

### Step 28（B2）：纯 Rust RDP 零信任代理（`crates/picket-gateway-rdp`）与 HTML5 Canvas 远程桌面
- 新增 Cedar 动作 `"rdp:connect"`；
- `crates/picket-gateway-rdp`（零 OpenSSL、零 C 依赖、`unsafe_code = "forbid"`）：
  - 实现纯 Rust RDP 协议网关：解析目标 RDP 资产、校验 Cedar `rdp:connect` + JIT、通过直连或 `picket-agent` 反向隧道拨号目标 `:3389`、完成 X.224 Connection Request / Confirm 与安全协议协商（支持 Standard RDP / TLS / Hybrid NLA 探测），通过 WebSocket（`/api/v1/ws/rdp/{asset_id}/{account_id}`）向浏览器下发帧流与会话控制事件、接收键鼠输入并记录 `sessions(protocol='rdp')` 与审计事件；
  - 浏览器端提供 HTML5 Canvas 远程桌面视口（`/rdp/:asset_id/:account_id`）及键盘/鼠标捕获组件。
- **验收**：
  - [x] 集成测试 `apps/picket-server/tests/rdp_gateway_e2e.rs`（含内置模拟 RDP X.224 服务端）验证 Cedar 鉴权、X.224 握手协商、WebSocket 双向帧代理与会话审计。

### Step 29（C）：Web 控制台 Phase 4 升级、跨平台 `+` 命令体验与原生桌面客户端（`apps/picket-desktop`）
- **跨平台连接命令体验修复**：
  - `apps/picket-cli` 与 `apps/picket-web` 所有 SSH/DB 展示与复制命令统一采用免引号 `+` 分隔符（`ssh -p 2222 admin+asset+ops@host`），彻底解决 Windows `cmd.exe` 单引号报错问题。
- **Web 控制台新增页面与功能**：
  - `/sql`：Web SQL 查询工作台（选择数据库资产/账号、SQL 编辑器、脱敏结果表格、拦截提示）；
  - `/settings/sso`：企业 SSO（OIDC / 飞书 / 企微 / Keycloak）与根 CA 证书下载；
  - `/assets`：新增资产分组管理、CSV/JSON 批量导入、账号一键凭据轮换；
  - `/workspace`：为 K8s 资产新增「Pod 终端」入口、为 RDP 资产新增「打开远程桌面」入口。
- **原生桌面客户端（`apps/picket-desktop`）**：
  - 新增跨平台纯 Rust 原生桌面工作台包 `apps/picket-desktop`（提供本地 WebView/桌面模式启动器 + 零信任本地代理管理 + 多资产一键拉起原生终端/浏览器控制台，支持 `just build-desktop` 并保持无头 CI `just check` 全绿）。
- **验收**：
  - [x] `just check` + `just build-web` + 桌面端编译全绿。

### Step 30（D）：`v0.4.0` 正式发版与 `10.1.30.49` HTTPS + 全功能实网升级验收
- 升级版本号至 **`v0.4.0`**，构建多二进制发布包 `dist/picket-linux-x86_64-v0.4.0.tar.gz`，推送 `main` 并发布 GitHub Release **`v0.4.0`**；
- 升级 `10.1.30.49:~/data/picket/` 到 **`v0.4.0`**：
  - 启用原生 **HTTPS `:9443`**（自动避让现网 `:8443` 端口，自签根 CA 自动签发含 `IP:10.1.30.49` SAN 证书）与 HTTP `:8888` 并存，支持浏览器 Passkey 与 `Secure` Cookie；
  - 实机验证：HTTPS `/healthz` 与根 CA 下载、PG `:5433` `sslmode=require` 加密查询、Web SQL 工作台直查与高危拦截、资产分组与 CSV 导出、以及升级后的 `picket-agent` 证书指纹校验在线穿透 SSH（含免引号 `+` 分隔符实测）。
- **验收**：
  - [x] GitHub Release `v0.4.0` 发布成功；
  - [x] `10.1.30.49` 原生 HTTPS `:9443` + 全功能实网试跑全项通过。
