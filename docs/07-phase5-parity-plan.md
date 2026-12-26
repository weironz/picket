# 07. Picket 五期（Phase 5）详细开发计划 —— JumpServer & Teleport 全能力对齐

- **文档状态**：v1.0
- **开发基线**：`v0.4.0`（开发期间不升级版本号、不打 tag，待用户明确要求发版时再按 `v0.4.1` 发版）
- **核心目标**：全面补齐相对 JumpServer 企业版与 Teleport 的最后 6 项核心能力差距，全栈保持 **纯 Rust、零 Redis、零 OpenSSL C、MIT/Apache-2.0 合规、`unsafe_code = "forbid"`**。

---

## 1. 实施路线图（Step 31 ~ Step 36）

```mermaid
flowchart TD
    S31["Step 31: 短效 SSH 证书免密 (tsh体验) + 真实 OIDC/SSO 登录闭环 & 组织同步"]
    S32["Step 32: SQL AST 解析防绕过 (sqlparser) + MySQL TLS/WebSQL + 代理脱敏 + Web K8s Pod终端"]
    S33["Step 33: 目标机真自动改密 + 高危命令挂起审批放行 + PG LISTEN/NOTIFY 多活总线"]
    S34["Step 34: 内网 Web 应用零信任代理 (App Access) + K8s 细粒度动词审计 & 客户端证书"]
    S35["Step 35: 纯 Rust IronRDP 引擎 (NLA/CredSSP + 实时桌面渲染 + 图形录屏回放)"]
    S36["Step 36: Web 控制台 Phase 5 整合 + 全量回归测试与 main 推送"]

    S31 --> S32 --> S33 --> S34 --> S35 --> S36
```

---

## 2. 分步交付与验收清单

### Step 31：短效客户端 SSH 证书免密（Teleport `tsh` 体验）与真实 OIDC/SSO 闭环
- **短效 SSH 客户端证书签发与免密校验**：
  - `POST /api/v1/auth/ssh-cert`：已登录用户提交 Ed25519 公钥（支持自定义有效期，默认 8 小时，上限 24 小时），由内置 `SshCaService` 签发 OpenSSH User Certificate（principal 绑定 Picket 用户名）并记录审计事件；
  - `crates/picket-gateway-ssh`：升级 `auth_publickey` 原生支持校验 OpenSSH Certificate（验证由 Picket CA 签发、在有效期内、且 principal 与复合登录名中的 Picket 用户一致），实现零密码直连；
  - `apps/picket-cli`：`picket login` 自动生成 `~/.picket/id_ed25519` 并换取 `~/.picket/id_ed25519-cert.pub`，`picket ssh` 自动携带 `-i` 免密登录。
- **真实 OIDC/SSO 授权码登录与目录同步**：
  - `GET /api/v1/auth/oidc/providers`（登录页动态渲染启用的 SSO 按钮）；
  - `GET /api/v1/auth/oidc/login/{provider_id}`（生成随机 state + PKCE challenge 跳转至 IdP 授权页）；
  - `GET /api/v1/auth/oidc/callback/{provider_id}`（使用 Vault 解密的 `client_secret` 换取 Token、解析 `id_token` / `userinfo`、自动创建或映射用户并签发 Picket 会话 Cookie）；
  - `POST /api/v1/sso/providers/{id}/sync`（支持 JSON / SCIM / 飞书 / 企微用户列表同步至 `users` 表并写入审计事件）。
- **验收**：
  - [x] 集成测试 `apps/picket-server/tests/cert_ssh_and_sso_e2e.rs` 验证证书签发、免密 SSH 登录、Mock OIDC 全链路回调与目录同步。

### Step 32：SQL AST 语义拦截（`sqlparser`）、MySQL TLS / Web SQL、透明代理脱敏与 Web K8s Pod 终端
- **SQL AST 防绕过拦截**：
  - 引入纯 Rust Apache-2.0 的 `sqlparser`，重构 `crates/picket-gateway-db/src/sql_guard.rs`，按 PostgreSQL / MySQL 方言解析完整 AST，拦截多语句注入（`SELECT 1; DROP TABLE t;`）、注释绕过（`DR/**/OP`）、无 `WHERE` 的 `DELETE`/`UPDATE` 及 `DROP`/`TRUNCATE`/`ALTER`/`GRANT`/`REVOKE`。
- **MySQL 补全与代理结果脱敏**：
  - `crates/picket-gateway-db/src/mysql_proxy.rs` 支持客户端 `CLIENT_SSL` 升级为 `tokio-rustls` 加密通道；
  - `crates/picket-gateway-db` 为 PostgreSQL `DataRow` 与 MySQL `TextResultRow` 透明流增加敏感 Token 实时脱敏能力；
  - `apps/picket-server/src/api/db_query.rs` 扩展 Web SQL 工作台同时支持 **PostgreSQL 与 MySQL** 直查。
- **Web 控制台 K8s Pod 交互式终端**：
  - `apps/picket-web` 新增 `/k8s/:asset_id` 页面，列出目标集群 Pod/容器并直接以 `xterm.js` 连接 `/api/v1/ws/k8s/{asset_id}/exec`。
- **验收**：
  - [x] 集成测试 `apps/picket-server/tests/sql_ast_and_mysql_e2e.rs` 覆盖 SQL AST 绕过拦截、MySQL Web SQL 查询脱敏与代理 TLS。

### Step 33：目标机真自动改密计划、高危命令挂起审批放行与 PG `LISTEN/NOTIFY` 多节点高可用
- **数据库迁移** `migrations/202612260005_phase5_enterprise.sql`：新增 `rotation_schedules`、`command_approvals`、`web_apps`、`k8s_audit_events`。
- **真实目标机改密与定时调度**：
  - 实现 `apps/picket-server/src/rotation.rs`：支持通过直连或反向隧道真实登录目标 SSH（`chpasswd`）、PostgreSQL（`ALTER USER ... WITH PASSWORD`）、MySQL（`ALTER USER ... IDENTIFIED BY`）执行改密，仅在目标机返回成功后才原子更新 Vault 密文（失败自动回滚）；
  - 新增 `GET/POST/DELETE /api/v1/rotation-schedules` 及后台定时轮换任务循环。
- **高危命令实时挂起等待复核放行（JumpServer 招牌能力）**：
  - `CommandAction` 新增 `Review`；当 SSH 会话命中 `Review` 规则时挂起命令、写入 `command_approvals` 并触发 Webhook 通知管理员；管理员审批放行后自动继续执行，拒绝或超时自动取消；
  - 接口：`GET /api/v1/command-approvals`、`POST /api/v1/command-approvals/{id}/approve`、`POST /api/v1/command-approvals/{id}/deny`。
- **零 Redis 多节点高可用总线**：
  - 新增 `apps/picket-server/src/cluster_bus.rs` 基于 PostgreSQL `LISTEN/NOTIFY`（`picket_cluster_events`）跨节点实时同步会话强踢、Cedar 策略热刷新与命令审批决议。
- **验收**：
  - [x] 集成测试 `apps/picket-server/tests/enterprise_ops_e2e.rs` 验证真实目标改密、高危命令挂起放行/拒绝与 `LISTEN/NOTIFY` 跨实例广播。

### Step 34：内网 Web 应用零信任代理（Teleport App Access）与 K8s 细粒度动词审计
- **内网 Web 应用零信任反代**：
  - 新增 `GET/POST/DELETE /api/v1/web-apps` 与反代入口 `/app/{slug}`、`/app/{slug}/{*path}`（支持 HTTP/HTTPS 与 WebSocket 升级），校验 Picket 登录态与 Cedar `app:access` 策略，支持经直连或 `picket-agent` 反向隧道访问无公网 IP 内网后台（如内部 Grafana / Harbor / Jenkins），支持 Vault 托管请求头注入与全量访问审计。
- **K8s 细粒度动词/命名空间审计与短效客户端证书**：
  - 升级 `crates/picket-gateway-k8s` 解析所有 K8s 请求为 `(namespace, resource_kind, resource_name, verb)`，写入 `k8s_audit_events` 并支持按动作/命名空间审计查询（`GET /api/v1/audit/k8s`）；
  - 新增 `POST /api/v1/k8s/{asset_id}/client-cert` 签发短效 X.509 客户端证书与直连 kubeconfig。
- **验收**：
  - [ ] 集成测试 `apps/picket-server/tests/app_access_and_k8s_audit_e2e.rs` 覆盖 Web 应用反代鉴权/隧道穿透/审计以及 K8s 动词解析与客户端证书签发。

### Step 35：纯 Rust IronRDP 引擎集成（真实 Windows NLA 认证、实时画面渲染与图形录屏回放）
- 在 `crates/picket-gateway-rdp` 集成纯 Rust `ironrdp` 协议栈（`ironrdp-connector`、`ironrdp-session`、`ironrdp-pdu`、`ironrdp-graphics`、`ironrdp-tls`，纯 `rustls` 零 OpenSSL）：
  - 支持真实 Windows RDP 服务端连接（直连或反向隧道）、TLS/CredSSP NLA 凭据代填、实时解码位图更新为 PNG/RGBA 脏矩形帧并推送至浏览器 Canvas、转发完整键鼠输入与剪贴板事件；
  - 新增纯 Rust 图形录屏格式（Zstd 压缩帧时间线 `.pkr`），持久化至 `picket-audit` 存储，并暴露 `/api/v1/audit/recordings/{session_id}/rdp-frames` 与 Web 图形录像回放播放器。
- **验收**：
  - [ ] 单元测试与集成测试 `apps/picket-server/tests/rdp_gateway_e2e.rs` 验证 IronRDP 会话通道、脏矩形编码/解码、键鼠输入翻译与图形录像持久化回放。

### Step 36：Web 控制台 Phase 5 完整整合与全量验证推送
- Web 控制台整合：登录页动态 SSO 按钮、`/sql` 支持 PG/MySQL 双引擎、`/k8s/:asset_id` Pod 交互终端、`/approvals` 新增命令挂起复核 Tab、`/assets` 新增定时改密计划、`/apps` 内网 Web 应用零信任入口、`/rdp/:asset_id/:account_id` 实时位图渲染与录像回放；
- 运行 `cargo fmt --all`、`just check`、`just build-web` 与全量 `cargo test --workspace`，推送至 `origin/main`（**暂不升级版本号与发版**）。
- **验收**：
  - [ ] 全量单元测试、集成测试、`just check`、WASM 构建全部通过并推送 `main`。
