# Phase 7 — 浅色主题、RustFS 默认对象存储与 Warpgate 全能力对齐

本文档记录 Picket Phase 7 迭代的架构设计、变更清单与验证结果。

## 1. 默认浅色模式与外观设置页（`/settings/appearance`）

- **设计系统升级**（`apps/picket-web/assets/app.css`）：
  - 默认启用浅色模式（`:root, :root[data-theme="light"]`），保留高对比度深色模式（`:root[data-theme="dark"]`）。
  - 移除硬编码深色色值，全部收敛至语义化 CSS 变量（含输入框、表格悬停、徽章、代码框、Toast、终端区、模态遮罩、登录页背景）。
  - 新增界面密度切换（`data-density="comfortable" | "compact"`）。
- **主题控制器与终端联动**（`apps/picket-web/assets/picket-bridge.js`）：
  - 新增 `window.PicketTheme`（`get` / `resolved` / `set` / `apply` / `getDensity` / `setDensity`），默认 `'light'`，持久化于 `localStorage['picket_theme']`。
  - 支持 **跟随系统**（监听 `prefers-color-scheme: dark`）。
  - 切换主题时实时同步所有已打开的 `xterm.js` 会话与回放终端配色（`XTERM_THEME_LIGHT` / `XTERM_THEME_DARK`）。
- **外观设置页**（`apps/picket-web/src/pages/appearance.rs`）：
  - 侧边栏新增 **外观设置** 入口，提供 **浅色模式（默认） / 深色模式 / 跟随系统** 三张可视化预览卡片、界面密度开关与终端配色预览。

## 2. 默认集成 RustFS（纯 Rust S3 兼容对象存储）

- **生产 Compose**（`compose.yaml`）：
  - 集成 `rustfs/rustfs:latest`（Apache-2.0），挂载独立卷 `picket_rustfs_data:/data`，严格隔离于 `picket-internal` 内网（不暴露宿主机端口）。
  - `picket-server` 默认配置 `PICKET_STORAGE_BACKEND=s3`、`PICKET_S3_ENDPOINT=http://rustfs:9000`、`PICKET_S3_BUCKET=picket-recordings`。
- **启动自动建桶**（`crates/picket-audit/src/storage.rs`）：
  - 新增纯 Rust AWS SigV4 `ensure_bucket_exists` 与 `RecordingStore::init_from_config`，首次启动时自动创建 `picket-recordings` 桶，做到零手工配置即用。
- **环境模板**（`.env.example`）：同步更新默认 `PICKET_STORAGE_BACKEND=s3` 及 RustFS 变量说明。

## 3. Warpgate 核心能力补齐（全纯 Rust / 零 C OpenSSL / 零 GPL）

### 3.1 VNC 协议支持（`crates/picket-gateway-vnc`）
- 纯 Rust 实现 RFB 3.3 / 3.7 / 3.8 握手与 RFC 6143 §7.2.2 bit-reversed DES VNC Auth（`des = "0.9"`，无 `unsafe`）。
- Cedar Schema 新增 `vnc:connect` 动作；支持直连 TCP 与 `picket-agent` 反向穿透隧道。
- Vault 密码仅在服务端完成 DES 挑战应答，永不下发浏览器。
- 新增 WebSocket 二进制桥接 `GET /api/v1/ws/vnc/{asset_id}/{account_id}` 与前端 Canvas 页面 `/vnc/:asset_id/:account_id`。

### 3.2 原生 LDAP / Active Directory 认证接入（`crates/picket-iam/src/ldap.rs`）
- 引入纯 Rust `ldap3 = { version = "0.12", default-features = false, features = ["tls-rustls-ring"] }`（零 OpenSSL C、零 Kerberos C FFI）。
- 支持 LDAP / LDAPS / StartTLS、每目录自定义根 CA PEM、RFC 4515 过滤器防注入转义、bind-search-rebind 登录鉴权与目录用户同步。
- 管理接口：`GET/POST /api/v1/ldap/providers`、`DELETE /api/v1/ldap/providers/{id}`、`POST /api/v1/ldap/providers/{id}/test`、`POST /api/v1/ldap/providers/{id}/sync`。
- 登录接口 `POST /api/v1/auth/login` 在本地密码校验未命中时自动回落至已启用的 LDAP/AD 目录并按策略自动建号。

### 3.3 外部密钥管理对接：Infisical / HashiCorp Vault / OpenBao（`crates/picket-vault/src/external.rs`）
- 复用纯 Rust `reqwest` (`rustls-tls`) 实现：
  - HashiCorp Vault / OpenBao KV v2（`/v1/{mount}/data/{path}`，`X-Vault-Token` / `X-Vault-Namespace`）
  - Infisical v3 API（`/api/v3/secrets/raw/{key}`，`Authorization: Bearer`）
- 支持每密钥源自定义根 CA PEM 及 `ext://<slug>/<key>` / `ext://<slug>/<path>#<key>` 引用解析。
- 管理接口：`GET/POST /api/v1/secret-providers`、`DELETE /api/v1/secret-providers/{id}`、`POST /api/v1/secret-providers/{id}/test`、`POST /api/v1/secret-providers/{id}/fetch`（掩码预览）。

### 3.4 后量子密码（PQC）与每目标自定义 CA
- 复用 `russh 0.67.1` 内置 `kex-mlkem` / `kex-mlkem-nistp` 能力，在 `crates/picket-gateway-ssh/src/server.rs` 提供 `pqc_preferred_kex`：
  - `default`：仅经典算法兼容
  - `preferred`（默认）：优先 `mlkem768x25519-sha256`、`mlkem768nistp256-sha256`、`mlkem1024nistp384-sha384` 并兼容经典回落
  - `required`：强制 ML-KEM 混合后量子协商
- 新增全局策略接口 `GET/PUT /api/v1/settings/pqc`（持久化于 `system_settings`）。
- 为 `assets` 新增 `custom_ca_pem` 与 `pqc_mode` 字段，并在 `picket-gateway-k8s`、LDAP/LDAPS、外部密钥源中统一接入每目标/每端点自定义 CA 严格 TLS 校验。

## 4. 数据库迁移

- 新增 `migrations/202612270007_phase7_warpgate_parity.sql`：
  - 扩展 `assets.protocol`、`sessions.protocol` 支持 `'vnc'`，扩展 `sessions.client_source` 支持 `'web_vnc'`
  - 为 `assets` 添加 `custom_ca_pem`、`pqc_mode`
  - 新建 `ldap_providers`、`external_secret_providers`、`system_settings` 表
