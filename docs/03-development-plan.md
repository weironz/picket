# 03. Picket 一期 MVP 详细分步开发计划

- **文档状态**：v1.0
- **适用仓库**：`weironz/picket`
- **关联架构文档**：[02-architecture-and-mvp.md](./02-architecture-and-mvp.md)
- **执行准则**：小步快跑、每步可编译、每步有自动化测试、全程通过 `just` 与 `Docker Compose` 驱动验证。

---

## 1. 开发阶段依赖拓扑图

一期 MVP 拆分为 **4 大里程碑（M1 ~ M4）、共 11 个有序工程步骤（Step 0 ~ Step 10）**。严格遵循自底向上的无环依赖顺序，确保任意步骤合并主干时工作区始终处于 `cargo check` 与测试全绿状态：

```mermaid
flowchart TD
    subgraph M1["里程碑 M1: 工程基建、存储与安全核心"]
        S0["Step 0: 工程骨架与容器基建 (Workspace, deny.toml, justfile, Compose)"]
        S1["Step 1: 共享契约与核心原语 (picket-api-types, picket-core)"]
        S2["Step 2: PG 存储层与无 Redis 总线 (picket-db, migrations, NOTIFY, Queue)"]
        S3["Step 3: 密码学双底座 (picket-vault 信封加密 + picket-ca 短效证书)"]
        S4["Step 4: 身份认证与会话管控 (picket-iam: Argon2id, TOTP, OIDC)"]
    end

    subgraph M2["里程碑 M2: Cedar 策略与原生 SSH 透明代理"]
        S5["Step 5: 资产目录 API 与 Cedar 引擎 (picket-policy + 权限模拟器)"]
        S6["Step 6: 流式审计与终端命令解析器 (picket-audit: vte, asciinema, S3/Local)"]
        S7["Step 7: 原生 SSH/SFTP 透明代理网关 (picket-gateway-ssh: 2222 端口直连闭环)"]
    end

    subgraph M3["里程碑 M3: WebSocket 协议桥与实时管控"]
        S8["Step 8: WebSocket 终端桥、Web SFTP 与实时旁路围观/强踢 (picket-server)"]
    end

    subgraph M4["里程碑 M4: Dioxus Web 控制台与正式发版"]
        S9["Step 9: Dioxus 0.7+ Web 管理台、多标签 xterm.js 工作台与录像回放器 (picket-web)"]
        S10["Step 10: 单二进制静态内嵌、500 并发压测与 v0.1.0 GitHub 正式发版"]
    end

    S0 --> S1
    S1 --> S2
    S1 --> S3
    S2 --> S3
    S3 --> S4
    S4 --> S5
    S2 --> S6
    S5 --> S7
    S6 --> S7
    S7 --> S8
    S8 --> S9
    S9 --> S10
```

---

## 2. 分步实施详细拆解（Step 0 ~ Step 10）

### Step 0：工程骨架、安全门禁与容器化基建（M1）

- **目标**：建立全栈 Cargo Workspace 骨架，固化许可证与安全审计门禁，打通 `just dev-up`（开发测试靶场一键拉起）与 `just prod-up`（生产编排一键拉起）。
- **核心产出文件**：
  - `Cargo.toml`（Workspace 统一依赖版本、`[workspace.lints]` 开启 `unsafe_code = "forbid"` 业务默认规则、Release LTO 优化配置）
  - `deny.toml`（仅放行 `MIT` / `Apache-2.0` / `BSD-*` / `ISC` / `MPL-2.0` / `Unicode-3.0`，严禁 `GPL` / `AGPL`）
  - `justfile`、`Dockerfile`、`compose.dev.yaml`、`compose.yaml`、`.env.example`、`.gitignore`
  - 所有子 Crate 的最小可编译占位 `Cargo.toml` 与 `src/lib.rs`（或 `src/main.rs`）
- **详细任务清单**：
  - [x] 初始化 `crates/*`（9 个库 Crate）与 `apps/picket-server`、`apps/picket-web` 骨架；
  - [x] 配置 `compose.dev.yaml`：包含 `postgres:16-alpine`、`minio`（自动初始化 `picket-recordings` 桶）以及 `target-ssh`（预置测试账号及挂载 CA 公钥目录的 OpenSSH 靶机容器）；
  - [x] 配置 `compose.yaml` 与多阶段 `Dockerfile`：内网隔离 PostgreSQL + 非 root `picket-server` 运行镜像；
  - [x] 编写 `justfile` 全生命周期命令（环境初始化、测试栈启停、代码检查、正式打包、GitHub Release 发版）。
- **验收命令与标准**：
  - 运行 `just dev-up` 后，`postgres`、`minio`、`target-ssh` 全部进入 `healthy` 状态；
  - 运行 `just check`（`cargo fmt --check` + `cargo clippy` + `cargo deny check`）零错误通过；
  - `cargo check --target wasm32-unknown-unknown -p picket-api-types` 编译通过。

---

### Step 1：共享契约层与核心基础库（`picket-api-types` & `picket-core`）（M1）

- **目标**：定义前后端 WASM 100% 共享的数据契约与二进制协议帧，构建服务端统一配置、错误模型与敏感内存保护工具。
- **前置依赖**：Step 0
- **核心产出模块**：
  - `crates/picket-api-types/src/{auth, asset, policy, session, audit, ws_frame, pagination}.rs`
  - `crates/picket-core/src/{config, error, security, id, event}.rs`
- **详细任务清单**：
  - [x] 在 `picket-api-types` 中实现 WebSocket 终端帧编解码器 `TerminalWsFrame`（`0x00` 数据帧、`0x01` Resize 帧、`0x02` JSON 控制告警帧），编写往返属性单元测试；
  - [x] 定义统一 API 响应信封、错误码枚举及用户/资产/策略/会话/审计分页查询 DTO（内建 `PrincipalType: Human | Service | AiAgent` 与 `sponsor_user_id` 责任人归因字段，为二期 `PAM for AI` 预留契约）；
  - [x] 在 `picket-core` 中实现 `PicketConfig`（支持环境变量 `PICKET_*` 与可选 `picket.toml` 合并，启动时强校验 `PICKET_MASTER_KEY` 长度与熵值）；
  - [x] 封装基于 `secrecy::SecretBox` 与 `zeroize` 的 `MasterKey`、`PlainSecret` 类型（确保 `Debug` / `Display` 永远只输出 `[REDACTED]`），以及基于 `uuid::Uuid::now_v7()` 的有序 ID 生成器；
  - [x] 定义 `ControlEvent` 枚举（`KillSession { session_id, reason }`、`ReloadPolicies { version }`、`ReloadCommandRules`）及 `ControlEventBus` 异步 Trait。
- **验收命令与标准**：
  - `cargo test -p picket-api-types -p picket-core` 全绿；
  - `cargo build --target wasm32-unknown-unknown -p picket-api-types` 零原生依赖污染。

---

### Step 2：PostgreSQL 存储底座与无 Redis 基础设施（`picket-db`）（M1）

- **目标**：落地完整的一期 PostgreSQL 表结构迁移，实现基于 PG 原生特性的事件广播总线、一次性原子票据表与持久化异步任务队列。
- **前置依赖**：Step 1
- **核心产出模块**：
  - `migrations/202612260001_init_schema.sql`
  - `crates/picket-db/src/{pool, event_bus, ticket_store, job_queue, partition_mgr, repos/*}.rs`
- **详细任务清单**：
  - [x] 编写初始 SQL 迁移脚本：创建 `users`（预留 `principal_type`、`sponsor_user_id`）、`user_groups`、`user_group_members`、`webauthn_credentials`、`ca_keypairs`、`vault_keys`、`assets`、`asset_accounts`、`policies`、`command_rules`、`sessions`（预留 `principal_type`、`sponsor_user_id`、`ai_risk_summary jsonb`）、`recordings`；
  - [x] 创建按月 Range 分区的 `session_commands`（含 `GIN` 全文检索索引）与 `audit_events`，并在 `partition_mgr.rs` 实现启动时及每月定时自动预建当前月与下两个月分区的幂等任务；
  - [x] 创建 `UNLOGGED TABLE connection_tickets`，实现 `issue_ticket()` 与单语句原子防重放消费 `consume_ticket()`（`DELETE ... WHERE ticket_hash = $1 AND expires_at > now() RETURNING *`）；
  - [x] 实现 `PgControlEventBus`：封装 `sqlx::postgres::PgListener`（含断线指数退避自动重连）与进程内 `tokio::sync::broadcast` 二级分发；
  - [x] 实现基于 `FOR UPDATE SKIP LOCKED` 的 `PgJobQueue` 与基于 `pg_try_advisory_lock` 的定时清理 Worker（自动清理过期 `connection_tickets` 与僵尸会话状态）。
- **验收命令与标准**：
  - 启动 `just dev-up` 后执行 `just db-migrate` 成功建表；
  - 集成测试验证：并发 50 个协程同时消费同一张 `connection_ticket`，严格只有 1 个协程拿到 `Some(Ticket)`，其余 49 个返回 `TicketInvalidOrUsed`；
  - 集成测试验证：连接 A 发送 `pg_notify`，连接 B 的 `PgControlEventBus` 在 `< 20ms` 内收到反序列化后的 `ControlEvent`。

---

### Step 3：密码学双底座 —— 信封加密 Vault 与内置 SSH CA（`picket-vault` & `picket-ca`）（M1）

- **目标**：打通零信任免密（5 分钟短效 OpenSSH 证书签发）与存量密码代填（KEK/DEK 信封加密 + AAD 防密文移植）两大核心安全引擎。
- **前置依赖**：Step 2
- **核心产出模块**：
  - `crates/picket-vault/src/{envelope, rotation}.rs`
  - `crates/picket-ca/src/{ssh_ca, x509_ca}.rs`
- **详细任务清单**：
  - [x] 实现 `VaultService`：首次启动若 `vault_keys` 为空，自动生成 32 字节随机 `DEK`，使用环境变量中的 `Root KEK` 通过 `ChaCha20-Poly1305` 加密落库；
  - [x] 实现资产凭据加解密接口 `seal_account_secret(account_id, plaintext)` / `open_account_secret(account_id, ...)`，强制将 `account_id` 字节写入 AEAD 的 `AAD`；支持平滑 `rotate_dek()` 重加密；
  - [x] 实现 `SshCaService`：首次启动自动生成 Ed25519 `SSH User CA` 与 `SSH Host CA` 密钥对（私钥经 `VaultService` 信封加密入库），并提供导出 `TrustedUserCAKeys` 公钥文本的接口；
  - [x] 实现 `issue_ephemeral_ssh_cert(principal, ttl_secs, extensions, key_id)`：在内存中实时生成临时 Ed25519 密钥对并用 User CA 签发短效 OpenSSH 证书（默认 TTL = 300 秒，KeyID 写入 `picket:user=<username>:session=<uuid>` 便于目标机 `/var/log/auth.log` 联合溯源！）。
- **验收命令与标准**：
  - 单元测试验证 AAD 防移植：将 `account_a` 的密文复制到 `account_b` 解密必然返回 `AuthenticationTagMismatch`；
  - 集成测试验证：将 `SshCaService` 导出的公钥挂载入 `compose.dev.yaml` 的 `target-ssh` 容器，使用签发的 5 分钟临时证书在无密码情况下成功通过 SSH 握手认证，且等待过期后连接被 `sshd` 拒绝。

---

### Step 4：身份认证与会话管控（`picket-iam`）（M1）

- **目标**：完成用户认证闭环（本地账号 + Argon2id + TOTP MFA + OIDC 单点登录）、安全 Cookie 会话中间件与登录防爆破限流。
- **前置依赖**：Step 3
- **核心产出模块**：
  - `crates/picket-iam/src/{password, totp, oidc, session, middleware, bootstrap}.rs`
- **详细任务清单**：
  - [x] 实现首次启动 Bootstrap：若 `users` 表为空，根据环境变量 `PICKET_INIT_ADMIN_USER` / `PICKET_INIT_ADMIN_PASSWORD`（或随机生成打印到控制台一次性日志）创建初始超级管理员；
  - [x] 实现 `Argon2id`（OWASP 推荐参数：m=19456 KiB, t=2, p=1）密码哈希与校验；
  - [x] 实现 `totp-rs` 双因素绑定（生成 `otpauth://` URI 供前端渲染二维码，TOTP 种子经 `picket-vault` 加密落库）与登录二次挑战流；
  - [x] 实现基于 `openidconnect` 的标准 Authorization Code + PKCE 单点登录回调与用户自动映射（JIT Provisioning）；
  - [x] 实现 `Axum` 认证 Extractor (`CurrentUser`)、RBAC 管理接口守卫及基于 `governor` 的按 IP + 用户名双维度登录限流器。
- **验收命令与标准**：
  - API 集成测试覆盖：首次登录 -> 强制绑定 TOTP -> 携带错误/正确 TOTP 校验 -> 会话超时与主动登出 -> 连续 5 次错误密码触发 `429 Too Many Requests` 并记录 `audit_events`。

---

### Step 5：资产治理 API 与 Cedar 策略引擎（`picket-policy`）（M2）

- **目标**：完成资产/账号/用户组管理 API，嵌入 AWS Cedar 策略引擎，实现微秒级内存权限裁决与在线权限干跑模拟器。
- **前置依赖**：Step 4
- **核心产出模块**：
  - `crates/picket-policy/src/{schema.cedarschema, engine, entities, simulator}.rs`
  - `apps/picket-server/src/api/{users, groups, assets, policies, command_rules}.rs`
- **详细任务清单**：
  - [x] 编写官方 `picket.cedarschema`：定义 `User`、`UserGroup`、`Asset`（含 `env`、`protocol`、`os_account`、`tags` 属性）、`Action`（`ssh:connect`、`ssh:exec`、`ssh:port_forward`、`sftp:read`、`sftp:write`）及 `Context`（`client_ip`、`mfa_verified`、`local_hour`、`has_approved_ticket`）；
  - [x] 实现保存策略时的编译期静态校验（调用 `cedar_policy::Validator` 拦截拼写或类型错误的策略并给出精确行号提示）；
  - [x] 实现 `PolicyEvaluator`：使用 `moka` 缓存已编译 `PolicySet` 与实体图，订阅 `PgControlEventBus::ReloadPolicies` 实现多节点毫秒级热更新；
  - [x] 实现 `POST /api/v1/policies/simulate` 模拟器接口：输入任意“用户 + 资产账号 + 动作 + 模拟 IP/时间”，返回 `Allow / Deny` 及命中的具体策略列表；
  - [x] 完成资产、托管账号（只写不回显密文）、用户组及命令风控规则的 REST / Server Functions API。
- **验收命令与标准**：
  - 策略引擎测试覆盖：普通 Permit、跨组继承 Permit、时段/IP ABAC 条件判断、`forbid` 一票否决覆盖 `permit`、非法 Cedar 语法保存时返回 400 明细诊断。

---

### Step 6：流式审计引擎与终端指令解析器（`picket-audit`）（M2）

- **目标**：实现抗绕过的终端命令提取器、高危命令预匹配风控器，以及基于 `zstd` 压缩与 `object_store` 归档的 `asciinema v2` 录像引擎。
- **前置依赖**：Step 2
- **核心产出模块**：
  - `crates/picket-audit/src/{vte_tracker, risk_matcher, recorder, storage, player_stream}.rs`
- **详细任务清单**：
  - [x] 实现 `TerminalCommandTracker`（基于 `vte::Parser`）：跟踪当前交互行虚拟缓冲区，正确处理退格 (`\x08`/`\x7f`)、光标左右移动、Ctrl+U/Ctrl+W 行擦除、Tab 补全回显合并，在回车提交点精确输出真实命令字符串；
  - [x] 实现 `CommandRiskMatcher`：预编译 `RegexSet` 匹配 `command_rules`，返回 `Allow`、`AuditHigh`、`Block`（拦截该回车帧并向客户端终端回写 ANSI 红色阻断横幅）或 `TerminateSession`（立即断开连接）；
  - [x] 实现 `AsciinemaRecorder`：按 `asciinema v2` 标准（首行 JSON Header + `[elapsed_sec, "o", "data"]` NDJSON 行）流式喂入 `async-compression` (`zstd`) 编码器，写入本地临时缓冲并在会话关闭时上传 `object_store`（支持本地目录或 `compose.dev.yaml` 中的 MinIO S3），同时计算流式 `SHA-256` 存入 `recordings` 表；
  - [x] 实现历史命令批量异步刷库通道（`mpsc` 缓冲 + 定时/定量批量 `UNNEST` 插入 `session_commands`）与全文检索查询接口。
- **验收命令与标准**：
  - 构造包含“输入 `rm -r` -> 按 Tab 补全为 `rm -rf /tmp/a` -> 退格改成 `rm -rf /` -> 回车”的真实 PTY 字节流回放测试，`TerminalCommandTracker` 精准提取出 `rm -rf /` 并触发 `Block`；
  - 录制的 `.cast.zst` 解压后可被标准 `asciinema play` CLI 无报错直接播放，且 SHA-256 校验一致。

---

### Step 7：原生 SSH/SFTP 透明代理网关核心（`picket-gateway-ssh`）（M2）

- **目标**：打通 `2222` 端口原生 OpenSSH / SFTP 透明代理全闭环（支持复合用户名路由、CA 短效证书免密 / Vault 密码私钥代填、命令实时阻断、在线强踢）。
- **前置依赖**：Step 5、Step 6
- **核心产出模块**：
  - `crates/picket-gateway-ssh/src/{server, router, upstream, bridge, sftp_tap, registry}.rs`
- **详细任务清单**：
  - [x] 实现 `russh::server::Server`：解析复合登录名（同时兼容 `#` 与 `+` 分隔符，如 `alice#prod-web-01#ubuntu@picket -p 2222`），验证用户密码+OTP 或用户 SSH 公钥；
  - [x] 调用 `PolicyEvaluator` 校验 `Action::"ssh:connect"`（对端口转发请求单独校验 `Action::"ssh:port_forward"`，默认拒绝防内网跳板滥用）；
  - [x] 实现 `UpstreamConnector`：根据资产 `auth_mode` 自动选择 ① 调用 `picket-ca` 签发 5 分钟内存态 OpenSSH 证书免密握手，或 ② 调用 `picket-vault` 解密密码/私钥握手（建连后立即 `zeroize`），并校验目标机 `host_key_fingerprint`（支持 TOFU 首次信任或严格校验防中间人）；
  - [x] 实现 `SessionBridge` 核心双向泵（注意该引擎**同时复用于原生 SSH Channel 与 Step 8 的 WebSocket 终端流**！）：串联 `CommandRiskMatcher`、`TerminalCommandTracker`、`AsciinemaRecorder` 与在线实时旁路 `broadcast::Sender<Bytes>`，并严格设置 `russh` 窗口背压防止大文件 `cat` 撑爆网关内存；
  - [x] 对 `exec` 通道直接拦截匹配整条命令；对 `sftp` 子系统解析 SFTP 数据包中的 `OPEN` / `REMOVE` / `RENAME` 路径写入 `session_commands`；
  - [x] 实现 `ActiveSessionRegistry`：订阅 `PgControlEventBus::KillSession`，收到指令后立即向客户端发送断开原因帧并 `abort` 上下游连接。
- **验收命令与标准**：
  - 使用宿主机原生 `ssh` 与 `sftp` 客户端直连 `localhost:2222` 穿透登录 `target-ssh` 靶机（分别跑通 SSH CA 免密与 Vault 密码代填两条路径）；
  - 触发 `Block` 命令被实时拦截；通过数据库 `NOTIFY` 发送强踢事件，原生 `ssh` 会话在 `< 200ms` 内断开。

---

### Step 8：WebSocket 终端桥、Web SFTP 与实时围观 API（M3）

- **目标**：将 `SessionBridge` 能力通过高性能二进制 WebSocket 暴露给 Web 端，支持浏览器多标签 SSH、Web SFTP 文件上传下载及管理员实时画面旁路围观。
- **前置依赖**：Step 7
- **核心产出模块**：
  - `apps/picket-server/src/ws/{ssh_ws, live_watch_ws}.rs`
  - `apps/picket-server/src/api/{tickets, sftp, audit}.rs`
- **详细任务清单**：
  - [x] 实现 `POST /api/v1/sessions/ticket`：校验当前登录态与 Cedar 策略，在 `connection_tickets` (`UNLOGGED`) 生成 30 秒有效一次性 Ticket；
  - [x] 实现 `GET /api/v1/ws/ssh?ticket=...`：原子消费 Ticket 后直接复用 `UpstreamConnector` + `SessionBridge`，按 `TerminalWsFrame` 二进制协议转发 PTY 输入输出、窗口 Resize 与高危阻断提示事件；
  - [x] 实现 `GET /api/v1/ws/watch/:session_id`（仅限具备审计权限的管理员）：只读订阅 `ActiveSessionRegistry` 中目标会话的实时屏幕广播流，实现零侵入实时协同围观；
  - [x] 实现基于 `russh-sftp` 的流式 Web SFTP 接口（列目录 `GET /sftp/ls`、流式下载 `GET /sftp/download`、Multipart 流式上传 `POST /sftp/upload`，全程流式转发不落网关本地磁盘，同步记录 SFTP 审计日志）；
  - [x] 实现录像流读取接口 `GET /api/v1/audit/recordings/:session_id/stream`（读取 `object_store` 并校验完整性返回回放流）。
- **验收命令与标准**：
  - 编写 Rust `tokio-tungstenite` 自动化端到端测试：申请 Ticket -> 建立 WSS 连接 -> 发送 `whoami\r` -> 收到靶机输出 -> 第二个管理员 WSS 围观连接同步收到相同屏幕字节流 -> 重复使用同一 Ticket 被 `401` 拒绝。

---

### Step 9：Dioxus 0.7+ Web 控制台与多标签运维工作台（`picket-web`）（M4）

- **目标**：交付高颜值、零卡顿的纯 Rust (`Dioxus 0.7+` + Tailwind CSS) 企业级 Web 界面，打通管理、运维连接与审计回放三大闭环。
- **前置依赖**：Step 8
- **核心产出模块**：
  - `apps/picket-web/src/{app, router, api_client, state}.rs`
  - `apps/picket-web/src/components/{xterm_canvas, sftp_drawer, cast_player, policy_editor}.rs`
  - `apps/picket-web/src/pages/{login, workspace, assets, users, policies, command_rules, live_sessions, audit_logs}.rs`
- **详细任务清单**：
  - [x] **登录与安全设置页 (`/login`, `/profile`)**：账号密码登录、TOTP 二维码绑定与验证码挑战、OIDC 一键登录按钮；
  - [x] **多标签分屏工作台 (`/workspace`)**：
    - 左侧资产树（按环境/标签分组 + `Cmd/Ctrl + K` 极速检索一键连接）；
    - 右侧多标签栏 + 左右/上下分屏容器；
    - `XtermCanvas` 组件（`wasm-bindgen` 桥接 `xterm.js` + `addon-fit` + `addon-webgl`，对接 `TerminalWsFrame` 二进制 WebSocket，支持剪贴板复制粘贴、断线重连提示与高危拦截 Toast 告警）；
    - 侧滑 `SftpDrawer` 文件管理器（目录面包屑导航、拖拽上传进度条、一键下载/删除）；
  - [x] **资产、Vault 与系统 CA 页 (`/assets`, `/settings/ca`)**：资产与托管账号增删改查、一键复制系统 `SSH User CA` 公钥及目标机一行安装命令；
  - [x] **用户组、Cedar 策略与命令风控页 (`/users`, `/policies`, `/risk-rules`)**：Cedar 策略代码编辑器 + 右侧**实时权限模拟器面板**；高危命令正则规则配置；
  - [x] **审计中心 (`/audit/live`, `/audit/history`)**：
    - 在线会话实时监控墙（展示持续时长、来源 IP、一键“实时围观”弹窗、一键“强制断开”）；
    - 历史会话与全文命令搜索页 + **联动式录像播放器**（左侧终端倍速/进度条回放，右侧展示该会话执行的所有命令列表，点击任意命令直接 Seek 跳转到对应播放秒数！）。
- **验收命令与标准**：
  - `just build-web` 成功产出压缩后的 WASM 与静态资源包；
  - 浏览器全流程走通：管理员创建资产与策略 -> 打开 `/workspace` 同时并排开 2 个 SSH 终端标签 + 上传下载 SFTP 文件 -> 另一窗口实时围观并强踢 -> 在 `/audit/history` 搜索刚才输入的命令并点击跳转回放录像。

---

### Step 10：单二进制嵌入、并发压测与 `v0.1.0` GitHub 正式发版（M4）

- **目标**：将前端构建产物无缝内嵌至 `picket-server` 单二进制，完成生产级 `Docker Compose` 验收、安全压测，并通过 `justfile` 发布首个正式版到 GitHub Releases。
- **前置依赖**：Step 9
- **详细任务清单**：
  - [x] 在 `picket-server` 中通过 `rust-embed`（或 `tower-http` 静态回退）内嵌 `picket-web/dist`，支持 SPA 前端路由 History Fallback 与强缓存 `immutable` 头；
  - [x] 编写并发压测工具（`tests/load_ssh.rs`）：单实例模拟 500 条并发 SSH 会话持续输出日志并录制审计流，验证内存曲线平稳、FD 正常释放、无死锁；
  - [x] 使用 `just prod-up`（基于生产 `compose.yaml`）在全新空白卷从零拉起并跑通 MVP 验收清单全部条目；
  - [x] 执行 `just release-github v0.1.0`：自动跑完门禁、构建生产二进制归档包与 SHA-256 校验文件、打 Git Tag 并上传发布至 `weironz/picket` GitHub Releases。
- **验收标准**：
  - [02-architecture-and-mvp.md](./02-architecture-and-mvp.md) 第 7.3 节全部 **Definition of Done** 勾选项 100% 达成！

---

## 3. 容器化环境与 `justfile` 标准作业流程（SOP）

### 3.1 日常开发联调工作流

```bash
# 1. 首次克隆仓库后：安装必要工具并生成本地开发 .env (含随机 32B PICKET_MASTER_KEY)
just setup

# 2. 一键拉起开发依赖环境 (PostgreSQL 16 + MinIO S3 + target-ssh 测试靶机)
just dev-up

# 3. 执行数据库迁移并启动本地热重载开发
just db-migrate
just dev

# 4. 提交代码前运行全套质量与安全许可证门禁
just check
just test
```

### 3.2 生产环境一键部署工作流

```bash
# 1. 复制并配置生产环境变量 (设置强密码与 64 位 hex PICKET_MASTER_KEY)
cp .env.example .env

# 2. 一键构建/拉取并后台启动生产栈 (内网隔离 PG + 非 root picket-server)
just prod-up

# 3. 查看健康状态与日志
just prod-logs
```

### 3.3 本地正式构建与发版到 GitHub 工作流

```bash
# 仅在本地执行完整正式构建 (编译 Dioxus WASM -> 内嵌编译 picket-server Release -> 生成 dist/ 压缩包与 sha256)
just build-release

# 一键发版到 GitHub Releases (自动门禁检查 -> 本地正式打包 -> 创建并推送 git tag -> gh release create 上传产物)
just release-github v0.1.0
```

---

## 4. 关键工程风险矩阵与应对预案

| 风险项 | 触发场景 | 架构与编码阶段应对措施 |
| :--- | :--- | :--- |
| **大流量输出撑爆网关内存 (OOM)** | 用户在 SSH 终端执行 `cat /dev/urandom` 或 `yes` 导致下游浏览器消费慢于上游产出 | 利用 `russh` 协议原生 Channel Window 流量控制 + 有界 `mpsc::channel(256)` 传递背压；旁路围观通道采用 `broadcast` 滞后丢帧策略（`RecvError::Lagged` 时仅提示围观端刷新，绝不阻塞主运维会话）。 |
| **`wasm32` 前端误引入服务端原生 Crate** | 共享代码层不小心依赖了 `tokio::net` 或 `sqlx` 导致前端编译报错 | 严格遵守 `picket-api-types` 零异步运行时依赖准则，并在 `just check` 中强制包含 `--target wasm32-unknown-unknown` 编译检查。 |
| **`russh` 协议层安全漏洞** | SSH 暴露在公网/DMZ 面临预认证 DoS 或畸形包攻击 | 锁定 `russh >= 0.65.1`，在 `russh::server::Config` 显式收紧 `auth_rejection_time`、`inactivity_timeout` 与最大并发未认证连接数，并在 `just check` 常态化运行 `cargo deny check advisories`。 |
| **PostgreSQL 分区表跨月漏建导致审计入库失败** | 到了新自然月尚未创建对应的 `session_commands_YYYY_MM` 分区 | 双重保险：① `partition_mgr` 每次启动及每日定时预建未来 3 个月分区；② 为分区主表挂载 `DEFAULT` 默认兜底分区（`CREATE TABLE ... PARTITION OF ... DEFAULT`），确保极端情况下绝不丢审计数据。 |
