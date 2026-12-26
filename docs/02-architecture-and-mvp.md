# 02. Picket 架构与一期 MVP 设计文档

- **文档状态**：v1.1
- **适用仓库**：`weironz/picket`（MIT License）
- **核心技术栈**：100% Rust（`Tokio` + `Axum` + `Dioxus 0.7+` + `Russh` + `Cedar` + `IronRDP` + `SQLx`）
- **基础设施与编排**：PostgreSQL 16+、本地目录或 S3 对象存储、`Docker Compose`（Dev & Prod 一键拉起）、`justfile`（构建与 GitHub 发版）

---

## 1. 项目定位与核心设计原则

### 1.1 三位一体的产品融合模型

**Picket** 定位为新一代**纯 Rust 零信任特权访问管理（Zero-Trust PAM）平台**，在单一架构内有机融合三大标杆产品的核心优势：

| 吸收来源 | 吸收的核心基因 | 在 Picket 中的架构落点 |
| :--- | :--- | :--- |
| **Warpgate** | 极简交付、单二进制、无客户端侵入的协议透明代理 | 默认 **All-in-One 单二进制**（内嵌 Web WASM 前端）；原生 `ssh`、`sftp`、`psql`、`mysql`、`mstsc` 客户端无需安装插件即可直连透明代理。 |
| **Teleport** | 身份绑定、短效证书（Short-lived Certs）、免密接入、Agent 反向穿透 | 内置 **SSH CA & X.509 mTLS CA** 签发分钟级短效证书；提供几 MB 零依赖 `picket-agent` 主动外连建 `QUIC / Yamux` 隧道，内网防火墙**零入站开孔**。 |
| **JumpServer** | 企业级资产治理、权限审批、凭据托管、全协议录像与指令阻断 | 基于 **Cedar** 策略引擎实现 RBAC + ABAC + JIT 工单提权；内置信封加密 **Vault** 兼容无法改造 CA 的存量密码/密钥资产；提供实时会话监控、一键强踢、高危命令/SQL 拦截与无损审计回放。 |

### 1.2 五大工程铁律

1. **纯 Rust 内存安全与零 C 密码学依赖**：全栈使用 `rustls`（搭配 `aws-lc-rs` 或 `ring`），彻底剥离 OpenSSL 与 `libguac` 等 C 语言高危攻击面；核心业务 Crate 开启 `#![forbid(unsafe_code)]`。
2. **极简基础设施（PostgreSQL All-in-One）**：砍掉 Redis、RabbitMQ/Kafka 与 FFmpeg 视频转码节点。任务队列、跨节点实时广播、分布式锁与高频临时票据全部基于 PostgreSQL 原生机制与 Rust 进程内并发内存实现。
3. **双轨接入兼容（零信任优先 + 存量兜底）**：新资产/云主机优先走 **SSH CA 短效证书 + Agent 反向隧道**（真正无静态密码）；老旧设备/存量数据库走 **Vault 信封加密凭据透明代填**（用户全程不见真实密码）。
4. **Web 为主、桌面次之**：采用 **Dioxus 0.7+** 构建标准 HTML DOM + Tailwind CSS 的轻量 Web 控制台与多标签工作台，确保 URL 深链审批、Passkey 硬件认证及协议画布无缝嵌入；次期复用同一套 UI 演进 `Dioxus Desktop` 本地零信任连接器。
5. **单体起步、按角色无缝拆集群**：同一份 `picket-server` 编译产物，既支持中小企业 `--role all` 单进程开箱即用，也支持大型生产环境按 `--role control`（核心区）与 `--role gateway`（DMZ 接入区）水平扩展。

> [!IMPORTANT]
> **开源许可证合规边界**：Picket 仓库采用 **MIT License**。在引入第三方 Crate 时，CI 门禁必须通过 `cargo-deny` 强制拦截 `GPL` / `AGPL` 传染性依赖（仅允许 `MIT`、`Apache-2.0`、`BSD`、`ISC`、`MPL-2.0` 等宽松协议）。

---

## 2. 总体系统架构与部署拓扑

### 2.1 逻辑与物理分层架构图

```mermaid
flowchart TB
    subgraph Clients["用户接入侧 (Web 为主, 原生与桌面次之)"]
        Browser["浏览器 Web 端 (Dioxus WASM + xterm.js + IronRDP Web)"]
        NativeCLI["原生运维工具 (OpenSSH, SFTP, psql, DBeaver, mstsc)"]
        DesktopApp["Picket Client 桌面端 (次期: Dioxus Desktop + 本地证书与端口映射)"]
    end

    subgraph PicketServer["picket-server (支持单二进制 All-in-One 或 Control/Gateway 分离部署)"]
        subgraph GatewayLayer["协议接入与透明代理层 (DMZ Stateless Gateway)"]
            HTTPS["443 TCP/UDP 统一入口 (Axum Web/API, WSS 协议桥, QUIC/TLS 反向隧道)"]
            SSHProxy["2222 TCP SSH/SFTP 透明代理 (russh + vte 指令解析拦截)"]
            DBProxy["54320/33060 TCP 数据库代理 (三期: pgwire/MySQL + sqlparser-rs)"]
            RDPProxy["33890 TCP RDP 代理 (三期: IronRDP Server/Client)"]
        end

        subgraph ControlLayer["零信任控制与治理层 (Control Plane & Worker)"]
            IAM["身份认证中心 (OIDC, Passkey/WebAuthn, TOTP, 本地应急账号)"]
            InternalCA["内置双模 CA (SSH User/Host CA + X.509 mTLS CA)"]
            PolicyEngine["Cedar 策略与审批引擎 (RBAC + ABAC + JIT 工单)"]
            Vault["凭据保险箱 (ChaCha20-Poly1305 信封加密 + 自动改密任务)"]
            AuditHub["审计与实时风控中心 (在线监控, PG NOTIFY 强踢, 分片流式归档)"]
        end
    end

    subgraph Storage["极简持久化层 (无 Redis)"]
        PG[("PostgreSQL 16+ (业务表 + 分区审计表 + SKIP LOCKED 队列 + UNLOGGED 票据表)")]
        ObjStore[("对象存储 object_store (本地磁盘 / S3 / MinIO / OSS 存会话录像)")]
    end

    subgraph TargetNets["目标资产网络 (多云 VPC / 内网隔离区)"]
        DirectTargets["直连可达资产 (CA 免密主机 / Vault 托管主机与数据库)"]
        Agent["picket-agent 零信任边缘连接器 (二期: 主动外连 QUIC/Yamux 反向隧道)"]
        PrivateTargets["无公网入站隔离资产 (内网 Linux, Windows, RDS, K8s API)"]
    end

    Browser -->|"HTTPS / WSS"| HTTPS
    NativeCLI -->|"SSH 证书或复合账号"| SSHProxy
    NativeCLI -->|"原生 DB / RDP 协议"| DBProxy
    NativeCLI -->|"原生 RDP"| RDPProxy
    DesktopApp -->|"HTTPS 签发短效证书 + 隧道"| HTTPS

    HTTPS --> IAM
    HTTPS --> PolicyEngine
    SSHProxy --> PolicyEngine
    SSHProxy --> InternalCA
    SSHProxy --> Vault
    SSHProxy --> AuditHub

    ControlLayer --> PG
    AuditHub --> ObjStore

    SSHProxy -->|"直连模式"| DirectTargets
    Agent ==>|"主动外连 443 UDP(QUIC) / TCP(mTLS)"| HTTPS
    SSHProxy -.->|"经反向隧道多路复用寻址"| Agent
    Agent --> PrivateTargets
```

### 2.2 端口规划与连接路由机制

为了兼顾**防火墙友好性**与**原生客户端零配置直连**，Picket 仅暴露极少量清晰端口：

| 默认端口 | 协议 | 用途 | 目标资产路由（Target Routing）机制 |
| :--- | :--- | :--- | :--- |
| **`443 / TCP`** | TLS 1.3 (ALPN 分流) | Web 控制台、REST/Server Functions、WebSocket 终端流、mTLS 反向隧道回退 | HTTP Path / WebSocket Ticket 路由；ALPN 为 `picket-tunnel/1` 时切入 `yamux` 隧道接收器。 |
| **`443 / UDP`** | QUIC (`quinn`) | 二期 `picket-agent` 弱网抗丢包反向隧道首选入口 | mTLS 客户端证书中的 `spiffe://picket/agent/<agent_id>` 标识路由。 |
| **`2222 / TCP`** | SSH 2.0 (`russh`) | 原生 `ssh` / `scp` / `sftp` / IDE Remote SSH 透明代理 | **模式 1（复合用户名）**：`ssh alice#prod-web-01#root@picket.example.com -p 2222`（自动拆分 `Picket用户#资产标识#目标系统账号`）；<br>**模式 2（短效证书）**：证书 Extension 内直接携带目标路由或通过 `ProxyCommand` 隧道直达。 |
| **`54320 / 33060`** | PG / MySQL Wire *(三期)* | `psql` / `Navicat` / `DBeaver` 原生直连 | 利用 PG StartupPacket / MySQL Handshake 中的 `user` 或 `database` 字段编码（如 `alice#order-db`）路由。 |
| **`33890 / TCP`** | RDP *(三期)* | Windows `mstsc` / macOS Windows App 原生直连 | 解析 RDP X.224 连接请求中的 `Cookie: mstshash` 或动态生成的 `.rdp` 路由令牌。 |

### 2.3 无 Redis 架构：PostgreSQL + Rust 内存替代矩阵

| 传统 PAM 依赖 Redis 的场景 | Picket 的纯 Rust + PostgreSQL 实现方案 | 架构收益 |
| :--- | :--- | :--- |
| **实时强踢会话 / 策略变更广播** | 单机走 `tokio::sync::broadcast`；多节点走 **PostgreSQL `LISTEN / NOTIFY`** (`sqlx::postgres::PgListener`) 监听 `picket_control_events` 频道 | 毫秒级送达网关节点断开指定 `session_id` 或刷新缓存，零额外组件。 |
| **后台异步与定时任务队列** | **PostgreSQL `FOR UPDATE SKIP LOCKED`** 任务表 + `pg_try_advisory_lock` 定时调度器 | 任务入队与业务状态变更共享 **ACID 事务**（Transactional Outbox），绝不丢任务。 |
| **Web 终端一次性连接 Ticket** | 签发 **30 秒短效 Ed25519 令牌** + **PostgreSQL `UNLOGGED TABLE`** 记录一次性 `jti` 消费状态（`DELETE ... RETURNING` 原子防重放） | `UNLOGGED` 表不写 WAL 日志，具备内存级并发吞吐，重启自动清空且安全合规。 |
| **高频权限策略缓存与接口限流** | 进程内 **`moka`** 并发缓存（缓存编译后的 `cedar_policy::PolicySet`）+ **`governor`** 令牌桶限流 | Rust 多线程天然共享内存，策略鉴权耗时 `< 0.1 ms`，无跨网络序列化开销。 |

---

## 3. 核心技术栈清单

| 领域 | 选定 Crate / 工具 | 版本/生态说明 | 许可证 |
| :--- | :--- | :--- | :--- |
| **Web & 桌面 UI** | `dioxus` (`fullstack`, `web`, `desktop`, `router`) + Tailwind CSS v4 | 0.7+，Web 端输出标准 DOM + WASM，与 `axum` 深度同构 | MIT / Apache-2.0 |
| **Web 终端画布** | `wasm-bindgen` + 极薄封装 `xterm.js` (`@xterm/xterm` + `addon-fit` + `addon-webgl`) | 业务状态与 WebSocket 帧协议全在 Rust，仅终端格栅交由成熟组件处理浏览器 IME 与选区 | MIT |
| **异步底座与网络** | `tokio`、`axum`、`tower`、`tower-http`、`rustls` (`aws-lc-rs`) | 全异步无阻塞运行时，全程纯 Rust TLS 1.3 | MIT / Apache-2.0 / ISC |
| **身份认证 (IAM)** | `openidconnect`、`webauthn-rs`、`totp-rs`、`argon2` | 支持企业 SSO、Passkey / YubiKey 硬件密钥、TOTP 双因素与高强度密码哈希 | MIT / Apache-2.0 |
| **内置 CA 与加密** | `russh::keys` / `ssh-key`、`rcgen`、`chacha20poly1305`、`ed25519-dalek`、`secrecy`、`zeroize` | OpenSSH 证书签发、X.509 mTLS 签发、信封加密与敏感内存自动清零 | Apache-2.0 / MIT |
| **授权策略引擎** | `cedar-policy` | AWS 开源的形式化验证 RBAC + ABAC 策略语言引擎 | Apache-2.0 |
| **SSH / SFTP 代理** | `russh` (`>= 0.65.1`)、`russh-sftp`、`vte` | 同时承担下游 SSH Server 与上游 SSH Client，中间层流式审计与指令解析 | Apache-2.0 |
| **数据库与迁移** | `sqlx` (`postgres`, `runtime-tokio-rustls`, `uuid`, `chrono`, `json`) | 编译期 SQL 类型安全校验 + 内置嵌入式 `sqlx::migrate!` | MIT / Apache-2.0 |
| **录像与对象存储** | `object_store`（Apache Arrow 官方库）+ `zstd` | 一套接口无缝切换本地目录 (`LocalFileSystem`) 与 S3 / MinIO / 阿里云 OSS | Apache-2.0 |
| **可观测性与ID** | `tracing`、`tracing-subscriber`、`metrics`、`uuid` (`v7`) | 全链路 `session_id` 结构化日志追踪；时间有序 UUID v7 提升 PG B-Tree 索引写入性能 | MIT / Apache-2.0 |
| **二/三期扩展栈** | `quinn` + `yamux`（反向隧道）、`ironrdp`（RDP 代理与 WASM）、`pgwire` + `sqlparser`（DB 代理） | 模块预留，分阶段演进接入 | MIT / Apache-2.0 |

---

## 4. 核心子系统详细设计

### 4.1 身份认证与内置双模 CA（`picket-iam` & `picket-ca`）

1. **认证链路与会话安全**：
   - 用户登录支持 **本地密码 + TOTP / Passkey (WebAuthn)** 或 **企业 OIDC SSO + 可选二次 MFA**。
   - Web 会话采用 `HttpOnly + Secure + SameSite=Lax` Cookie 承载会话标识，并在服务端维护设备指纹、空闲超时（默认 30 分钟）与管理员强制下线能力。
   - **Step-up MFA（敏感操作二次认证）**：连接被标记为 `critical` 级别的资产或审批高危工单时，实时唤起浏览器 WebAuthn TouchID / YubiKey 或 TOTP 二次挑战。
2. **SSH CA 免密接入闭环（吸收 Teleport 核心体验）**：
   - 系统初始化时自动生成一对 **Ed25519 SSH User CA** 密钥与一对 **SSH Host CA** 密钥（私钥使用主密钥信封加密后持久化于 PG）。
   - 目标 Linux 服务器只需配置一次信任（或由二期 `picket-agent` 自动接管）：
     ```text
     # /etc/ssh/sshd_config
     TrustedUserCAKeys /etc/ssh/picket_user_ca.pub
     ```
   - 当用户通过鉴权发起 SSH 连接时，`picket-gateway-ssh` **在内存中动态生成一次性临时密钥对**，调用 `picket-ca` 签发一张**有效期仅 5 分钟**的 OpenSSH 用户证书（`valid_principals` 仅含授权的目标系统账号如 `ubuntu`，`extensions` 仅按策略开启/关闭 `permit-pty`、`permit-port-forwarding`），建连完毕后临时私钥立即在内存中 `zeroize` 销毁！
   - **收益**：目标机无需维护任何 `authorized_keys`，也无需在数据库托管静态密码，彻底消除凭据泄露风险。

### 4.2 信封加密凭据保险箱（`picket-vault` —— 存量兼容底座）

针对无法修改 `sshd_config` 的网络设备、老旧服务器及数据库账号，提供高安全级信封加密：

```text
[Root Master Key (KEK, 32B)]  <-- 来自环境变量 PICKET_MASTER_KEY / 外部 KMS（绝不落库）
       │
       ▼ ChaCha20-Poly1305 解密 (AAD = key_version)
[Data Encryption Key (DEK, 32B)]  <-- 密文存于 vault_keys 表，支持无停机密钥轮换
       │
       ▼ ChaCha20-Poly1305 解密 (独立 96-bit 随机 Nonce, AAD = asset_account_id || tenant_id)
[明文密码 / SSH 私钥 (SecretBox)]  <-- 仅在网关握手瞬间存在内存，握手结束自动 Zeroize
```

> [!CAUTION]
> **防密文移植攻击（Ciphertext Transplanting Protection）**：加密每条资产凭据时，必须将 `asset_account_id`（UUID）作为 AEAD 的 **AAD（Additional Authenticated Data）** 绑定进认证标签。即使攻击者拥有数据库写权限，把高权限资产 A 的密文覆盖到低权限资产 B 的行上，网关解密时也会因 AAD 校验失败直接拒绝！

### 4.3 Cedar 策略引擎与风控模型（`picket-policy`）

Picket 不手写僵化的传统 `role_asset_mapping` 硬编码判断，而是以 **AWS Cedar** 作为唯一策略裁决核心（PDP）。管理员既可在 UI 通过图形化表单生成标准策略，也可直接编写高级 ABAC 规则：

```cedar
// 示例 1：研发组在工作日办公时间内，可免审批以只读/普通账号连接开发环境主机（排除端口转发）
permit (
    principal in Picket::UserGroup::"dev-backend",
    action in [Picket::Action::"ssh:connect", Picket::Action::"sftp:read"],
    resource in Picket::AssetGroup::"env-dev"
)
when {
    resource.os_account == "developer" &&
    context.mfa_verified == true &&
    context.local_hour >= 8 && context.local_hour <= 22
};

// 示例 2：生产核心资产必须同时具备 MFA 验证与处于有效期内的 JIT 审批工单，且严禁非办公网 IP
permit (
    principal,
    action == Picket::Action::"ssh:connect",
    resource
)
when {
    resource.env == "prod" &&
    context.mfa_verified == true &&
    context.has_approved_ticket == true &&
    ip(context.client_ip).isInRange(ip("10.0.0.0/8"))
};

// 示例 3：显式红线策略（forbid 优先级永远高于 permit）
forbid (
    principal,
    action == Picket::Action::"ssh:port_forward",
    resource
)
when {
    resource.env == "prod"
};
```

### 4.4 SSH/SFTP 透明代理与流式指令审计全链路（`picket-gateway-ssh` & `picket-audit`）

```mermaid
sequenceDiagram
    autonumber
    actor User as 运维用户 (Web 终端 / 原生 ssh)
    participant GW as picket-gateway-ssh
    participant PDP as Cedar 策略与票据校验
    participant AuthBox as picket-ca / picket-vault
    participant Target as 目标 SSH 主机
    participant Audit as picket-audit (PG + ObjectStore)

    alt Web 终端接入
        User->>PDP: POST /api/v1/sessions/ticket (选定资产 + 账号)
        PDP-->>User: 校验 Cedar 策略通过，写入 UNLOGGED 表并返回 30s 一次性 Ticket
        User->>GW: WSS /api/v1/ws/ssh?ticket=xxx
        GW->>PDP: 原子消费 Ticket (DELETE ... RETURNING)
    else 原生 OpenSSH 客户端接入 (2222 端口)
        User->>GW: ssh alice#prod-01#ubuntu@picket -p 2222 (公钥/密码+OTP)
        GW->>PDP: 认证用户身份并评估 Cedar Action::"ssh:connect"
    end

    GW->>AuthBox: 请求上游认证凭据 (优先签发 5min SSH CA 证书，否则解密 Vault 凭据)
    AuthBox-->>GW: 返回内存态 SecretBox 临时证书或凭据
    GW->>Target: 建立上游 russh 客户端连接并完成认证 (随即 Zeroize 凭据)
    GW->>Audit: 创建在线会话记录 (status = active)，注册 PG NOTIFY 强踢监听

    loop 双向字节流透明代理与实时风控
        User->>GW: 输入键流 / 执行 Exec 或 SFTP 请求
        GW->>GW: 命令提取器 + 高危规则匹配 (如 rm -rf /, mkfs, chmod 777)
        alt 命中 Block 阻断规则
            GW-->>User: 拦截输入，向终端注入红色告警提示并记录风险事件
            GW->>Audit: 写入高危阻断审计事件 (severity = critical)
        else 正常放行
            GW->>Target: 转发数据帧
            Target-->>GW: 返回 PTY 输出帧 (同步喂入 vte 虚拟终端提取真实命令行)
            GW-->>User: 转发输出帧 (+ 异步广播给管理员实时旁路监控通道)
            GW->>Audit: 缓冲写入 asciinema v2 (.cast.zst) 分片流
        end
    end

    Note over GW,Audit: 会话结束或收到管理员 PG NOTIFY 强踢指令
    GW->>Audit: 封口压缩 .cast.zst 上传 object_store，计算 SHA-256 写入 PG 并更新 status = closed
```

> [!TIP]
> **工程细节：如何解决 SSH 终端“命令提取不准”的行业通病？**
> 如果只简单拼接用户的 `stdin` 按键流，遇到 **Tab 自动补全、上下方向键翻历史命令、Ctrl+R 搜索、退格修改** 时提取出的命令全是乱码。Picket 采用**三级协同提取策略**：
> 1. **`exec` / `subsystem(sftp)` 通道**：直接从 SSH 协议帧精确读取完整执行参数与 SFTP 文件读写路径（100% 精确，无法绕过）；
> 2. **交互式 `pty` 通道**：为每个会话维护一个轻量级 **`vte` 虚拟屏幕行状态机**，当检测到用户发送回车（`\r`）时，结合当前光标所在行的回显快照解析真实提交的命令文本；
> 3. **风控兜底**：对于 `Block` 级红线规则，在输入回车转发给上游前先对当前输入行缓冲区做预匹配拦截；若发现用户进入 `vim` / `python` 交互子进程或 Base64 编码输入，记录上下文审计标记供事后回放溯源。

### 4.5 前端与工作台架构（`picket-web` —— Dioxus 0.7+）

`picket-web` 将管理后台与会话工作台整合为同一个单页/全栈应用，打包后通过 `rust-embed` 直接嵌入 `picket-server` 二进制，无需额外部署 Nginx：

- **统一路由树（支持 URL 深链直达）**：
  - `/login`：账号密码、OIDC 跳转、Passkey 一键登录（通过 `web-sys` 调用 `navigator.credentials.get`）。
  - `/workspace`：**多标签分屏运维工作台**（左侧可折叠资产树与快速搜索 `Cmd/Ctrl + K`，右侧支持多 SSH 标签页并排分屏、SFTP 可视化文件上传下载抽屉）。
  - `/assets` & `/vault`：资产目录、标签管理、账号托管与连通性测试。
  - `/policies`：Cedar 策略管理与**权限模拟器**（输入“某用户 + 某时间 + 某资产”实时干跑测试 Allow/Deny 及命中的策略 ID）。
  - `/audit/live` & `/audit/sessions/:id`：**在线会话实时监控墙**（一键接入旁路围观、一键强踢切断）与 **Asciinema Web 录像倍速播放器**（右侧联动显示命令时间轴，点击某条历史命令直接跳转到对应录像秒数！）。

### 4.6 AI 融合架构与三大安全红线（PAM for AI + AI in PAM）

Picket 将 AI 能力划分为**“管控 AI Agent 访问基础设施（PAM for AI）”**与**“内置 AI 辅助治理（AI in PAM）”**两翼，采取**一期零成本数据模型预留、二/三期分步点亮**策略：

1. **PAM for AI —— AI Agent 访问基础设施的安全闸门（Phase 2 核心差异化能力）**：
   - **内置受控 MCP (Model Context Protocol) 网关（`picket-mcp`）**：Coding Agent / SRE Agent 不直接持有任何主机 SSH 私钥或生产数据库密码，而是通过 Picket 受控 MCP 接口请求执行受限操作。
   - **Agent 身份与人类责任人（Sponsor）强绑定**：支持 `principal_type = 'ai_agent'` 且强制关联 `sponsor_user_id`；Cedar 策略默认限制 Agent 仅能执行只读指令或 `SELECT` 查询。
   - **高危动作 Human-in-the-Loop（人在回路实时挂起审批）**：当 Agent 试图执行变更指令或写 SQL 时，网关实时挂起请求并推送给人类责任人单次确认放行，审计流完整归因 `human:alice (via agent:sre-bot)`。
2. **AI in PAM —— 可插拔智能治理辅助（Phase 2 / Phase 3）**：
   - **自然语言起草 Cedar 策略（NL-to-Cedar Copilot）**：将中文权限意图转为 Cedar 代码草稿，**强制经本地 `cedar_policy::Validator` 形式化校验 + 权限模拟器干跑确认**后方可生效。
   - **事后会话风险自动摘要（Session Risk Summarizer）**：会话结束后由 PG `SKIP LOCKED` 异步队列驱动，先经 Rust 高熵/正则脱敏管道（Secret Scrubbing）抹除密码与密钥，再调用私有化模型生成结构化风险摘要存入 `sessions.ai_risk_summary`。
   - **工作台只读排障副驾**：解释终端报错并给出排查建议命令（仅填入候选框，严禁 AI 自动执行）。
3. **死守三大安全红线**：
   - **红线 1（确定性主链路铁律）**：**严禁大模型参与实时访问控制裁决或高危指令阻断热路径**（规避推理延迟、幻觉与终端输出 Prompt Injection），实时准入与阻断 100% 由确定性的 `Cedar` 与 `vte` / `sqlparser-rs` AST 裁决。
   - **红线 2（默认 Opt-in + 私有模型优先 + 出站脱敏）**：AI 模块默认关闭，优先对接企业内网私有化 `Ollama / vLLM`（OpenAI 兼容接口），外发文本强制执行敏感凭据脱敏。
   - **红线 3（零外部组件膨胀）**：不拆分独立 Python/Go AI 微服务，语义检索直接复用 **PostgreSQL `pgvector`** 扩展，保持“单二进制 + 单 PostgreSQL”极简架构。

---

## 5. PostgreSQL 核心数据库模型设计

所有主键统一采用 **`UUID`（应用层生成时间有序的 UUID v7）**，兼顾全局唯一性与 B-Tree 顺序插入局部性。

### 5.1 核心实体关系图（ERD）

```mermaid
erDiagram
    USERS ||--o{ USER_GROUP_MEMBERS : "belongs to"
    USER_GROUPS ||--o{ USER_GROUP_MEMBERS : "contains"
    USERS ||--o{ WEBAUTHN_CREDENTIALS : "registers"
    USERS ||--o{ USERS : "sponsors (ai_agent)"

    ASSETS ||--o{ ASSET_ACCOUNTS : "exposes"
    VAULT_KEYS ||--o{ ASSET_ACCOUNTS : "encrypts via DEK"
    AGENTS ||--o{ ASSETS : "proxies (Phase 2)"

    POLICIES }o--|| USERS : "authored by"
    COMMAND_RULES }o--|| USERS : "configured by"

    USERS ||--o{ ACCESS_TICKETS : "requests (Phase 2)"
    ASSETS ||--o{ ACCESS_TICKETS : "targets"

    USERS ||--o{ SESSIONS : "initiates"
    ASSETS ||--o{ SESSIONS : "connects to"
    ASSET_ACCOUNTS ||--o{ SESSIONS : "authenticates as"
    SESSIONS ||--o{ SESSION_COMMANDS : "executes"
    SESSIONS ||--o| RECORDINGS : "archives"
    USERS ||--o{ AUDIT_EVENTS : "triggers"
```

### 5.2 一期核心表结构定义要点

| 表名 | 表类型 | 核心字段与索引设计 |
| :--- | :--- | :--- |
| **`users`** | 常规表 | `id (uuid PK)`, `username (unique)`, `email`, `principal_type ('human' / 'service' / 'ai_agent')`, `sponsor_user_id (uuid FK nullable)`, `password_hash`, `totp_secret_enc`, `oidc_subject`, `status`, `role (admin/auditor/member)`, `created_at` |
| **`user_groups`** / **`user_group_members`** | 常规表 | 映射组织架构与团队角色，直接同步映射为 Cedar `UserGroup` 父子实体图（Entity Hierarchy）。 |
| **`webauthn_credentials`** | 常规表 | `id`, `user_id (FK)`, `credential_id (bytea unique)`, `passkey_json (jsonb)`（序列化存储 `webauthn-rs` 的 `Passkey` 状态与防克隆签名计数器）。 |
| **`ca_keypairs`** | 常规表 | `id`, `ca_type ('ssh_user' / 'ssh_host' / 'x509_internal')`, `public_key`, `encrypted_private_key (bytea)`, `nonce`, `dek_id`, `is_active`。 |
| **`vault_keys`** | 常规表 | `id (uuid PK)`, `key_version (int)`, `encrypted_dek (bytea)`, `nonce (bytea)`, `state ('active' / 'decrypt_only')` —— 支持主密钥平滑轮换。 |
| **`assets`** | 常规表 | `id (uuid PK)`, `name`, `protocol ('ssh' / 'postgres' / 'mysql' / 'rdp')`, `host`, `port`, `auth_mode ('ssh_ca' / 'vault')`, `agent_id (nullable)`, `host_key_fingerprint`, `tags (jsonb, GIN 索引)`, `env ('dev' / 'staging' / 'prod')`。 |
| **`asset_accounts`** | 常规表 | `id (uuid PK)`, `asset_id (FK)`, `os_username`（如 `root`/`ubuntu`）, `secret_type ('none_ca' / 'password' / 'ssh_key')`, `dek_id (FK nullable)`, `ciphertext (bytea nullable)`, `nonce (bytea nullable)`（**AAD 绑定 `id`**）。 |
| **`policies`** | 常规表 | `id`, `name`, `description`, `cedar_text (text)`, `is_enabled (bool)`, `version (int)` —— 每次变更后通过 PG `NOTIFY picket_control_events` 触发全集群 `moka` 策略重编译。 |
| **`command_rules`** | 常规表 | `id`, `name`, `pattern_type ('regex' / 'prefix' / 'exact')`, `pattern`, `action ('audit_high' / 'block' / 'terminate_session')`, `apply_tags (jsonb)`。 |
| **`sessions`** | 常规表 | `id (uuid PK)`, `user_id`, `principal_type`, `sponsor_user_id (nullable)`, `asset_id`, `os_username`, `protocol`, `client_source ('web' / 'native_ssh' / 'mcp_agent')`, `client_ip`, `gateway_node_id`, `status ('active' / 'closed' / 'terminated')`, `ai_risk_summary (jsonb nullable)`, `started_at`, `ended_at`, `close_reason`。 |
| **`session_commands`** | 按月分区表 | `id`, `session_id`, `executed_at`, `channel_type ('pty' / 'exec' / 'sftp')`, `command_text`, `risk_action` —— 建立 `to_tsvector('simple', command_text)` **GIN 索引**实现秒级历史命令检索。 |
| **`recordings`** | 常规表 | `session_id (PK FK)`, `format ('asciinema_v2_zst' / 'ironrdp_stream')`, `object_key`, `size_bytes`, `duration_ms`, `sha256_checksum`（防篡改校验）。 |
| **`audit_events`** | 按月分区表 | `id`, `occurred_at`, `actor_id`, `event_type`, `target_type`, `target_id`, `client_ip`, `decision ('allow' / 'deny')`, `detail (jsonb)`。 |
| **`connection_tickets`** | **`UNLOGGED`** | `ticket_hash (bytea PK)`, `user_id`, `asset_id`, `asset_account_id`, `client_ip`, `expires_at` —— WebSocket 建连一次性原子消费票据。 |
| **`background_jobs`** | 常规队列表 | `id`, `job_type`, `payload (jsonb)`, `status`, `run_at`, `attempts`, `locked_by` —— 基于 `SELECT ... FOR UPDATE SKIP LOCKED` 驱动异步任务。 |

---

## 6. Cargo Workspace 工程结构与依赖边界

> [!NOTE]
> **全栈 Rust 的关键编译隔离经验**：Dioxus 前端需要编译到 `wasm32-unknown-unknown` 目标，绝不能间接依赖 `tokio`、`sqlx`、`russh` 等服务端原生库。因此必须抽出纯数据结构与接口契约层 **`picket-api-types`**（仅依赖 `serde`、`uuid`、`chrono`、`validator`），供前后端零成本共享 DTO！

```text
picket/
├── Cargo.toml                  # Workspace 根配置 (统一锁定版本、lints 与安全编译参数)
├── deny.toml                   # cargo-deny 许可证与 CVE 安全门禁配置
├── justfile                    # 统一命令入口：测试环境、正式构建、Docker 打包与 GitHub 发版
├── Dockerfile                  # 多阶段纯 Rust 生产构建 (Dioxus WASM + picket-server 极简运行镜像)
├── compose.yaml                # 生产环境 Docker Compose 一键拉起 (内网隔离 PG + picket-server)
├── compose.dev.yaml            # 开发测试环境 Docker Compose 一键拉起 (PG + MinIO + SSH 测试靶机)
├── .env.example                # 环境变量配置模板
├── migrations/                 # SQLx PostgreSQL 数据库迁移脚本
├── docs/
│   ├── README.md               # 文档目录总索引
│   ├── 01-research-and-tech-selection.md
│   ├── 02-architecture-and-mvp.md
│   └── 03-development-plan.md
├── crates/
│   ├── picket-api-types/       # [WASM 安全] 前后端共享 DTO、分页查询、WebSocket 二进制帧协议定义
│   ├── picket-core/            # 领域模型、统一 AppError、配置模型、安全封装 (SecretBox)
│   ├── picket-db/              # SQLx PostgreSQL Repository、PgListener 广播总线、SKIP LOCKED 队列
│   ├── picket-ca/              # 内置 SSH User/Host CA 与 X.509 CA 证书签发器
│   ├── picket-vault/           # ChaCha20-Poly1305 信封加密引擎 (KEK/DEK + AAD 校验)
│   ├── picket-iam/             # 登录会话、Argon2id、TOTP、WebAuthn/Passkey、OIDC 客户端
│   ├── picket-policy/          # Cedar Schema 定义、策略编译器、moka 内存缓存与鉴权评估器
│   ├── picket-audit/           # 审计入库、vte 终端命令解析器、asciinema (.cast.zst) 录制器、object_store
│   ├── picket-gateway-ssh/     # russh 下游 Server + 上游 Client 透明代理、SFTP 审计、实时旁路流与强踢
│   ├── picket-mcp/             # [Phase 2] PAM for AI：受控 MCP 基础设施网关与 Agent 人在回路审批
│   └── picket-ai/              # [Phase 2/3] AI in PAM：脱敏管道、NL-to-Cedar 起草与私有模型会话风险摘要
└── apps/
    ├── picket-web/             # Dioxus 0.7+ Web 前端 (管理台 + 多标签 xterm.js 工作台 + 录像回放器)
    ├── picket-server/          # 主二进制：挂载 Axum API、内嵌 picket-web 静态产物、启动 SSH 代理与后台任务
    ├── picket-agent/           # [Phase 2] 内网零信任 QUIC/Yamux 反向隧道边缘连接器
    └── picket-client/          # [Phase 2] Dioxus Desktop 桌面连接器 + picket CLI
```

### 6.2 WebSocket 终端二进制协议帧规范（`picket-api-types`）

为避免 JSON Base64 编码带来的 33% 带宽膨胀与延迟，Web 终端与 `picket-server` 之间的 WebSocket 采用**极简首字节 Tag 二进制帧**：

- `0x00 + [UTF-8/Raw Bytes]`：终端标准输入/输出字节流（双向）
- `0x01 + [u16 cols (BE)] + [u16 rows (BE)]`：浏览器窗口大小调整（Resize PTY）
- `0x02 + [JSON Payload]`：控制与告警信令（如：触发高危命令拦截弹窗提示、管理员强踢断开原因通知、Ping/Pong 延迟测量）

### 6.3 容器化一键编排与 `justfile` 构建发版体系

1. **开发环境一键拉起（`compose.dev.yaml` + `just dev-up`）**
   - 自动编排 **PostgreSQL 16**、**MinIO**（模拟生产 S3 对象存储桶 `picket-recordings`）以及一台开箱即用的 **OpenSSH 测试靶机容器 `target-ssh`**（同时支持静态密码登录与挂载 Picket 导出的 `picket_user_ca.pub` 验证短效证书免密）。
   - 支持宿主机热重载开发（`just dev`）及 `--profile fullstack` 全容器化端到端回归验证。
2. **生产环境一键拉起（`compose.yaml` + `just prod-up`）**
   - 极简双服务架构（`postgres` + `picket-server`）：`postgres` 置于独立 `internal` Docker 网络，**不向宿主机暴露 5432 端口**；`picket-server` 通过多阶段 `Dockerfile` 构建为非 root 最小运行时镜像，仅暴露 `443`（HTTPS/WSS/QUIC）与 `2222`（SSH 透明代理），启动时自动执行幂等数据库迁移。
3. **本地正式构建与 GitHub 自动发版（`justfile`）**
   - **`just build-release`**：串行执行前端 `dx build --release`、静态资源嵌入校验、`cargo build --release -p picket-server`（开启 LTO 与符号裁剪），产出独立可分发压缩包与 `.sha256` 校验文件。
   - **`just release-github vX.Y.Z`**：自动运行全量质量门禁（`fmt` + `clippy` + `cargo-deny` + `test`）、执行正式构建打包、创建签名 Git Tag 并调用 `gh release create` 将正式二进制包、校验和与 `compose.yaml` 部署清单一键发布到 GitHub Releases。

---

## 7. 一期 MVP 范围定义与实施路线图

### 7.1 MVP 范围边界（克制做深，拒绝半成品）

| 模块 | **Phase 1 MVP 包含（In-Scope）** | **推迟至 Phase 2 / Phase 3（Out-of-Scope）** |
| :--- | :--- | :--- |
| **部署与存储** | `picket-server` 单二进制（内嵌 Web 前端）+ PostgreSQL + 本地/S3 录像存储 | 多地域异地多活网关路由 |
| **身份认证** | 本地账号（Argon2id）+ **TOTP MFA** + **OIDC 单点登录**（留好 Passkey 表结构与 `principal_type` Agent 身份钩子） | LDAP / AD 增量同步、SCIM、AI Agent 受控凭证签发 |
| **接入与免密** | **内置 SSH User CA 短效证书免密接入** + **Vault 信封加密密码/私钥透明代填**（直连网络可达资产） | `picket-agent` 内网 QUIC/Yamux 反向穿透（**Phase 2 首要目标**）、自动定时改密 |
| **协议覆盖** | **SSH 交互终端**（Web 多标签工作台 + 原生 `ssh` 2222 端口直连）+ **SFTP 文件传输与审计** | 受控 MCP Server 网关（Phase 2）、PG/MySQL 代理（Phase 3）、IronRDP（Phase 3） |
| **权限与风控** | **Cedar 策略引擎**（用户/用户组 -> 资产/标签/系统账号 + 时段/IP 条件）+ **策略在线模拟器** + **高危命令正则拦截/自动断连** | 多级 JIT 工单审批流、NL-to-Cedar 策略生成助手（Phase 2） |
| **审计与监控** | **在线会话列表**、**管理员实时画面旁路围观（Live Watch）**、**一键强踢（PG NOTIFY）**、**历史命令全文搜索**、**Asciinema 录像倍速回放与命令联动跳转**（表结构预留 `ai_risk_summary`） | 私有模型事后脱敏风险摘要与 `pgvector` 语义检索（Phase 3） |
| **客户端形态** | **Web 端（Dioxus 0.7+）** + 原生 OpenSSH / SFTP 客户端透明兼容 | `picket-client` Dioxus Desktop 桌面端与 `picket` CLI（Phase 2） |

### 7.2 Phase 1 MVP 四阶段迭代里程碑（M1 ~ M4）

```mermaid
flowchart LR
    M1["M1: 工程底座与安全核心 (Workspace, PG, Vault, SSH CA, IAM)"] --> M2["M2: Cedar 策略与 SSH 代理 (russh 2222, 免密/代填, 命令拦截)"]
    M2 --> M3["M3: WebSocket 桥与流式审计 (WSS 帧协议, asciinema 归档, 围观与强踢)"]
    M3 --> M4["M4: Dioxus Web 控制台 (多标签 SSH/SFTP, 策略模拟, 录像回放)"]
```

1. **里程碑 M1：工程骨架、密码学底座与身份认证**
   - 搭建 Cargo Workspace、`cargo-deny` 门禁、配置加载与 `sqlx` 数据库初始化迁移；
   - 实现 `picket-vault`（KEK/DEK 信封加密 + AAD 防移植单元测试）与 `picket-ca`（SSH User CA 自动初始化与 5 分钟短效证书签发测试）；
   - 实现 `picket-iam`（登录认证、TOTP 绑定校验、OIDC 接入、会话中间件）。
2. **里程碑 M2：Cedar 策略引擎与原生 SSH/SFTP 透明代理闭环**
   - 实现 `picket-policy`（Cedar Entity/Schema 映射、`moka` 策略缓存 + PG `NOTIFY` 失效）；
   - 实现 `picket-gateway-ssh` 监听 `2222` 端口：打通 `ssh user#asset#os_user@host -p 2222` 认证 -> Cedar 裁决 -> **SSH CA 免密或 Vault 凭据代填** -> 上游主机建连；
   - 集成 `vte` 命令提取器与 `command_rules` 高危命令实时阻断。
3. **里程碑 M3：WebSocket 协议桥、全链路审计与在线管控**
   - 实现 `UNLOGGED` 一次性 Ticket 签发与 `/api/v1/ws/ssh` 二进制帧多路复用桥接 + Web SFTP 文件上传下载 API；
   - 实现 `picket-audit`：流式录制 `.cast.zst` 并通过 `object_store` 归档（带 SHA-256 完整性校验），命令异步批量入库 PG；
   - 实现**管理员在线会话实时旁路订阅**与 **`PG NOTIFY` 跨节点毫秒级强踢会话**。
4. **里程碑 M4：Dioxus Web 控制台、多标签工作台与单二进制打包**
   - 使用 Dioxus 0.7+ 完成管理台（资产/Vault、用户组、Cedar 编辑器与模拟器、命令风控规则）；
   - 完成 `/workspace` 多标签 Web SSH 工作台（`wasm-bindgen` 桥接 `xterm.js` WebGL 渲染 + 在线 SFTP 文件管理器）；
   - 完成 `/audit` 在线监控墙与**命令时间轴联动的录像播放器**；将前端产物内嵌进 `picket-server` 单二进制交付。

### 7.3 MVP 验收标准（Definition of Done）

- [x] **极简部署验收**：在一台全新 Linux 主机上，仅提供一个空 PostgreSQL 库和 `PICKET_MASTER_KEY` 环境变量，启动单个 `picket-server` 二进制即可在 3 秒内自动完成表迁移、内置 SSH CA 初始化并打开 Web 控制台。
- [x] **双轨免密验收**：
  - 对配置了 `TrustedUserCAKeys` 的目标机，无任何静态密码即可通过 Web 终端和本机 `ssh -p 2222` 秒级登入，且目标机 `auth.log` 可见有效期限为 5 分钟的临时证书记录；
  - 对未配置 CA 的存量机器，通过 Vault 托管密码可透明登入，全流程浏览器 Network 面板与客户端内存中无法提取目标机明文密码。
- [x] **实时风控与强踢验收**：在终端输入配置的红线命令（如 `rm -rf /`）时被网关实时拦截且目标机未执行；管理员在另一浏览器点“强制断开”后，会话在 `< 200 ms` 内切断。
- [x] **审计不可抵赖验收**：会话结束后可立即在网页倍速回放录像、全文检索刚敲过的任意命令并一键跳到对应播放时间点，录像文件哈希校验通过。
- [x] **安全与性能基线**：全仓库 `cargo clippy` 零警告、`cargo deny check` 全绿；单台 2C4G 网关实例稳定承载 `>= 500` 并发活跃 SSH 会话且无内存泄漏。

---

## 8. 后续演进路线图（Post-MVP）

- **Phase 2（零信任纵深、PAM for AI 与桌面连接器）**：
  1. **`picket-agent` 反向隧道**：基于 `quinn` (QUIC) + `yamux` (TLS TCP 回落) 穿透无公网 IP 的多云私有 VPC，支持单机模式与网段连接器（Subnet Connector）模式；
  2. **`picket-mcp`（AI Agent 受控基础设施网关）+ NL-to-Cedar 策略起草助手**：为 AI Coding/SRE Agent 提供绑定人类责任人（Sponsor）的只读受控 MCP 通道及写操作人在回路实时审批；
  3. **JIT 临时提权审批流**：生产环境默认零常驻权限，按需发起 1~4 小时访问工单，支持企微/飞书/钉钉 Webhook 一键审批自动激活 Cedar 上下文；
  4. **Passkey (WebAuthn) 全流程无密码认证** + **`picket-client` (Dioxus Desktop + CLI)** 本地证书托管与端口透明隧道。
- **Phase 3（全协议 PAM、数据治理与智能审计分析）**：
  1. **数据库透明代理与 Web SQL 工作台**：基于 `pgwire` / MySQL Wire 协议 + **`sqlparser-rs` AST 语法树审计**（精准拦截无 `WHERE` 的 `DELETE/UPDATE`、`DROP`、大批量拖库以及敏感字段动态脱敏）；
  2. **纯 Rust RDP 远程桌面**：基于 **`IronRDP`** 实现原生 `mstsc` 代理与浏览器 `ironrdp-web` (WASM) 高帧率直连、剪贴板/磁盘映射细粒度开关与原始指令流无损录像回放；
  3. **`picket-ai` 私有模型脱敏审计风险摘要与 `pgvector` 语义检索** + **Kubernetes / 内网 Web 应用零信任代理（IAP）** 与存量密码定时自动轮换引擎。
