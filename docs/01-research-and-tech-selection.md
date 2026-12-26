# 01. 同类产品调研与纯 Rust 技术栈选型报告

- **文档状态**：v1.0
- **适用项目**：`weironz/picket`（纯 Rust 零信任 PAM 平台）
- **调研基线时间**：2026 Q4

---

## 1. 调研背景与目标

企业基础设施访问控制正在经历从**传统边界堡垒机（Bastion Host / 静态密码代填）**向**零信任身份感知访问（Zero-Trust PAM / 短效证书 + 免入站暴露）**的代际演进。

目前开源与商业生态中具有代表性的三款产品——**Warpgate**、**JumpServer** 与 **Teleport**——各自代表了三种截然不同的产品心智与技术取舍，但也各自存在明显短板：
- **Warpgate** 极简优雅、单二进制纯 Rust，但缺乏内网反向穿透、短效证书 CA、企业级审批工单与细粒度策略治理；
- **JumpServer** 资产管理、工单审批与国情合规审计最完善，但历史包袱极重（横跨 Python/Go/Vue/C 十余个组件，强依赖 Redis/Celery/Guacamole/FFmpeg 转码集群），且核心心智仍偏传统静态凭据托管；
- **Teleport** 零信任短效证书与反向隧道架构最为先进，但体系庞大（Go + C 依赖）、对无法改造证书的老旧存量密码资产兼容性弱，且诸多企业治理能力（细粒度审批流、设备信任等）锁定在昂贵的商业版中。

**Picket 的目标**：基于 **100% 纯 Rust 技术栈**，融合三者核心优势，打造一款**“Warpgate 般极简单二进制交付 + Teleport 般零信任短效证书与反向穿透 + JumpServer 般完备资产审批与全协议无损审计”**的新一代零信任 PAM 平台，面向用户**以 Web 端为主、桌面端次之**。

---

## 2. 同类标杆产品横向深度对比

### 2.1 产品定位与架构全景对比

| 对比维度 | **Warpgate** | **JumpServer (v4 / v5)** | **Teleport** | **Picket（本项目目标）** |
| :--- | :--- | :--- | :--- | :--- |
| **标准安全分类** | 轻量透明堡垒机 (Bastion Host) | 传统开源堡垒机 / PAM (PASM) | 基础设施访问平台 / IAP (ZTNA) | **新一代零信任 PAM 平台 (ZT-PAM)** |
| **核心产品心智** | 极简协议透明代理、零客户端要求 | 资产树 + 权限审批 + 凭据代填 + 全审计 | 身份绑定 + 短效证书 + 免密与反向穿透 | **零信任短效证书优先 + 存量 Vault 兜底 + 全协议流式风控** |
| **开发语言栈** | Rust + TypeScript (Angular/Svelte) | Python (Django) + Go + Vue + C (`guacd`) + Rust (Client) | Go + TypeScript (React) + Rust (部分 RDP) | **100% 纯 Rust（后端 + Dioxus Web/Desktop）** |
| **部署组件数量** | **1 个二进制** + DB | **10+ 个组件** + MySQL/PG + Redis + Nginx | 单二进制多角色 (`auth`/`proxy`/`node`) + 后端存储 | **核心仅 `picket-server` + `picket-agent` 两个二进制**（桌面端可选） |
| **数据库与中间件** | SQLite / MySQL / PostgreSQL | MySQL / PostgreSQL + **强依赖 Redis & Celery** | SQLite / DynamoDB / Firestore / Etcd | **仅 PostgreSQL 16+**（**零 Redis / 零外部 MQ**） |
| **目标机接入方式** | 仅网关正向直连（需目标开端口） | 以正向直连为主（网域跳板机配置重） | **Agent 反向隧道**为主 + OpenSSH CA | **双轨并存**：内置 SSH CA / `picket-agent` 反向隧道 + 正向直连 |
| **存量静态密码托管** | 基础托管（无自动轮换与复杂信封密钥体系） | **强**（账号保险箱、定时改密、探活） | **弱**（排斥静态密码，老旧设备落地难） | **强**（ChaCha20-Poly1305 信封加密 + AAD 防移植 + 定时改密） |
| **授权与审批模型** | 基础 RBAC 角色绑定 | RBAC + 资产授权规则 + 工单审批（企业版细化） | RBAC + ABAC 标签 + Access Request 审批 | **AWS Cedar 策略引擎**（统一 RBAC + ABAC + JIT 临时工单） |
| **高危操作实时阻断** | 弱（以事后录像审计为主） | 支持 SSH 命令正则拦截、企业版 SQL 拦截 | 偏会话与 eBPF 审计，缺细粒度 SQL/命令阻断 | **强**（`vte` 终端行级阻断 + `sqlparser-rs` AST 语法树阻断） |
| **RDP 远程桌面方案** | 实验性 Web / 代理 | 开源版 `Lion` (C 语言 Guacamole)，企业版 `Razor` + `Video Worker` 转 MP4 | Teleport Desktop Access (基于 IronRDP 协议栈) | **纯 Rust `IronRDP`**（原生 + Web WASM 直连，原始流无损回放，免转码） |
| **AI 与 Agent 治理** | 无 | v5 独立外挂 `Kael` AI 进程与 `MCP` 仓库 | 云端 Ask Teleport 查询助手为主 | **PAM for AI（内置受控 MCP 网关 + 人在回路审批）+ 私有模型脱敏审计摘要 / NL-to-Cedar** |
| **开源协议** | Apache-2.0 | GPLv3（多项核心原语代理闭源属企业版） | AGPLv3 / 商业专有协议 | **MIT License**（全栈宽松协议，零 GPL/AGPL 依赖） |

### 2.2 JumpServer 组件碎片化剖析（Picket 的架构减法依据）

调研最新 JumpServer（v4/v5 组织仓库）可见其运行期被拆分为十余个进程组件：
- **核心与前端**：`Core`（Python/Django + Celery 调度）、`Lina`（Vue 管理后台）、`Luna`（Web 终端工作台）、`Client`（Tauri 本地拉起器）、`Kael`（Go AI 助手）、`Docker Web`（Nginx 网关）；
- **碎片化协议网关**：`KoKo`（Go SSH/K8s/SFTP）、`Lion`（Go + C `guacd` Web RDP/VNC）、`Chen`（Go/Java Web DB 工作台）；以及企业版闭源的 `Magnus`（DB 原生代理）、`Razor`（RDP 原生代理）、`Nec`（VNC 原生代理）、`Tinker`/`Panda`（远程应用发布）、`Video Worker`（FFmpeg 录像转码）。

**为什么 Picket 不需要拆成十几个组件？**
1. JumpServer 因 `Core` 采用 Python，无法单进程承载海量长连接字节流，被迫用 Go/C 为每类协议拆出独立网关并通过 HTTP/Redis 同步状态；而 **Rust (`tokio`) 单进程内即可同时承载高性能控制面 (`axum`) 与万级并发多协议零拷贝字节流代理**。
2. JumpServer 的图形录像需要 `Video Worker` 消耗大量 CPU 转码 MP4；Picket 对 SSH 采用 `asciinema (.cast.zst)`，对 RDP 采用 `IronRDP` 指令帧流录制并在浏览器直接通过 `ironrdp-web` WASM 解码回放——**画质无损、体积缩小 5~10 倍、彻底砍掉视频转码集群**。

---

## 3. 前端与桌面端纯 Rust 选型评估（Web 为主，桌面次之）

针对“**面向用户主要是 Web 端，桌面端次之**”的核心约束，重点对以下候选仓库进行了源码级与构建产物实测评估：
1. [`dioxuslabs/dioxus`](https://github.com/dioxuslabs/dioxus)（v0.7+，Apache-2.0 / MIT）
2. [`zed-industries/gpui`](https://github.com/zed-industries/gpui) + [`longbridge/gpui-kit`](https://github.com/longbridge/gpui-kit)（v1.x，Apache-2.0，其中 `gpui` 为渲染底座，`gpui-kit` 为其上的 75+ 企业级组件库）
3. [`longbridge/nsh`](https://github.com/longbridge/nsh) + `nsh-ui`（v0.11 / v0.2，Apache-2.0，Native Shell 跨全端原生视图框架）

### 3.1 三条候选技术路线深度对比

| 评估维度 | **路线 A：`Dioxus` (0.7+)** | **路线 B：`gpui` + `gpui-kit`** | **路线 C：`nsh` (纯 Rust 模式)** |
| :--- | :--- | :--- | :--- |
| **设计重心** | **Web-first 全栈跨端应用框架** | **Desktop-first GPU 加速桌面框架**（附 WASM 支持） | **跨移动/桌面/Web 原生视图框架**（TSX 为第一公民） |
| **Web 渲染原理** | **标准 HTML DOM + CSS (Tailwind) + WASM** | **整页单 Canvas / WebGPU 自绘**（无原生 HTML DOM） | 标准 HTML + CSS（Rust 组件编译入 `nsh.wasm`） |
| **桌面端渲染原理** | 系统 WebView（`tao` + `wry`）或实验性 WGPU `Blitz` | Metal / DirectX / Vulkan 原生 GPU 120FPS 渲染 | AppKit / Win32 / GTK4 原生控件，或 `--target gpui` / `tui` |
| **Web 首屏与中文字体成本** | **极优**：WASM 仅数百 KB，零成本复用操作系统中文字体与排版引擎 | **极重**：Web 端无内置字体库，需打包字体子集或动态下载 TTF（否则降级逐字 Canvas 回退）；官方 Gallery 仅 `syntect` 版未压缩 `.wasm` 达 **29.8 MB（gzip 后 ~9.0 MB）** | **优**：复用浏览器原生文本渲染与系统字体 |
| **PAM Web 关键浏览器能力**<br>*(深链审批 / Passkey / 密码填充)* | **原生完美**：企微点开 `/tickets/123` 秒开审批、浏览器密码管理器填充、WebAuthn/Passkey、跨区文本复制完全符合直觉 | **体验割裂**：整页是单块 GPU 画布，浏览器插件失效、URL 路由与表单自动填充受限、加载等待长 | 较好，但受跨端抽象层限制，直接调用浏览器底层 `web-sys` API 不如 Dioxus 自由 |
| **内嵌 Web SSH / Web RDP 画布** | **零阻碍**：标准 DOM 节点直接挂载 `xterm.js`、`ironrdp-web` `<canvas>` 或内网应用 `<iframe>` | **高风险硬伤**：全屏 GPU 画布与外部 DOM 组件叠放时，键盘焦点抢占、中文 IME 输入法候选框错位、层级遮挡极难调优 | 需通过平台特定 View 桥接层封装，社区现成案例少 |
| **纯 Rust 迭代开发效率** | `dx serve` 支持 RSX/CSS 毫秒级热更新 + `--hotpatch` 亚秒级 Rust 热补丁；内置 `axum` `#[server]` 同构函数 | 桌面组件极强（Dock 分屏、百万行虚拟表），但每次逻辑/布局改动需重新编译 Rust | TSX 模式支持 120ms 热更新，但**纯 Rust 模式 (`--template rust`) 每次改动均需重编译并重启进程**，且强依赖自有 `nsh` CLI |
| **选型结论** | ✅ **Web 为主、桌面次之的最优解** | ❌ 不适合做主力 Web 管理台（适合未来单独做极客原生桌面终端） | ⚠️ 架构先进但纯 Rust Web 重型后台生态尚早期 |

### 3.2 Web 终端画布的务实边界（98% 纯 Rust + 极薄 `xterm.js` 桥接）

虽然 Rust 拥有 `vte` 与 `alacritty_terminal` 等优秀终端解析库（Picket 在**服务端**正是使用 `vte` 做实时命令行提取与阻断），但在**浏览器前端**自绘 Canvas 终端会面临各国浏览器中文 IME 组合输入、高分屏缩放、Emoji 宽字符测量与剪贴板权限的兼容性黑洞。

因此前端确立**务实纯 Rust 边界**：
- **Web 管理控制台、多标签工作台状态机、WebSocket 二进制多路复用协议、SFTP 文件管理器**：100% 使用 **`Dioxus` (Rust WASM)** 编写；
- **Web SSH 终端渲染格栅**：通过 `wasm-bindgen` 编写约 150 行极薄类型安全绑定，封装业界标准 **`xterm.js`（开启 WebGL 渲染插件）**；
- **Web RDP 远程桌面画布（三期）**：100% 纯 Rust，直接采用 Devolutions 官方 **`ironrdp-web` (Rust -> WASM)**。

---

## 4. 后端与存储层技术选型论证

### 4.1 为什么选择了 PostgreSQL 就可以彻底砍掉 Redis？

在 Python/Django 架构（如 JumpServer）中，多进程 Worker 无法安全高效共享内存，且缺乏轻量级异步协程，因此必须强依赖 Redis 充当缓存、Pub/Sub 总线和 Celery 消息队列。而在 **Rust (`tokio`) + PostgreSQL 16+** 组合下，Redis 的全部职责均可被更安全、运维更简单的原生能力替代：

1. **跨节点实时控制总线（替代 Redis Pub/Sub）**
   - 场景：管理员在节点 A 点击“强制断开某在线 SSH 会话”或修改了 Cedar 权限策略，需实时通知承载该连接的网关节点 B。
   - 方案：使用 **PostgreSQL `LISTEN / NOTIFY`**（`sqlx::postgres::PgListener`），单机内部叠加 `tokio::sync::broadcast`，实测通知延迟 `< 5 ms`，控制信令低频高可靠，无需额外部署消息中间件。
2. **持久化可靠后台任务队列（替代 Celery + Redis）**
   - 场景：存量资产定时改密、主机连通性探活、审计录像异步校验归档。
   - 方案：基于 PostgreSQL **`SELECT ... FOR UPDATE SKIP LOCKED`** 实现任务队列表，配合 `pg_try_advisory_lock` 实现集群唯一定时调度。最大优势是**任务写入与业务变更处于同一个 ACID 数据库事务中**，彻底消灭 Redis 宕机丢任务或双写不一致隐患。
3. **一次性高频连接票据（替代 Redis TTL Key）**
   - 场景：浏览器请求建立 WebSocket 终端前换取 30 秒有效、仅限消费一次的 Ticket。
   - 方案：使用 PostgreSQL **`UNLOGGED TABLE`**（不写 WAL 预写日志，具备接近内存数据库的读写吞吐），通过一条 `DELETE FROM connection_tickets WHERE ticket_hash = $1 AND expires_at > now() RETURNING *` 实现**单次往返原子消费与防重放**。
4. **高频权限评估缓存与限流（替代 Redis Cache & Rate Limit）**
   - 方案：Rust 单进程多线程直接共享 **`moka`** 并发缓存（存放已编译的 `cedar_policy::PolicySet`，策略鉴权纯内存耗时微秒级，收到 PG `NOTIFY` 时精准刷新）与 **`governor`** 内存限流器。

> [!TIP]
> **架构扩展预留**：在 `picket-db` / `picket-core` 中将实时事件总线抽象为 `ControlEventBus` Trait（默认提供 `PgEventBus` 实现）。即便未来面向数万并发的跨洲际超大规模部署需要接入 NATS，也无需改动任何上层网关业务代码。

### 4.2 核心后端协议与安全 Crate 选型结论

| 核心子域 | 选定方案 | 竞争备选与淘汰原因 |
| :--- | :--- | :--- |
| **SSH 协议栈** | **`russh` (`>= 0.65.1`) + `russh-sftp`** | 唯一成熟维护、原生异步 `tokio`、同时支持 SSH Server 与 Client 及 OpenSSH 证书签发的纯 Rust 库（Warpgate 验证）；淘汰 `thrush`（已停更）与 `ssh2-rs`（绑定 C 语言 `libssh2` 且仅支持客户端）。 |
| **TLS 与密码学底座** | **`rustls` (`aws-lc-rs`) + `rcgen` + `chacha20poly1305` + `argon2`** | 全程消除 OpenSSL C 依赖，便于 musl 静态编译与容器极简镜像构建；配合 `secrecy` 与 `zeroize` 防止私钥/明文密码残留在堆内存转储中。 |
| **授权策略引擎** | **`cedar-policy` (AWS Cedar)** | 纯 Rust 官方实现、经过形式化安全证明、原生融合 RBAC 用户组层级与 ABAC 环境条件；相比 `casbin-rs` 语法更具可读性、类型校验更严格；相比 OPA/Rego 无需跨 FFI 或外挂 Go 进程。 |
| **数据库访问层** | **`sqlx` (PostgreSQL)** | 原生异步、编译期检查真实 SQL 语法与字段类型，对 PG 分区表、`UNLOGGED` 表、`SKIP LOCKED`、`PgListener` 原生特性控制力远胜重型 ORM（如 `SeaORM` 或同步架构为主的 `Diesel`）。 |
| **二期反向隧道** | **`quinn` (QUIC) + 回落 `rustls` + `yamux`** | QUIC 天然支持单连接多路复用无队头阻塞，弱网表现远优于传统 TCP 隧道；针对禁 UDP 的严格企业防火墙，自动回退至 `443/TCP` TLS ALPN + `yamux` 多路复用流。 |
| **三期数据库与 RDP 代理** | **`pgwire` + `sqlparser-rs`；`ironrdp`** | `sqlparser-rs` 支持完整 PostgreSQL/MySQL AST 解析，可精准识别无条件删改与高危 DDL；`IronRDP` 由 Devolutions 持续投入，是纯 Rust 领域唯一覆盖 Server、Client、Proxy 与 Web WASM 的工业级 RDP 协议栈。 |

---

## 5. 构建交付与运维工具链选型

为确保从本地研发联调、安全审计到生产交付全流程标准化，确立以下工程基建选型：

1. **统一命令入口：`just` (`justfile`)**
   - 相比传统 `Makefile`（Tab 语法脆弱、跨平台变量处理晦涩），`just` 是纯 Rust 编写的现代命令运行器，原生支持 `.env` 自动加载、带参数的语义化任务、错误即停与清晰的自文档化 `just --list`。
   - 统一收口**本地测试环境启停、数据库迁移、代码质量门禁、WASM+Server 单二进制正式构建、Docker 镜像打包及 `gh release` 一键发版到 GitHub**。
2. **开发与生产一致性编排：`Docker Compose`**
   - **开发环境 (`compose.dev.yaml`)**：一键拉起 PostgreSQL 16、MinIO（本地 S3 录像存储模拟）以及预置好 CA 公钥与测试账号的 OpenSSH 靶机容器，实现**克隆仓库后一条命令即可跑通真实 SSH 免密与代填端到端测试**。
   - **生产环境 (`compose.yaml`)**：极简双容器编排（`postgres` 内网隔离不暴露端口 + 非 root 运行的 `picket-server`），配合健康检查、自动迁移与数据卷持久化，真正做到企业私有化部署“一键拉起、开箱即用”。
