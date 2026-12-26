# 04. Picket 二期（Phase 2）详细开发计划 —— 零信任纵深、JIT 提权与 PAM for AI

- **文档状态**：v1.0
- **目标版本**：`v0.2.0`
- **适用仓库**：`weironz/picket`
- **前置基线**：Phase 1 MVP（`v0.1.0`，参见 [02-architecture-and-mvp.md](./02-architecture-and-mvp.md) 与 [03-development-plan.md](./03-development-plan.md)）
- **核心设计红线**：
  1. **延续零 Redis / 零 OpenSSL C / 零 GPL-AGPL 依赖**，全栈纯 Rust（`unsafe_code = "forbid"`）；
  2. **反向隧道零额外防火墙入站口**：Agent 仅主动出向连接控制面，彻底打通无公网 IP 的私有 VPC / IDC GPU 集群；
  3. **AI 安全三条红线**：实时鉴权与命令拦截热路径永远 100% 确定性（Cedar + 正则），绝不引入 LLM；AI Agent 主体强制绑定人类责任人（`sponsor_user_id`）；写操作强制人在回路（Human-in-the-Loop）审批。

---

## 1. Phase 2 里程碑依赖拓扑图（M5 ~ M8）

Phase 2 在 Phase 1 的 Step 0 ~ Step 10 之上继续按有序工程步骤推进（**Step 11 ~ Step 18**），确保每步独立编译、自动化测试通过并及时合入 `main`：

```mermaid
flowchart TD
    subgraph M5["里程碑 M5: 零信任反向穿透隧道 (picket-tunnel & picket-agent)"]
        S11["Step 11: Phase 2 数据库迁移 + 持久化 X.509 mTLS CA"]
        S12["Step 12: picket-tunnel 多路复用协议 + picket-agent 边缘/网段穿透 + UpstreamConnector 集成"]
    end

    subgraph M6["里程碑 M6: JIT 临时提权工单与多通道审批"]
        S13["Step 13: picket-jit 临时提权引擎 + Cedar has_approved_ticket 动态注入 + 企微/飞书/钉钉 Webhook"]
        S14["Step 14: Web 控制台 Agent 管理页 (/agents) 与 JIT 工单审批中心 (/approvals)"]
    end

    subgraph M7["里程碑 M7: PAM for AI (受控 MCP 网关 + NL-to-Cedar)"]
        S15["Step 15: picket-mcp Streamable HTTP 网关 + 人在回路写审批 + NL-to-Cedar 静态校验起草"]
    end

    subgraph M8["里程碑 M8: Passkey 无密码、CLI 客户端与 v0.2.0 发版"]
        S16["Step 16: WebAuthn / Passkey 硬件密钥无密码登录 (激活 webauthn_credentials)"]
        S17["Step 17: picket-cli 零信任运维命令行客户端 (login / ls / ssh / request)"]
        S18["Step 18: 穿透压测、多二进制发布打包 (server/agent/cli) 与 v0.2.0 验收"]
    end

    S11 --> S12
    S11 --> S13
    S12 --> S14
    S13 --> S14
    S13 --> S15
    S14 --> S15
    S11 --> S16
    S13 --> S17
    S15 --> S18
    S16 --> S18
    S17 --> S18
```

---

## 2. 核心架构设计与新增 Crate 规划

| 新增/激活 Crate | 职责定位 | 关键纯 Rust 依赖 |
| :--- | :--- | :--- |
| **`crates/picket-tunnel`** *(新增)* | 控制面与 Agent 间的反向隧道帧协议、双向流多路复用（WebSocket/TLS + `yamux`；预留 `quinn` QUIC 传输抽象）、`AgentTunnelRegistry` 与 `DialStream` 拨号抽象 | `yamux`、`tokio-tungstenite`、`futures-util`、`rustls` |
| **`apps/picket-agent`** *(激活骨架)* | 部署在无公网 IP 私有内网/IDC 的轻量单二进制边缘代理：令牌注册换取 mTLS 凭证、断线指数退避重连、单机模式 + **网段连接器（Subnet Connector）** TCP 转发、安全目标 CIDR 白名单限制 | `picket-tunnel`、`picket-core`、`clap`、`ipnet` |
| **`crates/picket-jit`** *(新增)* | JIT 临时提权工单状态机（`pending / approved / denied / expired / revoked`）、Cedar 实时上下文 `has_approved_ticket` 查库注入、企微/飞书/钉钉/通用 HMAC Webhook 通知与快捷回调 | `picket-db`、`picket-core`、`reqwest`、`hmac` |
| **`crates/picket-mcp`** *(激活骨架)* | **PAM for AI** 受控 Model Context Protocol（JSON-RPC 2.0 / Streamable HTTP `/api/v1/mcp`）网关、AI Agent 责任人绑定、只读直通 + 写操作人工审批挂起/唤醒、NL-to-Cedar 策略起草 | `picket-policy`、`picket-audit`、`picket-gateway-ssh`、`picket-jit` |
| **`apps/picket-cli`** *(新增)* | 零信任命令行客户端：`picket login`、`picket ls`、`picket ssh`、`picket request`、`picket agents`，便于研发与运维日常免浏览器使用 | `clap`、`reqwest`、`picket-api-types` |

---

## 3. 分步实施详细拆解（Step 11 ~ Step 18）

### Step 11：Phase 2 数据库迁移与持久化 X.509 mTLS CA（M5）

- **目标**：落地 Phase 2 全量表结构迁移，并将 `picket-ca` 中的 `InternalX509Ca` 升级为持久化 Vault 密封 CA，支持签发带 `agent_id` SAN 的短效 Agent mTLS 证书。
- **核心产出**：
  - `migrations/202612260002_phase2_schema.sql`：
    - `agents`（`id`, `name`, `mode: host|subnet`, `allowed_cidrs jsonb`, `status: online|offline|revoked`, `version`, `last_heartbeat_at`, `cert_fingerprint`, `created_at`）
    - `agent_enrollment_tokens`（`id`, `token_hash`, `name_hint`, `mode`, `allowed_cidrs`, `expires_at`, `used_at`, `created_by`）
    - `access_requests`（JIT 工单：`id`, `requester_id`, `asset_id`, `asset_account_id`, `action`, `reason`, `duration_mins`, `status`, `approver_id`, `decision_note`, `approved_at`, `expires_at`, `revoked_at`, `created_at`）
    - `webhook_channels`（通知通道：`id`, `name`, `provider: wecom|feishu|dingtalk|generic`, `webhook_url_enc`, `webhook_nonce`, `webhook_dek_id`, `signing_secret_enc`, `signing_nonce`, `signing_dek_id`, `is_enabled`）
    - `mcp_tokens`（`id`, `user_id`（`ai_agent` 主体）, `sponsor_user_id`, `name`, `token_hash`, `allowed_tools jsonb`, `expires_at`, `revoked_at`, `last_used_at`）
    - `mcp_approval_requests`（`id`, `mcp_token_id`, `agent_user_id`, `sponsor_user_id`, `asset_id`, `os_username`, `command_text`, `rationale`, `status: pending|approved|denied|expired`, `decided_by`, `decided_at`, `expires_at`）
    - 为 `assets.agent_id` 增加外键关联 `agents(id) ON DELETE SET NULL`
  - `crates/picket-ca/src/x509_ca.rs`：
    - `X509CaService::init(&pool, &vault)`：自动持久化 `x509_root` 根 CA 到 `ca_keypairs` 表（私钥经 `VaultService` 密封）；
    - `issue_agent_cert(agent_id, agent_name, ttl_days)`：签发由 Root CA 签名的 Agent 端叶证书 + 私钥（支持 mTLS 双向验证与证书指纹登记）。
  - `crates/picket-api-types/src/{agent, jit, mcp}.rs`：WASM 安全的 Phase 2 DTO 契约。
- **验收标准**：
  - [x] 迁移幂等执行通过，新表外键/索引完整；
  - [x] `X509CaService` 集成测试验证 Root CA 重启持久化、Agent 证书签发与 SAN/指纹校验通过；
  - [x] `picket-api-types` 保持 `wasm32-unknown-unknown` 零污染。

---

### Step 12：反向穿透隧道核心（`picket-tunnel` & `picket-agent`）（M5）

- **目标**：彻底打通**无公网 IP 私有内网主机穿透**——目标内网部署单个 `picket-agent` 二进制主动反向连接 `picket-server`，`picket-server` 的原生 SSH（`2222`）、WebSocket 终端与 Web SFTP 对绑定 `agent_id` 的资产自动经由反向隧道拨号至目标机，用户侧完全无感知！
- **核心产出**：
  - `crates/picket-tunnel/src/{protocol, registry, dialer, server_ws, client_ws}.rs`：
    - 基于 WebSocket Binary + `yamux` 多路复用（复用 `picket-server` 现有 `8443/443` HTTP 入口 `/api/v1/agent/tunnel`，零新增入站防火墙端口，天然穿透企业代理与 Traefik！）；
    - 流首帧握手头 `TunnelOpenRequest { target_host, target_port, session_id }` + `TunnelOpenResponse { ok, error }`；
    - Agent 侧强制校验 `allowed_cidrs`（默认单机模式仅允许 `127.0.0.1` / `::1`，Subnet 模式严格校验目标 IP 在白名单 CIDR 内，防止 SSRF 与越权内网探测！）；
    - `AgentTunnelRegistry` 维护在线 `yamux::Control` 连接池、心跳保活与断线自动清理；
  - `crates/picket-gateway-ssh/src/upstream.rs`：
    - 升级 `UpstreamConnector`：当 `asset.agent_id` 非空时，通过 `AgentTunnelRegistry::open_tcp_stream(agent_id, &asset.host, port)` 获取逻辑流，调用 `russh::client::connect_stream(...)` 无缝完成 SSH CA 免密或 Vault 代填握手！
  - `apps/picket-agent/src/{main, enroll, runner}.rs`：
    - 支持 `picket-agent enroll --server <url> --token <token> --state-dir <dir>` 一次性换取持久身份与 mTLS 证书；
    - 支持 `picket-agent run --state-dir <dir>` 后台常驻反向连接与指数退避重连，自动上报心跳；
  - `apps/picket-server/src/api/agents.rs`：
    - `GET /api/v1/agents`、`POST /api/v1/agents/tokens`、`POST /api/v1/agents/enroll`、`DELETE /api/v1/agents/{id}`、`GET /api/v1/agent/tunnel`（WS 反向隧道接入点）。
- **验收标准**：
  - [x] 端到端集成测试：创建绑定 `agent_id` 的资产 -> 启动 `picket-agent` 反向连入 `picket-server` -> 通过 `UpstreamConnector`（Web SSH + 原生 SSH `2222`）穿透连接无直连路由的靶机执行 `whoami` 成功；
  - [x] 安全测试：未授权 CIDR 目标被 `picket-agent` 拒绝返回 `cidr_not_allowed`；Agent 断开后自动重连恢复可用。

---

### Step 13：JIT 临时提权审批引擎与 Webhook 通知（`picket-jit`）（M6）

- **目标**：实现生产环境「默认零常驻权限，按需申请、限时自动收回」的完整 JIT 闭环，让 Cedar 策略中的 `context.has_approved_ticket == true` 真正生效！
- **核心产出**：
  - `crates/picket-jit/src/{service, webhook, lib}.rs`：
    - `JitService`：
      - `submit_request`（普通成员发起临时访问申请，指定资产、账号、动作、时长 15 分钟~24 小时、理由）；
      - `approve_request` / `deny_request` / `revoke_request`（管理员/审批人审批；严禁自己审批自己的申请！）；
      - `has_active_approved_ticket(user_id, asset_id, os_username, action)`：被 `tickets.rs`、`sftp.rs` 与 `picket-gateway-ssh` 实时调用并注入 Cedar `EvalContext.has_approved_ticket`！
      - 后台定时清理到期工单并可选择在工单到期/被撤销时自动广播 `KillSession` 切断超期会话！
    - `WebhookNotifier`：支持 **企业微信（WeCom）**、**飞书（Feishu）**、**钉钉（DingTalk）** 及通用 **HMAC-SHA256 签名 Webhook** 卡片推送（Webhook URL 与签名密钥均经 `VaultService` 加密入库）。
  - `apps/picket-server/src/api/jit.rs`：
    - `GET/POST /api/v1/jit/requests`、`POST /api/v1/jit/requests/{id}/approve`、`POST /api/v1/jit/requests/{id}/deny`、`POST /api/v1/jit/requests/{id}/revoke`；
    - `GET/POST/DELETE /api/v1/webhooks`。
- **验收标准**：
  - [ ] 集成测试覆盖：仅允许 `context.has_approved_ticket == true` 的生产 Cedar 策略 -> 申请前连接被拒（`403`）-> 提交工单 -> 自审被拒（`403`）-> 管理员批准 -> 立即签发 Ticket 连接成功 -> 管理员一键撤销 -> 再次申请被拒且触发活跃会话通知。

---

### Step 14：Web 控制台 Agent 穿透管理与 JIT 审批中心（M6）

- **目标**：在 Dioxus 0.7 中文控制台中补全 Phase 2 核心运维与审批界面，并升级资产页支持绑定 Agent 隧道。
- **核心产出**：
  - `apps/picket-web/src/pages/agents.rs`（`/agents`）：
    - 在线/离线 Agent 状态卡片（模式、允许 CIDR、版本、最后心跳时间、一键吊销）；
    - 一键生成一次性注册令牌并展示 `picket-agent enroll ... && picket-agent run` 复制命令；
  - `apps/picket-web/src/pages/approvals.rs`（`/approvals`）：
    - 成员发起临时提权申请表单（选资产、OS 账号、动作、有效时长、申请理由）；
    - 待审批/已生效/已过期工单列表、管理员一键「批准 / 拒绝 / 撤销」按钮；
    - Webhook 通知通道配置面板（企微/飞书/钉钉/通用）；
  - 升级 `apps/picket-web/src/pages/assets.rs`：新建资产时可选直连或绑定指定 `picket-agent` 反向隧道节点；
  - 升级 `apps/picket-web/src/pages/policies.rs`：模拟器增加「已持有有效 JIT 审批工单（`has_approved_ticket`）」开关！
- **验收标准**：
  - [ ] `just check` + `just build-web` 编译通过，浏览器实机巡检确认 `/agents` 与 `/approvals` 交互无异常。

---

### Step 15：PAM for AI —— 受控 MCP 网关（`picket-mcp`）与 NL-to-Cedar 辅助（M7）

- **目标**：交付差异化核心竞争力 **PAM for AI**——让 Claude / Cursor / 内部 SRE AI Agent 安全受控地操作基础设施，每一次调用绑定人类责任人、过 Cedar 裁决、过 VTE/高危命令拦截、写操作人在回路审批，全程留痕审计！
- **核心产出**：
  - `crates/picket-policy/src/schema.cedarschema`：扩展动作 `mcp:read`、`mcp:write`；
  - `crates/picket-mcp/src/{token, rpc, tools, nl_cedar, lib}.rs`：
    - `McpTokenService`：为 `principal_type = ai_agent` 主体签发带 `sponsor_user_id` 责任人绑定的 `pkt_mcp_...` 令牌（仅存 SHA-256 哈希，支持设置过期时间与允许工具白名单）；
    - 标准 **MCP JSON-RPC 2.0（`initialize` / `tools/list` / `tools/call`）** 处理器挂载至 `POST /api/v1/mcp`（Bearer `pkt_mcp_...` 认证）：
      1. `list_authorized_assets`：列出当前 AI Agent 经 Cedar 授权可访问的资产清单；
      2. `ssh_exec_readonly`：执行受控只读排障命令（同时校验 Cedar `mcp:read` + 内置只读安全白名单 + `CommandRiskMatcher`，记录 `sessions.client_source = 'mcp_agent'` 与 `sponsor_user_id`）；
      3. `ssh_exec_write`：变更类命令默认挂起生成 `mcp_approval_requests` 待人类责任人/管理员审批，审批通过后携带 `approval_id` 二次调用或立即放行执行并记录审计；
    - `draft_cedar_policy_from_nl`：支持通过可选 OpenAI-compatible 端点（`PICKET_LLM_API_URL` / `PICKET_LLM_API_KEY` / `PICKET_LLM_MODEL`）或内置确定性模板引擎将自然语言权限需求转译为 Cedar 策略草稿，并**强制经过 `validate_policy_source` 静态 Schema 编译校验**返回验证结果（绝不自动生效）。
  - `apps/picket-server/src/api/mcp.rs` + Web 控制台 `/mcp`（AI 代理令牌签发、MCP 写操作待审批队列一键放行/拒绝、Cedar 页「自然语言起草」按钮）。
- **验收标准**：
  - [ ] 端到端测试：创建 `ai_agent` 用户并绑定人类 `sponsor_user_id` -> 签发 MCP Token -> 调用 `POST /api/v1/mcp` 的 `tools/list`、`list_authorized_assets`、`ssh_exec_readonly`（成功执行 `uname -a` 并记入 `sessions` + `session_commands`）-> 调用 `ssh_exec_readonly` 传入 `rm -rf /` 被确定性拦截 -> 调用 `ssh_exec_write` 自动进入 `pending_approval`，管理员批准后执行成功！

---

### Step 16：WebAuthn / Passkey 无密码硬件密钥认证（M8）

- **目标**：激活 Phase 1 预留的 `webauthn_credentials` 表，实现基于 FIDO2 / Passkey（Touch ID、Windows Hello、YubiKey）的钓鱼免疫无密码登录。
- **核心产出**：
  - `crates/picket-iam/src/webauthn.rs`（基于纯 Rust `webauthn-rs`）：
    - `begin_register` / `finish_register`（绑定安全密钥写入 `webauthn_credentials`）；
    - `begin_login` / `finish_login`（无密码断言校验、递增 `sign_count` 防克隆攻击、自动签发 `mfa_verified = true` 的 HttpOnly 会话 Cookie）；
  - REST API：`POST /api/v1/auth/passkey/register/{start,finish}`、`POST /api/v1/auth/passkey/login/{start,finish}`、`GET/DELETE /api/v1/auth/passkeys`；
  - 前端登录页与 `/profile` 页面集成 `navigator.credentials.create/get` JS 桥接按钮。
- **验收标准**：
  - [ ] 单元测试与 API 集成测试覆盖 Passkey challenge 生成/过期清理、`sign_count` 校验与凭证列表管理。

---

### Step 17：零信任命令行客户端 `apps/picket-cli`（M8）

- **目标**：交付开发与 SRE 高频使用的轻量级纯 Rust CLI（`picket`），实现终端内登录、检索资产、发起 JIT 提权与一键代理直连 SSH。
- **核心产出**：
  - `apps/picket-cli/src/{main, config, api}.rs`：
    - `picket login --server <url> -u <user>`（交互输入密码/TOTP，持久化安全 Token 至 `~/.config/picket/session.json`，权限 `0600`）；
    - `picket ls [--env prod] [--filter gpu]`（表格展示已授权资产与隧道状态）；
    - `picket ssh <asset> [-l ops]`（调用原生 `ssh` 透传连接至网关 `2222` 端口或直接输出连接指令）；
    - `picket request <asset> --account ops --duration 60 --reason "..."`（命令行发起 JIT 提权工单并轮询审批结果）；
    - `picket agents`（查看在线反向穿透 Agent 状态）。
- **验收标准**：
  - [ ] CLI 集成测试验证 `login`、`ls`、`request`、`agents` 全流程对接 `picket-server` 返回预期结果。

---

### Step 18：Phase 2 综合验收、多二进制构建与 `v0.2.0` 发布（M8）

- **目标**：完成反向隧道并发压测、多二进制发布流水线升级与 `v0.2.0` 正式发版。
- **详细任务清单**：
  - [ ] 编写反向隧道并发压测 `apps/picket-server/tests/load_tunnel.rs`：单 `picket-agent` 复用 100 条并发 SSH 通道稳定传输且断线后无内存/句柄泄漏；
  - [ ] 更新 `justfile` 与 `Dockerfile`：`just build-release v0.2.0` 同步产出 `picket-server`、`picket-agent`、`picket-cli` 三个独立静态优化二进制及 `.sha256` 校验和；
  - [ ] 全工作区 `just check`（含 `cargo-deny` 零 OpenSSL / 零 GPL-AGPL）与 `just test` 100% 全绿；
  - [ ] 更新管理机 `10.1.30.49` 试运行环境至 `v0.2.0` 并发布 GitHub Tag & Release `v0.2.0`。

---

## 4. Phase 2 验收标准（Definition of Done）

- [ ] **无公网 IP 穿透验收**：目标私网仅部署 `picket-agent`（零入站端口），通过 Web 终端、Web SFTP 与原生 `ssh -p 2222` 均能无缝连接目标机并完成录制审计。
- [ ] **生产零常驻权限（JIT）验收**：配置要求 `has_approved_ticket == true` 的 Cedar 策略后，无工单必被拒；发起申请 -> 管理员批准 -> 限时内放行 -> 撤销/过期立即失效。
- [ ] **PAM for AI（MCP）验收**：AI Agent 持受控 MCP 令牌调用只读工具可自动审计留痕并归因到人类责任人；写操作必须经人类审批才可执行；高危破坏指令 100% 确定性阻断。
- [ ] **Passkey 与 CLI 验收**：支持 FIDO2 Passkey 注册与登录接口闭环，`picket-cli` 支持 `login / ls / request / ssh`。
- [ ] **安全与性能基线**：全工作区 `cargo clippy -- -D warnings` 与 `cargo deny check` 零报错；单 Agent 100 并发隧道流稳定无泄漏。
