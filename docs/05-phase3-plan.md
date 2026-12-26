# 05. Picket 三期（Phase 3）详细开发计划 —— 全协议代理、智能审计与生产化工程

- **文档状态**：v1.0
- **目标版本**：`v0.3.0`
- **适用仓库**：`weironz/picket`
- **前置基线**：Phase 1 MVP（`v0.1.0`）+ Phase 2（`v0.2.0`，反向穿透、JIT、PAM for AI、Passkey、CLI）
- **范围说明**：按用户要求暂不包含 Prometheus/Grafana 监控大盘，聚焦 **GitHub Actions CI/CD 自动化**、**PostgreSQL/MySQL 数据库透明审计代理**、**Kubernetes API 零信任代理**、**AI 离线录像风险研判与敏感脱敏**、**交互式终端桌面工作台（`picket ui`）** 与 **管理机实网反向穿透试跑**。

---

## 1. Phase 3 里程碑与分步任务（Step 19 ~ Step 24）

```mermaid
flowchart TD
    S19["Step 19: GitHub Actions CI/CD (PR 检查 + v* 多二进制/GHCR 自动发版)"]
    S20["Step 20: picket-gateway-db (PostgreSQL :5433 & MySQL :3307 透明代理 + SQL 拦截审计)"]
    S21["Step 21: picket-gateway-k8s (K8s API 零信任代理 + Vault Token 代填 + kubeconfig 导出)"]
    S22["Step 22: picket-ai (出向敏感脱敏 + 离线会话风险研判写入 ai_risk_summary)"]
    S23["Step 23: Web 控制台 Phase 3 (多协议资产/AI 风险报告) + picket 交互式工作台 & kubeconfig CLI"]
    S24["Step 24: v0.3.0 正式发版 + 10.1.30.49 实网部署在线 picket-agent 穿透试跑"]

    S19 --> S20
    S20 --> S21
    S21 --> S22
    S22 --> S23
    S23 --> S24
```

---

## 2. 分步实施清单

### Step 19：GitHub Actions CI/CD 自动化流水线（M9）
- `.github/workflows/ci.yml`：PR 与 `main` 推送自动执行 `cargo fmt --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`wasm32-unknown-unknown` 检查、`cargo deny check`（零 OpenSSL / 零 GPL-AGPL）、以及带 PostgreSQL 16 服务容器的单元测试与集成测试。
- `.github/workflows/release.yml`：推送 `v*` Tag 自动构建 Dioxus WASM + `picket-server` / `picket-agent` / `picket` 三二进制压缩包 + SHA-256，自动上传 GitHub Release 资产并推送多阶段非 root 镜像到 `ghcr.io/weironz/picket`。
- **验收**：
  - [x] Workflow YAML 语法规范，CI 覆盖格式/Clippy/WASM/License/测试全门禁。

### Step 20：PostgreSQL & MySQL 数据库透明审计代理（`crates/picket-gateway-db`）（M10）
- 迁移 `migrations/202612260003_phase3_protocols.sql`：扩展 `assets.protocol` 支持 `'k8s'`、`sessions.protocol` 支持 `'postgres' | 'mysql' | 'k8s'`，并允许 `asset_accounts.secret_type` 支持 `'bearer_token'`。
- 扩展 Cedar Schema：新增 `"db:connect"`、`"db:query"`、`"k8s:read"`、`"k8s:write"` 动作。
- `crates/picket-gateway-db`：
  - **PostgreSQL 线协议透明代理**（`PICKET_PG_BIND`，默认 `0.0.0.0:5433`）：解析 v3 Startup（支持 `user#asset#db_user` 复合用户名与 SSLRequest 协商）、校验 Picket 密码 + Cedar `db:connect` + 实时 JIT `has_approved_ticket`、自动经直连或 `picket-agent` 反向隧道对接上游 PG 并完成 Vault 凭据透明认证（支持 Cleartext / MD5 / SCRAM-SHA-256），实时拦截 `Query ('Q')` 与 `Parse ('P')` SQL 语句。
  - **MySQL 线协议透明代理**（`PICKET_MYSQL_BIND`，默认 `0.0.0.0:3307`）：处理 v10 Server Greeting / HandshakeResponse41、校验 Picket 身份与 Cedar 策略、透传上游认证并实时拦截 `COM_QUERY (0x03)`。
  - **确定性 SQL 风控卫士 (`SqlRiskGuard`)**：实时阻断 `DROP DATABASE`、`DROP TABLE`、`TRUNCATE`、无 `WHERE` 的 `DELETE` / `UPDATE` 及全局 `CommandRiskMatcher` 规则，返回原生 PG `ErrorResponse (42501)` / MySQL `ERR_Packet (1142)` 而不中断连接；全量 SQL 语句异步写入 `sessions` + `session_commands (channel_type='sql')`。
- **验收**：
  - [x] 集成测试 `apps/picket-server/tests/db_gateway_e2e.rs`：真实 PG 客户端（`sqlx`）经 `:5433` 代理连接开发库，`SELECT 1` 成功并落库审计，`DROP TABLE` / 无 `WHERE` 的 `DELETE` 被拦截；MySQL 线协议模拟测试验证认证、放行与拦截。

### Step 21：Kubernetes API 零信任代理（`crates/picket-gateway-k8s`）（M10）
- 挂载 `/api/v1/k8s/{asset_id}/{*path}` 与 `/api/v1/k8s/{asset_id}/kubeconfig`：
  - 校验 Picket Cookie 或 Bearer 会话 + Cedar `k8s:read`（GET/HEAD/OPTIONS）/ `k8s:write`（POST/PUT/PATCH/DELETE）+ 实时 JIT `has_approved_ticket`；
  - 从 Vault 解密集群 ServiceAccount Token 注入上游 `Authorization: Bearer ...`（支持直连 HTTPS 与 `picket-agent` 反向隧道），开发者永不接触集群管理员 Token；
  - 拦截高危集群删除请求（如 `DELETE /api/v1/namespaces/...` 若命中风控规则）并全量记录 `k8s_api` 审计指令；
  - 一键生成标准 `kubeconfig` YAML（控制台按钮 + `picket kubeconfig <asset>`）。
- **验收**：
  - [x] 集成测试 `apps/picket-server/tests/k8s_gateway_e2e.rs` 覆盖 `k8s:read` 放行、Vault Token 透明注入、`k8s:write` 未授权拦截、kubeconfig 导出与审计入库。

### Step 22：AI 离线会话风险研判与脱敏引擎（`crates/picket-ai`）（M11）
- 激活 `crates/picket-ai`（严守 AI 红线：仅离线事后异步分析，绝不进入实时鉴权热路径）：
  - [`scrub_sensitive_tokens`](../crates/picket-ai/src/lib.rs)：确定性脱敏密码、Private Key、Bearer/JWT/AWS/Picket Token、数据库 DSN；
  - `analyze_session_risk`：结合 `session_commands` 与 `sessions` 元数据（含 `ai_agent` 责任人归因），支持可选 OpenAI-compatible 私有模型或内置确定性安全规则引擎，输出 `SessionRiskSummary`（`risk_score 0..100`、`risk_level`、`summary_zh`、`findings`、`recommended_actions`）并持久化至 `sessions.ai_risk_summary`；
  - 暴露 `POST /api/v1/audit/sessions/{id}/analyze`。
- **验收**：
  - [x] 脱敏单测 + 端到端集成测试 `apps/picket-server/tests/ai_audit_e2e.rs` 验证高危操作评分、脱敏不泄漏密钥与 `ai_risk_summary` 持久化。

### Step 23：Web 控制台多协议/AI 研判升级 + 交互式终端工作台 `picket ui`（M11）
- **Web 控制台**：
  - 资产页支持创建 `ssh` / `postgres` / `mysql` / `k8s` 资产（自动联动默认端口 `22 / 5432 / 3306 / 6443`、支持 `bearer_token` 凭据）；
  - 终端工作台为数据库与 K8s 资产提供一键复制 `psql` / `mysql` / `kubeconfig` 接入指令；
  - 会话回放页增加「AI 风险研判」按钮与结构化风险评分卡片。
- **零信任桌面/终端工作台（`picket-cli` 升级）**：
  - 新增 `picket kubeconfig <asset>`、`picket db <asset>` 与纯 Rust `ratatui` 交互式全屏工作台 `picket ui`（资产树检索、Agent 状态、JIT 工单状态、回车一键发起 SSH/DB 连接，零 C 依赖跨 macOS/Linux/Windows 运行）。
- **验收**：
  - [x] `just check` + `just build-web` 全绿。

### Step 24：`v0.3.0` 发版与 `10.1.30.49` 实网反向穿透试跑（M12）
- 升级 `10.1.30.49:~/data/picket/` 到 `v0.3.0`（暴露 `:8888` Web、`:2222` SSH、`:5433` PostgreSQL 透明代理、`:3307` MySQL 透明代理）；
- 在 `10.1.30.49` 隔离试运行栈中**真实注册并拉起一个 `picket-agent` 穿透节点**，新增一条经由该 Agent 反向穿透的 `demo-target-tunneled` 资产与一条自检 PostgreSQL 透明代理资产，实机验证穿透 SSH、数据库代理 SQL 拦截与 AI 风险研判；
- 推送 `main` 并打标发布 GitHub Release **`v0.3.0`**。
- **验收**：
  - [x] `v0.3.0` 三二进制发布包构建通过，推送 `main` 并发布 GitHub Release `v0.3.0`；
  - [x] `10.1.30.49` 隔离试运行栈热升级至 `v0.3.0`，在线 `picket-agent` 穿透 SSH、`:5433` PostgreSQL 透明代理 SQL 拦截与 AI 离线风险研判全部实机验证通过。
