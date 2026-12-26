# 08. Picket 六期（Phase 6）—— Teleport 核心体验全对齐交付文档

- **文档状态**：已完成（已合入 `main`，暂不升版本、暂不发版）
- **开发基线**：`v0.4.0`
- **核心目标**：补齐对比 Teleport 的三项最高实用价值能力，全栈继续保持 **纯 Rust、零 Redis 外部依赖、零 OpenSSL C、MIT/Apache-2.0 合规、`unsafe_code = "forbid"`**。

---

## 1. 交付能力清单

### 1.1 内网 Web 应用泛域名子域名路由 + 双向 WebSocket 透传
- **实现文件**：[`apps/picket-server/src/api/web_apps.rs`](../apps/picket-server/src/api/web_apps.rs)、[`apps/picket-server/src/lib.rs`](../apps/picket-server/src/lib.rs)
- **子域名路由**：新增 `subdomain_app_middleware` 与 `extract_subdomain_slug`，配置 `PICKET_APPS_DOMAIN`（如 `apps.picket.example.com`）后，访问 `https://<slug>.apps.picket.example.com/*` 自动匹配对应内网应用并完整保留原始 URI 路径与查询参数，无需路径前缀重写，彻底解决 Grafana / Harbor / Jenkins / Jupyter 等现代 SPA 静态资源根路径问题。
- **全双工 WebSocket 透传**：`/app/{slug}/*` 与子域名路由统一支持 `Upgrade: websocket`，升级前严格执行 Picket 登录态 + Cedar `app:access` + JIT 实时鉴权 + Vault 请求头注入 + `web_app.ws.connect` 审计，同时支持**网关直连（`ws://` / `wss://` 纯 Rust `rustls`）**与 **`picket-agent` 反向隧道（`TunnelStream`）** 双向透传 Text / Binary / Ping / Pong / Close 帧。
- **验收**：[`apps/picket-server/tests/app_subdomain_ws_e2e.rs`](../apps/picket-server/tests/app_subdomain_ws_e2e.rs) 通过。

### 1.2 `picket-cli` 对齐 Teleport `tsh` 全命令生态
- **实现文件**：[`apps/picket-cli/src/kube.rs`](../apps/picket-cli/src/kube.rs)、[`apps/picket-cli/src/db.rs`](../apps/picket-cli/src/db.rs)、[`apps/picket-cli/src/proxy.rs`](../apps/picket-cli/src/proxy.rs)、[`apps/picket-cli/src/lib.rs`](../apps/picket-cli/src/lib.rs)
- **`picket kube ls` / `picket kube login <cluster>`**：自动调用 `POST /api/v1/k8s/{asset_id}/client-cert` 签发短效 X.509 客户端证书并写入 `$KUBECONFIG` / `~/.kube/config`（支持 `--kubeconfig` 与 `--ttl-secs`，Unix 自动设置 `0600` 权限）。
- **`picket db ls` / `picket db connect <asset>`**：统一支持 PostgreSQL（`sslmode=require`）、MySQL 与 Redis，默认采用免引号 `+` 分隔符复合登录名（`user+asset+account`），支持 `--print-only` 输出命令或直接拉起本机 `psql` / `mysql` / `redis-cli`。
- **`picket apps` & `picket proxy app <slug>` / `picket proxy tcp <remote>`**：纯 Tokio 本地零信任代理，自动注入登录会话 Cookie，允许本地工具和浏览器免鉴权直连 `http://127.0.0.1:<port>` 访问内网应用。
- **验收**：[`apps/picket-server/tests/cli_tsh_parity_e2e.rs`](../apps/picket-server/tests/cli_tsh_parity_e2e.rs) 通过。

### 1.3 Machine ID（`picket-agent bot` / `tbot`）与零信任 Redis RESP 协议代理
- **数据库迁移**：[`migrations/202612260006_phase6_teleport_parity.sql`](../migrations/202612260006_phase6_teleport_parity.sql)（新增 `machine_bots` 表并扩展 `assets` / `sessions` 支持 `redis` / `native_redis`）。
- **Machine ID 控制面与续签守护进程**：
  - [`apps/picket-server/src/api/bots.rs`](../apps/picket-server/src/api/bots.rs)：提供 `GET/POST /api/v1/bots`、`DELETE /api/v1/bots/{id}` 与 `POST /api/v1/bots/renew`（校验 `pkt_bot_` SHA-256 哈希，自动签发短效 OpenSSH User Certificate 与短效 X.509 mTLS 工作负载证书）；
  - [`apps/picket-agent/src/bot.rs`](../apps/picket-agent/src/bot.rs)：新增 `picket-agent bot --server <url> --token <tok> --out-dir <dir>` 守护子命令，自动维护 Ed25519 密钥对并原子轮换写入 `identity_ed25519-cert.pub`、`ssh_ca.pub`、`tls.crt`、`tls.key`、`ca.crt`（Unix `0600` 权限）。
- **零信任 Redis RESP2/RESP3 透明代理**：
  - [`crates/picket-gateway-db/src/redis_proxy.rs`](../crates/picket-gateway-db/src/redis_proxy.rs)：监听 `PICKET_REDIS_BIND`（默认 `:6380`），支持 Redis 6 双参 `AUTH <user+asset+account> <pass>` 与单参 `AUTH <user+asset+account>:<pass>`，过 Picket IAM + Cedar `db:connect` + JIT + Vault 密码自动代填 + 反向隧道穿透；
  - 内置 **Redis Risk Guard** 实时拦截 `FLUSHALL`/`FLUSHDB`/`SHUTDOWN`/`CONFIG`/`DEBUG`/`SLAVEOF`/`REPLICAOF`/`MODULE`/`ACL`/`EVAL`/`SCRIPT` 等高危指令，脱敏返回并全量审计至 `sessions` / `session_commands`。
- **验收**：[`apps/picket-server/tests/machine_id_and_redis_e2e.rs`](../apps/picket-server/tests/machine_id_and_redis_e2e.rs) 通过。
