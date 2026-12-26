# Picket 设计与工程文档目录

本目录统一归档 **Picket（纯 Rust 零信任 PAM 平台）** 的产品调研、技术架构与分步实施计划：

| 序号 | 文档 | 核心内容摘要 |
| :---: | :--- | :--- |
| **01** | [01-research-and-tech-selection.md](./01-research-and-tech-selection.md) | **同类产品对比与纯 Rust 选型报告**：横向对比 Warpgate、JumpServer v4/v5、Teleport 架构优劣；深入评估 `Dioxus` vs `gpui + gpui-kit` vs `nsh` 前端路线；论证基于 PostgreSQL 16+ 彻底砍掉 Redis 的完整工程方案。 |
| **02** | [02-architecture-and-mvp.md](./02-architecture-and-mvp.md) | **总体架构与一期 MVP 设计文档**：三位一体融合模型、443/2222 端口规划、内置 SSH CA 短效证书 + ChaCha20-Poly1305 信封加密 Vault、AWS Cedar 策略引擎、`vte` 指令阻断与流式录像、PostgreSQL 分区表 ERD、Workspace 模块边界与 MVP 验收标准。 |
| **03** | [03-development-plan.md](./03-development-plan.md) | **一期 MVP 详细分步开发计划**：将 M1 ~ M4 四大里程碑细化为 **Step 0 ~ Step 10** 共 11 个可独立编译验证的工程步骤，配套 `justfile` 开发/生产容器编排与 GitHub Releases 发版标准 SOP。 |
| **04** | [04-phase2-plan.md](./04-phase2-plan.md) | **二期（Phase 2 / v0.2.0）开发计划**：反向穿透隧道（`picket-tunnel` / `picket-agent`）、JIT 临时提权与 Webhook、PAM for AI（MCP 网关 + NL-to-Cedar）、纯 Rust WebAuthn Passkey 与 `picket-cli`。 |
| **05** | [05-phase3-plan.md](./05-phase3-plan.md) | **三期（Phase 3 / v0.3.0）开发计划**：GitHub Actions CI/CD、PostgreSQL/MySQL 透明审计代理、Kubernetes API 零信任代理、AI 离线录像风险研判与脱敏、`picket ui` 交互式终端工作台及实网试跑。 |
| **06** | [06-phase4-plan.md](./06-phase4-plan.md) | **四期（Phase 4 / v0.4.0）开发计划**：全链路纯 Rust HTTPS/TLS 与 PG SSL、Agent 证书指纹绑定、资产分组/批量导入/SSO/凭据轮换、Web SQL 工作台与 K8s Pod Web 终端、纯 Rust RDP 零信任代理、跨平台 `+` 体验与原生桌面启动器。 |
