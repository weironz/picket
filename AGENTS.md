# Picket Agent & Engineering Guidelines (`AGENTS.md`)

本文件记录 `weironz/picket` 仓库的开发、发版与部署约束，所有后续协作与自动化任务均需严格遵循。

## 1. 版本号与发版规范（Versioning & Release Policy）

- **按需发版红线**：**除非用户明确要求发版，否则日常开发与功能对齐只提交并推送至 `origin/main`，严禁自行修改版本号、打 git tag 或创建 GitHub Release。**
- **小版本递增策略**：自 `v0.4.0` 起，后续经用户确认的日常迭代、修复与增量功能发版**统一采用修订号（patch）小版本递增**，例如：`v0.4.1` → `v0.4.2` → `v0.4.3`……
- 仅在用户明确要求大版本 / 里程碑升级时，才递增次版本号（`v0.5.0`）或主版本号（`v1.0.0`）。
- 每次发版需同步：
  1. 更新根目录 `Cargo.toml` 中 `[workspace.package].version` 与 `[workspace.dependencies]` 内部 crate 版本号；
  2. 通过 `just check` 与相关测试套件；
  3. 及时提交并推送至 `origin/main`；
  4. 打附注 tag（如 `git tag -a v0.4.1 -m "Picket v0.4.1"`）并推送至 GitHub，触发 GitHub Actions Release 流水线与 Release 说明发布。

## 2. 核心架构与安全红线

- **纯 Rust 技术栈**：禁止引入 Redis、禁止引入 C OpenSSL（统一使用 `rustls` / `ring` / `tokio-rustls`）、禁止引入 GPL/AGPL 依赖（通过 `cargo deny check` 强制门禁）。
- **内存安全**：全 workspace 维持 `unsafe_code = "forbid"`，`clippy --workspace --all-targets -- -D warnings` 零警告。
- **跨平台连接语法**：SSH / DB 复合登录命令在 CLI、Web 控制台与桌面端统一使用**免引号 `+` 分隔符**（如 `admin+asset+ops@host`），确保 Windows `cmd.exe`、PowerShell、macOS 与 Linux 直接粘贴可用。
- **界面与文档语言**：Web 控制台与交付文档保持中文优先；设计文档与开发计划统一沉淀至 `docs/` 目录。

## 3. 代码质量与推送流程

- 每次代码改动完成后需运行 `just check`（含 `cargo fmt --check`、`cargo clippy`、WASM 目标检查、`cargo deny check`）及对应测试，验证通过后及时推送至 GitHub `main`。
- 监控组件（Prometheus / Grafana 等）在未获明确要求前暂不引入。

## 4. 试运行环境安全边界（`10.1.30.49`）

- 仅允许在 `gsops@10.1.30.49` 的独立目录 `~/data/picket/` 内进行构建、配置与容器启停。
- **严禁**修改、删除或重启 `~/data/picket/` 以外的任何现网文件、端口或服务（新增端口前必须先检查宿主机端口占用并主动避让）。
