# Picket

**Pure-Rust Zero-Trust Privileged Access Management (PAM) Platform**

Picket 融合了 **Warpgate**（极简单二进制协议透明代理）、**Teleport**（身份绑定、内置 CA 短效证书、反向穿透免入站暴露）与 **JumpServer**（企业资产治理、Cedar 细粒度授权审批、信封加密凭据 Vault 与全协议无损审计）三大路线优势，基于 **100% 纯 Rust + PostgreSQL（零 Redis / 零 C 语言 OpenSSL 依赖）** 构建。

## 文档导航（`docs/`）

- [文档总索引](./docs/README.md)
- [01. 同类产品调研与纯 Rust 技术栈选型报告](./docs/01-research-and-tech-selection.md)
- [02. Picket 架构与一期 MVP 设计文档](./docs/02-architecture-and-mvp.md)
- [03. Picket 一期 MVP 详细分步开发计划](./docs/03-development-plan.md)

## 快速操作（`just` + `Docker Compose`）

```bash
# 查看所有管理命令
just --list

# 开发测试环境一键拉起 (PostgreSQL 16 + MinIO S3 + OpenSSH 测试靶机)
just setup
just dev-up

# 本地正式构建单二进制发布包 + SHA256 校验和
just build-release

# 生产环境一键拉起 (内网隔离 PostgreSQL + 非 root picket-server)
cp .env.example .env   # 修改 POSTGRES_PASSWORD 与 64 位 hex PICKET_MASTER_KEY
just prod-up

# 本地正式构建并一键发布到 GitHub Releases
just release-github v0.1.0
```

## License

[MIT License](./LICENSE)
