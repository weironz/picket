# Picket — Pure-Rust Zero-Trust PAM Platform
# Unified task runner for dev environments, quality checks, release builds, and GitHub releases.

set dotenv-load := true
set shell := ["bash", "-euo", "pipefail", "-c"]

repo := "weironz/picket"
binary := "picket-server"
dev_compose := "compose.dev.yaml"
prod_compose := "compose.yaml"

# Default recipe: list all available commands
default:
    @just --list --unsorted

# ==============================================================================
# 1. Local Toolchain & Environment Setup
# ==============================================================================

# Initialize local ".env" (with random 32B Master Key) and install Rust dev tools
setup: init-env
    rustup target add wasm32-unknown-unknown
    @command -v cargo-deny >/dev/null 2>&1 || cargo install cargo-deny --locked
    @command -v sqlx >/dev/null 2>&1 || cargo install sqlx-cli --no-default-features --features rustls,postgres --locked
    @command -v dx >/dev/null 2>&1 || cargo install dioxus-cli --locked
    @echo "✅ Picket local development toolchain is ready."

# Generate ".env" from ".env.example" with a fresh cryptographic PICKET_MASTER_KEY if missing
init-env:
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p .dev-data/ca
    if [ ! -f .env ]; then
        cp .env.example .env
        MASTER_KEY="$(openssl rand -hex 32)"
        PG_PASS="$(openssl rand -hex 16)"
        sed -i.bak "s/^PICKET_MASTER_KEY=.*/PICKET_MASTER_KEY=${MASTER_KEY}/" .env
        sed -i.bak "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=${PG_PASS}/" .env
        sed -i.bak "s|postgres://picket:change-me-in-prod@|postgres://picket:${PG_PASS}@|" .env
        rm -f .env.bak
        echo "✅ Generated .env with fresh random PICKET_MASTER_KEY and POSTGRES_PASSWORD."
    else
        echo "ℹ️  .env already exists, skipping generation."
    fi

# ==============================================================================
# 2. Development & Test Environment (Docker Compose)
# ==============================================================================

# One-click start dev dependencies (PostgreSQL 16 + MinIO S3 + OpenSSH test target)
dev-up: init-env
    docker compose -f {{dev_compose}} up -d --wait
    @echo "✅ Dev stack is up (PG: localhost:${PICKET_DEV_PG_PORT:-5432}, MinIO: localhost:9001, Target SSH: localhost:2223)"

# Start full containerized dev stack including picket-server container
dev-up-full: init-env
    docker compose -f {{dev_compose}} --profile fullstack up -d --build --wait

# Stop dev stack containers (keeps data volumes)
dev-down:
    docker compose -f {{dev_compose}} --profile fullstack down

# Follow logs of dev stack containers
dev-logs *args:
    docker compose -f {{dev_compose}} --profile fullstack logs -f {{args}}

# Destroy dev stack containers AND wipe volumes for a clean slate
dev-reset:
    docker compose -f {{dev_compose}} --profile fullstack down -v --remove-orphans
    rm -rf .dev-data/ca/*
    @echo "🧹 Dev environment volumes wiped."

# Run picket-server locally in development mode
dev-server:
    cargo run -p picket-server

# Run Dioxus web console with hot-reloading
dev-web:
    dx serve --package picket-web --platform web

# ==============================================================================
# 3. Database Migrations (SQLx + PostgreSQL)
# ==============================================================================

# Apply pending PostgreSQL migrations
db-migrate:
    sqlx database create
    sqlx migrate run --source ./migrations

# Revert the latest PostgreSQL migration
db-revert:
    sqlx migrate revert --source ./migrations

# Refresh offline SQLx query metadata for Docker / CI builds without live DB
db-prepare:
    cargo sqlx prepare --workspace

# ==============================================================================
# 4. Code Quality, Security Audit & Testing
# ==============================================================================

# Format all Rust source files
fmt:
    cargo fmt --all

# Run formatting, Clippy (native + WASM contract check), and cargo-deny license/CVE gates
check:
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo check --target wasm32-unknown-unknown -p picket-api-types -p picket-web
    cargo deny check

# Run unit and integration test suites
test *args:
    cargo test --workspace {{args}}

# ==============================================================================
# 5. Production Local Build & Docker Image Packaging
# ==============================================================================

# Build production Dioxus WASM web assets into apps/picket-web/dist
build-web:
    dx build --package picket-web --platform web --release
    rm -rf apps/picket-web/dist
    mkdir -p apps/picket-web/dist
    cp -a target/dx/picket-web/release/web/public/. apps/picket-web/dist/
    @echo "✅ Synced production Web UI bundle into apps/picket-web/dist"

# Build pure-Rust cross-platform desktop workstation companion (`picket-desktop`)
build-desktop:
    cargo build --release -p picket-desktop
    @echo "✅ Built pure-Rust desktop workstation: target/release/picket-desktop"

# Build self-contained production binaries (picket-server + picket-agent + picket CLI + picket-desktop) and package tarball + SHA256
build-release version="dev": build-web
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build --release -p {{binary}} -p picket-agent -p picket-cli -p picket-desktop
    OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
    ARCH="$(uname -m)"
    PKG_NAME="picket-${OS}-${ARCH}-{{version}}"
    STAGE_DIR="dist/${PKG_NAME}"
    rm -rf "${STAGE_DIR}"
    mkdir -p "${STAGE_DIR}"
    cp "target/release/{{binary}}" "${STAGE_DIR}/{{binary}}"
    cp "target/release/picket-agent" "${STAGE_DIR}/picket-agent"
    cp "target/release/picket" "${STAGE_DIR}/picket"
    cp "target/release/picket-desktop" "${STAGE_DIR}/picket-desktop"
    cp "{{prod_compose}}" "${STAGE_DIR}/compose.yaml"
    cp ".env.example" "${STAGE_DIR}/.env.example"
    cp "LICENSE" "${STAGE_DIR}/LICENSE"
    tar -C dist -czf "dist/${PKG_NAME}.tar.gz" "${PKG_NAME}"
    (cd dist && sha256sum "${PKG_NAME}.tar.gz" > "${PKG_NAME}.tar.gz.sha256")
    rm -rf "${STAGE_DIR}"
    echo "✅ Built multi-binary release archive: dist/${PKG_NAME}.tar.gz"
    cat "dist/${PKG_NAME}.tar.gz.sha256"

# Build production multi-stage Docker image
docker-build tag="latest":
    docker build -t ghcr.io/{{repo}}:{{tag}} .

# ==============================================================================
# 6. Production One-Click Orchestration (Docker Compose)
# ==============================================================================

# One-click start production stack (isolated PostgreSQL + non-root picket-server)
prod-up:
    @test -f .env || (echo "❌ Missing .env! Copy .env.example to .env and configure secrets first." && exit 1)
    docker compose -f {{prod_compose}} up -d --build --wait
    @echo "✅ Picket production stack is running."

# Stop production stack (preserves persistent data volumes)
prod-down:
    docker compose -f {{prod_compose}} down

# Follow production stack logs
prod-logs *args:
    docker compose -f {{prod_compose}} logs -f {{args}}

# Show production container health and status
prod-ps:
    docker compose -f {{prod_compose}} ps

# ==============================================================================
# 7. Release to GitHub
# ==============================================================================

# Pre-flight verification before cutting a release (usage: just release-check v0.1.0)
release-check version:
    #!/usr/bin/env bash
    set -euo pipefail
    if [[ ! "{{version}}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
        echo "❌ Version must match semver tag format 'vX.Y.Z' (got '{{version}}')"
        exit 1
    fi
    if [ -n "$(git status --porcelain)" ]; then
        echo "❌ Git working tree is dirty. Commit or stash changes before releasing."
        exit 1
    fi
    gh auth status >/dev/null
    just check
    just test
    echo "✅ Release pre-flight checks passed for {{version}}."

# Build production artifacts locally, tag git commit, and publish release to GitHub Releases
release-github version: (release-check version) (build-release version)
    #!/usr/bin/env bash
    set -euo pipefail
    if git rev-parse "{{version}}" >/dev/null 2>&1; then
        echo "❌ Git tag '{{version}}' already exists."
        exit 1
    fi
    git tag -a "{{version}}" -m "Release {{version}}"
    git push origin HEAD
    git push origin "{{version}}"
    gh release create "{{version}}" \
        dist/picket-*-{{version}}.tar.gz \
        dist/picket-*-{{version}}.tar.gz.sha256 \
        compose.yaml \
        .env.example \
        --repo "{{repo}}" \
        --title "Picket {{version}}" \
        --generate-notes
    echo "🚀 Successfully published Picket {{version}} to https://github.com/{{repo}}/releases/tag/{{version}}"
