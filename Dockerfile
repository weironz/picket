# syntax=docker/dockerfile:1.7
# Multi-stage Pure-Rust build for Picket (Dioxus WASM Frontend + Embedded picket-server)

FROM rust:1-bookworm AS builder

WORKDIR /src

# Install WASM target, binaryen (wasm-opt), and Dioxus CLI for frontend asset compilation
RUN apt-get update && \
    apt-get install -y --no-install-recommends binaryen && \
    rm -rf /var/lib/apt/lists/* && \
    rustup target add wasm32-unknown-unknown && \
    cargo install dioxus-cli --version 0.7.10 --locked

COPY . .

# 1. Compile Dioxus Web UI (WASM + CSS + JS bundle) and sync into apps/picket-web/dist
RUN if [ ! -f apps/picket-web/dist/index.html ]; then \
        dx build --package picket-web --platform web --release && \
        mkdir -p apps/picket-web/dist && \
        cp -a target/dx/picket-web/release/web/public/. apps/picket-web/dist/; \
    fi

# 2. Compile self-contained picket-server release binary (embedding apps/picket-web/dist)
RUN cargo build --release --locked -p picket-server

# ==============================================================================
# Minimal Hardened Runtime Stage (Zero OpenSSL / Non-Root)
# ==============================================================================
FROM debian:bookworm-slim AS runtime

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates tzdata && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --gid 10001 picket && \
    useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin picket && \
    mkdir -p /var/lib/picket/recordings && \
    chown -R picket:picket /var/lib/picket

COPY --from=builder /src/target/release/picket-server /usr/local/bin/picket-server

USER picket:picket
WORKDIR /var/lib/picket

# 8443 TCP/UDP: Web UI, API, WebSocket Terminal, QUIC Reverse Tunnel
# 2222 TCP: Transparent Native SSH / SFTP Proxy
EXPOSE 8443/tcp 8443/udp 2222/tcp

ENTRYPOINT ["/usr/local/bin/picket-server"]
CMD ["serve"]
