# syntax=docker/dockerfile:1.7
# Multi-stage Pure-Rust build for Picket (Dioxus WASM Frontend + Embedded picket-server)

FROM rust:1.85-bookworm AS builder

WORKDIR /src

# Install WASM target and Dioxus CLI for frontend asset compilation
RUN rustup target add wasm32-unknown-unknown && \
    cargo install dioxus-cli --locked

COPY . .

# 1. Compile Dioxus Web UI (WASM + Tailwind static bundle)
RUN dx build --package picket-web --platform web --release

# 2. Compile self-contained picket-server release binary (embedding picket-web dist)
ENV SQLX_OFFLINE=true
RUN cargo build --release --locked -p picket-server && \
    strip /src/target/release/picket-server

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
