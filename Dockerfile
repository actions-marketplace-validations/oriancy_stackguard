# syntax=docker/dockerfile:1

FROM rust:1-alpine AS builder

RUN apk add --no-cache musl-dev cmake make gcc g++ pkgconfig

WORKDIR /build

COPY rust/stackguard-rs/Cargo.toml rust/stackguard-rs/Cargo.lock ./
COPY rust/stackguard-rs/src ./src

RUN cargo build --release --locked

FROM scratch AS runtime

LABEL org.opencontainers.image.title="StackGuard MCP Server" \
      org.opencontainers.image.description="100% local, zero-egress native Rust MCP security auditor for mcp.json, n8n, Docker Compose, Caddyfile & Traefik." \
      org.opencontainers.image.source="https://github.com/oriancy/stackguard" \
      org.opencontainers.image.licenses="MIT"

ENV DO_NOT_TRACK=1

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /build/target/release/stackguard /stackguard

USER 65532:65532

ENTRYPOINT ["/stackguard", "--mcp"]
