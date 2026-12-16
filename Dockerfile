# syntax=docker/dockerfile:1

FROM node:22-alpine AS builder

WORKDIR /build

COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY tsconfig.json ./
COPY src ./src

RUN npm run build:cli

FROM node:22-alpine AS runtime

LABEL org.opencontainers.image.title="StackGuard MCP Server" \
      org.opencontainers.image.description="100% local, zero-egress MCP security auditor for mcp.json, n8n, Docker Compose, Caddyfile & Traefik." \
      org.opencontainers.image.source="https://github.com/oriancy/stackguard" \
      org.opencontainers.image.licenses="MIT"

ENV NODE_ENV=production \
    DO_NOT_TRACK=1

WORKDIR /app

COPY --from=builder /build/package.json ./package.json
COPY --from=builder /build/dist/cli.js ./dist/cli.js

RUN chmod 0444 /app/package.json && chmod 0555 /app/dist/cli.js

USER node

ENTRYPOINT ["node", "dist/cli.js", "--mcp"]
