# Changelog

## 0.4.4 — 2026-12-21

- **Directory scans now find n8n exports whatever their file name:** n8n names exports after the workflow (`Lead sync.json`), and `stackguard scan .` only looked at file names containing `workflow` or ending in `.n8n.json`. Any `.json` file up to 5 MB is now checked by content. Affects the CLI, the VS Code extension, the `--mcp` server and the native Rust binary.
- **An empty scan is no longer scored:** when no supported file is found, the CLI and `--mcp` text output say that nothing was checked instead of reporting `Avg score 100/100`.

## 0.4.3 — 2026-12-17

- **Unified Release (VS Code Extension + npm CLI + Native Rust + MCP Registry):** Synchronized the TypeScript IDE extension, npm package (`@oriancy/stackguard@0.4.3`), Open VSX / VS Code Marketplace VSIX, Official MCP Registry (`server.json`), and native Rust CLI (`v0.4.3`) on a single unified version.
- **Engine & License Fixes Included Across All Channels:** Ships `Polar-Version: 2026-10` license validation pinning, `N8N005` dynamic expression false-positive fix, `DKR015` YAML merge anchor resolution, Caddy `{$VAR}` placeholder support, and 154-stack Dec 2026 benchmark dataset.

## 0.3.4 — 2026-12-16

- **Built-in Local MCP Server (`--mcp`):** Run `npx -y @oriancy/stackguard --mcp` in Cursor, Claude Code, Windsurf, or VS Code to expose 4 local, zero-egress tools (`stackguard_audit_content`, `stackguard_audit_workspace`, `stackguard_list_rules`, `stackguard_explain_rule`) over stdio JSON-RPC 2.0. Registered as `io.github.oriancy/stackguard` in the Official MCP Registry (`server.json`).
- **False-positive hardening (`N8N005`):** Ignore camelCase/snake_case auth selector keys (`authentication`, `genericAuthType`, `nodeCredentialType`) and n8n built-in auth enum values in workflow audits.
- **CLI & Edge Performance:** Purged legacy Quartet CLI tip across npm/Homebrew/Open VSX, added strict `media-src 'self'` CSP + long-lived Cloudflare edge caching for `/media/*` and static assets, and switched landing video to `preload="none"` for zero wasted mobile bandwidth.

## 0.3.3 — 2026-12-11

- **Auto-fix CVE & supply-chain pin hardening (`autoFixEngine.ts`):** Updated all 12 Docker image pins (`n8nio/n8n:2.50.10`, `nginx:1.30.9-alpine`, `postgres:16.16-alpine`, `redis:8.12.2-alpine`, `node:22.24.0-alpine`, `mysql:8.4.13`, `mariadb:11.4.14`, `mongo:7.0.50`, `caddy:2.11.9-alpine`, `traefik:v3.8.2`, `ollama/ollama:0.40.22`, `qdrant/qdrant:v1.20.3`) and MCP server pins (`@modelcontextprotocol/server-filesystem@2.4.3`, `@modelcontextprotocol/server-memory@2.2.3`) verified against Docker Hub, npm registry, and OSV advisories — eliminating vulnerable `n8nio/n8n:1.78.0` (CVE-2025-68613 / CVE-2026-21858) and `nginx:1.27.3-alpine` (CVE-2025-23419) defaults.
- **Site & Conversion:** Added side-by-side Free vs Pro comparison, clear `FOUNDING` (-20%) Launch Promo banner on Team & Quartet, and explicit cookieless Cloudflare Web Analytics beacon in the site worker for EU/UK parity.

## 0.3.2 — 2026-12-11

- **Safe MCP/Docker auto-fix guardrails:** Prevented fabricated `@1.0.0` / `==1.0.0` version pins on unknown `uvx`, `pipx`, `bunx`, `pnpx`, `npx`, and Docker targets; dropped deprecated/nonexistent MCP package mappings.
- **Distribution:** Published `@oriancy/stackguard@0.3.2` on npm and `oriancy.stackguard` `0.3.2` on Open VSX.

## 0.3.1 — 2026-12-08

- **Secret detection accuracy (`textUtils.ts`):** Ordered Anthropic API key matching (`sk-ant-...`) ahead of OpenAI (`sk-...`) so Anthropic keys are accurately labeled `Anthropic API key` rather than `OpenAI API key`.
- **Hardened Cloud IMDS / SSRF detection (`N8N021`):** Explicitly covers IPv6-mapped IPv4 IMDS (`::ffff:169.254.169.254`, `::ffff:a9fe:a9fe`), AWS IPv6 IMDS (`fd00:ec2::254`), AWS ECS task metadata (`169.254.170.2`), and GCP metadata (`metadata.google.internal`), with zero ReDoS and zero false positives on `$env` references.
- **CLI summary transparency (`+N Pro checks available`):** When more than 5 Pro rules are suppressed, explicitly displays `(+M more)` (and `across K rules:` when rules repeat across occurrences) so the count and displayed rule list always match.
- **Site, Catalog & Docs parity (`74` rules everywhere):** Documented `N8N021` and `N8N022` across `rules.html`, `n8n-workflow-security-audit.html`, `n8n-security-audit-checklist.html`, `llms.txt`, `llms-full.txt`, and all site pages (`74` total / `22` n8n rules).

## 0.3.0 — 2026-12-08

- **Engine (72 → 74 AST rules):** Added n8n SSRF & Cloud IMDS rules (`N8N021` for `169.254.169.254` / `metadata.google.internal` / `100.100.100.200` / `file://` and `N8N022` for unrestricted dynamic HTTP Request URLs) plus modern AI/SaaS secret detectors (Supabase `sbp_`/`sb_secret_`, Groq `gsk_`, HuggingFace `hf_`, n8n API `n8n_api_`, Perplexity `pplx-`, Resend `re_`, Telegram Bot).
- **+8 Docker Quick Fixes:** Added 1-click Quick Fixes for `DKR005`, `DKR010`, `DKR011`, `DKR013`, `DKR014`, `DKR015`, `DKR017`, and `DKR018` (13 total Docker Quick Fixes).
- **CLI `v0.3.0`:** Added `stackguard scan <path>` subcommand support, native `--html-out <file>` executive print-to-PDF report exporter (`--client`, `--agency`, matte print CSS, SHA-256 seal), and `+N Pro checks available` summary line in free mode.
- **IDE Extension `v0.3.0`:** Upgraded Status Bar (`StackGuard: 2E · +N Pro`), structured QuickPick security menu, HTML report export command, and Founding `-20%` auto-discount links.
- **Pro Pack ZIP `v0.3.0`:** Dynamic version builder, fully rewritten 4–6 KB field playbooks with 100% verified Rule IDs (guarded by automated anti-drift unit test), new AI Agency Client Audit Kit, and fixed `team-balanced.json` (never disables error rules `DKR015`/`PRX014`).
- **Distribution:** Unified all repo references to `oriancy/stackguard`, added Homebrew quickstart (`brew install oriancy/tap/stackguard`), and removed broken VS Marketplace 404 links in favor of Open VSX + direct GitHub Release `.vsix`.

## 0.2.2 — 2026-12-08

- Added a one-time, non-blocking post-scan notification (`context.globalState`) shown only after a real audit detects ≥ 1 security finding, linking directly to StackGuard Pro (Founding Batch -20%).
- Updated README with verified `185+` installs badge, inline SARIF / Executive Fix Plan sample preview, and 14-day money-back guarantee.

## 0.2.1 — 2026-12-07

- Updated extension icon to the harmonized **Oriancy** visual identity (`media/icon.png`, 128×128).
- Cleaned up Marketplace and Open VSX README store links (`stackguard.oriancy.com`, VS Code Marketplace, Open VSX).

## 0.2.0 — 2026-12-06

- Added **16 Reverse-Proxy Hardening Rules (`PRX001`–`PRX016`)** bringing StackGuard from **56 to 72 total rules**:
  - **8 Caddyfile rules (`PRX001`–`PRX008`)**: exposed `admin` API outside `localhost`, `auto_https off`, cleartext `http://` without HTTPS redirect, `tls_insecure_skip_verify`, missing `Strict-Transport-Security`, missing `X-Content-Type-Options`/`X-Frame-Options`, `file_server browse`, `debug` / `level DEBUG` / `log_credentials`.
  - **8 Traefik YAML/TOML/flag rules (`PRX009`–`PRX016`)**: `api.insecure: true` / `--api.insecure=true`, `providers.docker.exposedByDefault: true`, writable `/var/run/docker.sock` without `:ro`, `insecureSkipVerify: true`, HTTP `:80` entrypoint missing HTTPS redirect, TLS `< VersionTLS12`, plaintext/weak `basicAuth.users`, missing `rateLimit` middleware on sensitive routes.
- Added 1-click VS Code Quick Fixes for Caddyfile and Traefik rules, full `stackguard-cli` / SARIF 2.1.0 / SOC 2 / ISO 27001 / DORA support, and browser scanner support.

## 0.1.0 — 2026-12-06

- Initial release of **StackGuard** (VS Code, Cursor, Windsurf & Open VSX).
- 100% local, zero-telemetry static security & reliability audit engine with **56 rules**:
  - **18 MCP rules** (`MCP001`–`MCP018`): hardcoded secrets, unpinned `npx`/`uvx`, dangerous shell flags/pipes, sensitive filesystem mounts, insecure HTTP, `0.0.0.0` bindings, excessive privileges, tool poisoning patterns.
  - **20 n8n rules** (`N8N001`–`N8N020`): unauthenticated webhooks, command/code injection, `allowUnauthorizedCerts: true`, hardcoded API keys/Bearer tokens, missing `errorWorkflow`, missing retries/timeouts on HTTP nodes, `meta.instanceId` leaks, runaway loops, deprecated nodes.
  - **18 Docker Compose rules** (`DKR001`–`DKR018`): DB/Redis/admin ports exposed on `0.0.0.0`, `privileged: true`, `/var/run/docker.sock` mounts, unpinned `:latest` tags, `network_mode: host`, dangerous `cap_add`, missing `healthcheck`, `restart`, `mem_limit`, `user`, plaintext secrets in `environment`, `N8N_ENCRYPTION_KEY` checks.
- Native VS Code diagnostics, status bar health score, and **1-click Quick Fixes**.
- **StackGuard Pro** via Polar.sh client-side license keys (zero backend, 14-day offline grace): full workspace audit, SARIF 2.1.0 export, SOC 2 / ISO 27001 / DORA Markdown compliance report with SHA-256 integrity digest, and `stackguard-cli`.
