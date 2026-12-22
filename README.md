# StackGuard

[![Glama MCP Server](https://glama.ai/mcp/servers/@oriancy/stackguard/badge)](https://glama.ai/mcp/servers/@oriancy/stackguard)

[![Indexed on TensorBlock MCP Index](https://img.shields.io/badge/TensorBlock_MCP_Index-Indexed-0f766e)](https://www.tensorblock.co/mcp/servers/github-oriancy-stackguard-49987f11)

**100% local, zero-telemetry static security & reliability linter for `mcp.json`, n8n workflows, Docker Compose, Caddyfile & Traefik — 74 AST rules, 1-click Quick Fixes, executive HTML/PDF client reports, SARIF 2.1.0 & SOC 2 / ISO 27001 / DORA compliance.**

[![CI](https://github.com/oriancy/stackguard/actions/workflows/ci.yml/badge.svg)](https://github.com/oriancy/stackguard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![npm](https://img.shields.io/npm/v/@oriancy/stackguard?label=npm)](https://www.npmjs.com/package/@oriancy/stackguard)
[![Open VSX](https://img.shields.io/open-vsx/v/oriancy/stackguard?label=Open%20VSX)](https://open-vsx.org/extension/oriancy/stackguard)
[![Open VSX Downloads](https://img.shields.io/open-vsx/dt/oriancy/stackguard?label=Open%20VSX%20Downloads)](https://open-vsx.org/extension/oriancy/stackguard)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-Action%20v0.4.4-2088FF?logo=githubactions&logoColor=white)](https://github.com/marketplace/actions/stackguard-security-audit-mcp-n8n-docker-proxy)
[![Rules: 74](https://img.shields.io/badge/Rules-74%20Static%20AST-0f172a.svg)](https://stackguard.oriancy.com/rules.html)
[![Zero Telemetry](https://img.shields.io/badge/Egress-0%20bytes-brightgreen.svg)](https://stackguard.oriancy.com/#scanner)

> **[Watch 36s Product Walkthrough](https://stackguard.oriancy.com/#video-demo)** · **[Try Free 0-Upload Auto-Fix Checker (All 74 Rules + SARIF 2.1.0)](https://stackguard.oriancy.com/checker.html?s=gh-sg)** · **[Watch 6-Min MCP Sandbox Proof (`@stackblueprint-hq`)](https://youtu.be/-yrVAMUxhJs)** · **[View Sample HTML/PDF Client Report](https://stackguard.oriancy.com/sample-audit-report.html)** · **[Open VSX (Cursor / Windsurf / VSCodium)](https://open-vsx.org/extension/oriancy/stackguard)** · **[GitHub Marketplace Action](https://github.com/marketplace/actions/stackguard-security-audit-mcp-n8n-docker-proxy)** · **[npm (`@oriancy/stackguard`)](https://www.npmjs.com/package/@oriancy/stackguard)** · **[Homebrew (`oriancy/tap/stackguard`)](https://github.com/oriancy/homebrew-tap)** · **[Pro Team (-20% Founding · $39.20)](https://stackguard.oriancy.com/go/team?s=gh-sg)**

[![StackGuard v0.4.4 — 36-Second Local Security Audit Walkthrough](https://stackguard.oriancy.com/media/stackguard-poster.png)](https://stackguard.oriancy.com/#video-demo)

Verify the zero-egress guarantee yourself: open **DevTools → Network** on [stackguard.oriancy.com/checker.html](https://stackguard.oriancy.com/checker.html) (0 analytics beacons, 0 third-party scripts), paste any config or click a vulnerable preset — **0 bytes** leave your device.

## 2026 Empirical Scan: 154 Live Public n8n, MCP & Docker Stacks Audited

StackGuard v0.3.4 flagged unpinned `npx` packages in **11/18 MCP configs (61.1%)**. One GitHub query included `npx`, so this sample cannot estimate prevalence across MCP projects. See the [December 16 counts](docs/benchmark-2026-real-scan.json) and [sampling method](https://stackguard.oriancy.com/n8n-mcp-security-benchmark-2026.html). Running `node scripts/scan-public-benchmark-2026.mjs` draws a new sample.

| Public Cohort (Dec 16, 2026) | Scanned | ERROR Rate | Avg Score | Headline Findings |
|---|---:|---:|---:|---|
| Free n8n Community Workflows (`api.n8n.io`) | 120 | **30.8%** | 49.4 / 100 | `20.8%` possible hardcoded credentials (`N8N005`), `25.0%` dynamic SSRF URLs (`N8N022`), `80.8%` leaked `instanceId` (`N8N009`) |
| Public GitHub `mcp.json` Configs | 18 | **61.1%** | 81.6 / 100 | `61.1%` unpinned `npx` supply chain (`MCP002`), `22.2%` auto-install unscoped `npx -y` (`MCP011`) |
| Public Docker Compose templates | 16 | **87.5%** | 9.6 / 100 | `56.3%` DB/admin ports on `0.0.0.0` (`DKR001`), `56.3%` latest or missing tags (`DKR004`), `100%` flagged for root or missing user and for missing memory limits |
| **Combined (All Layers)** | **154** | **40.3%** | **49.1 / 100** | **1,931 findings (166 errors) · 96.1% had &ge;1 finding** |

---

## Free Core (MIT) vs. Pro Pack (One-Time License, Zero Subscription)

The MIT CLI, browser scanner and core IDE rules run locally. The site uses Cloudflare Web Analytics. Scans send no configuration data. Optional Pro packs add full 74-rule local/CI enforcement, SARIF 2.1.0, white-label client PDF reports, and compliance dossiers under a one-time license (no recurring subscription).

| Capability | Free (MIT Open Source · `$0`) | Pro Solo (`$29` one-time) | Pro Team (`$49` one-time) |
|---|:---:|:---:|:---:|
| Browser diagnostics ([stackguard.oriancy.com](https://stackguard.oriancy.com/?s=gh-sg#scanner)) | All 74 rules (0 upload) | All 74 rules (0 upload) | All 74 rules (0 upload) |
| IDE diagnostics & Quick Fixes (VS Code & Open VSX) | 25 critical rules | All 74 rules + 30+ Quick Fixes | All 74 rules + 30+ Quick Fixes |
| Local CLI scanning (`stackguard scan .`) | `--free` (25 critical rules) | All 74 rules | All 74 rules + multi-repo CI |
| Executive HTML / Print-PDF audit report (`--html-out`) | 25-rule preview | Full 74-rule + SHA-256 seal | Full white-label `--client` / `--agency` |
| SARIF 2.1.0 export (GitHub Code Scanning PR gate) | Browser preview | Full CLI & CI export | Full CLI & CI export |
| SOC 2 / ISO 27001 / DORA dossier + 5 field playbooks | Browser preview | Full auditor dossier & playbooks | Full dossier + AI Agency Audit Kit |
| Activations (14-day offline grace, no recurring fees) | Unlimited (MIT) | 3 seats | 10 seats |

- **Free browser scanner & sample deliverables:** [stackguard.oriancy.com/#scanner](https://stackguard.oriancy.com/?s=gh-sg#scanner) · [Sample HTML/PDF Report](https://stackguard.oriancy.com/sample-audit-report.html)
- **Direct 1-click Pro Pack licensing (zero subscription):** [Pro Solo — `$29`](https://stackguard.oriancy.com/go/solo?s=gh-sg) · [Pro Team — `$39.20` Founding (`-20%`, reg. `$49`)](https://stackguard.oriancy.com/go/team?s=gh-sg) · [Compare all tiers](https://stackguard.oriancy.com/?s=gh-sg#pricing)
- **Done-For-You n8n Workflow Security Fix (`€49` flat, 3 business days, refunded if late):** [Order fixed n8n workflow + audit report](https://oriancy.com/services.html#securite-n8n)
- **Billing terms:** One-time purchase processed via Polar.sh (Merchant of Record, VAT/Sales Tax invoice, 14-day refund policy, 14-day offline license cache).

<details>
<summary><strong>Sample Output Preview — Real SARIF 2.1.0 + Executive Fix Plan (0 email required)</strong></summary>

See the full interactive print-to-PDF HTML client deliverable at **[stackguard.oriancy.com/sample-audit-report.html](https://stackguard.oriancy.com/sample-audit-report.html)**.

```json
{
  "version": "2.1.0",
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "runs": [{
    "tool": { "driver": { "name": "StackGuard", "version": "0.4.4" } },
    "results": [
      {
        "ruleId": "MCP001",
        "level": "error",
        "message": { "text": "Hardcoded API key detected in MCP server env (OPENAI_API_KEY)." },
        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": ".cursor/mcp.json" }, "region": { "startLine": 7 } } }],
        "properties": { "cwe": "CWE-798", "soc2": ["CC6.1"], "iso27001": ["A.8.24"], "dora": ["Art.9"] }
      },
      {
        "ruleId": "DKR001",
        "level": "error",
        "message": { "text": "PostgreSQL port 5432 published on 0.0.0.0 (bypasses UFW firewall)." },
        "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "docker-compose.yml" }, "region": { "startLine": 19 } } }],
        "properties": { "cwe": "CWE-668", "soc2": ["CC6.6"], "iso27001": ["A.8.20"], "dora": ["Art.9(3)"] }
      }
    ]
  }]
}
```

```markdown
# StackGuard Executive Fix Plan — demo-ai-stack (Score: 42/100 · HIGH RISK)
- Generated locally by StackGuard v0.4.4 (0 bytes uploaded) · Integrity SHA-256: e3b0c44298fc...
| Priority | Rule | File:Line | Compliance | 1-Step Remediation |
| --- | --- | --- | --- | --- |
| P0 | `MCP001` | `.cursor/mcp.json:7` | CWE-798 · SOC 2 CC6.1 | Replace secret literal with `${input:OPENAI_API_KEY}` and rotate key |
| P0 | `N8N021` | `workflows/intake.n8n.json:28` | CWE-918 · ISO A.8.20 | Block cloud IMDS `169.254.169.254` target and enforce HTTPS allowlist |
| P0 | `DKR001` | `docker-compose.yml:19` | CWE-668 · DORA Art.9(3) | Bind to `127.0.0.1:5432:5432` or keep Postgres on a private bridge network |
```

</details>

---

## 10-Second Install & CLI Quickstart

### npm / `npx` (Zero-Install — Recommended)

```bash
# Audit the current workspace locally (0 bytes uploaded)
npx @oriancy/stackguard@0.4.4 scan . --free

# Generate a client-ready executive HTML / Print-PDF audit report in 1 command
npx @oriancy/stackguard@0.4.4 scan . --free --html-out audit-report.html --client "Acme Corp" --agency "Your Agency"

# List all 74 built-in AST rules
npx @oriancy/stackguard@0.4.4 --list-rules
```

### Homebrew (macOS & Linux)

```bash
brew install oriancy/tap/stackguard

# Audit the current workspace locally (0 bytes uploaded)
stackguard scan . --free

# Generate a client-ready executive HTML / Print-PDF audit report in 1 command
stackguard scan . --free --html-out audit-report.html --client "Acme Corp" --agency "Your Agency"

# List all 74 built-in rules
stackguard --list-rules
```

### Local Zero-Egress MCP Server (Cursor, Claude Code, Windsurf, VS Code)

Run StackGuard directly inside your AI coding agent over stdio (`io.github.oriancy/stackguard` in the Official MCP Registry) with 4 local read-only tools (`stackguard_audit_content`, `stackguard_audit_workspace`, `stackguard_list_rules`, `stackguard_explain_rule`) and zero network egress:

```json
{
  "mcpServers": {
    "stackguard": {
      "command": "npx",
      "args": ["-y", "@oriancy/stackguard@0.4.4", "--mcp"]
    }
  }
}
```

### IDE Extension (Cursor, Windsurf, VSCodium, VS Code)

- **Cursor / Windsurf / VSCodium (Open VSX):** Install [`oriancy.stackguard`](https://open-vsx.org/extension/oriancy/stackguard) directly from the Extensions panel.
- **VS Code Marketplace:** Install [`oriancy.stackguard`](https://marketplace.visualstudio.com/items?itemName=oriancy.stackguard) or grab the offline `.vsix` from GitHub Release `v0.4.4`:
  ```bash
  curl -fsSLO https://github.com/oriancy/stackguard/releases/download/v0.4.4/stackguard-0.4.4.vsix
  code --install-extension stackguard-0.4.4.vsix
  ```

### From Source (Node.js `>= 20`)

```bash
git clone https://github.com/oriancy/stackguard.git
cd stackguard
npm ci && npm run build

# Run 25 free critical rules strictly offline across the current workspace
node dist/cli.js scan . --free
```

For CI pipelines & Agency deliverables (Pro license — single-pass SARIF 2.1.0 + HTML Print-PDF + SOC 2 / ISO / DORA Markdown):

```bash
STACKGUARD_LICENSE_KEY="STKG-..." stackguard scan . \
  --config rulesets/team-balanced.json \
  --html-out audit-report.html \
  --client "Acme Production" \
  --agency "Your Security Practice" \
  --sarif-out stackguard.sarif \
  --markdown-out compliance-report.md \
  --fail-on error
```

### GitHub Action & `pre-commit`

Use the official [GitHub Marketplace Action](https://github.com/marketplace/actions/stackguard-security-audit-mcp-n8n-docker-proxy) (`action.yml`, Node 20 native, 0 external action dependencies):

```yaml
- name: StackGuard Security Audit
  uses: oriancy/stackguard@v0.4.4 # pin to full 40-char commit SHA in production
  with:
    path: "."
    fail-on: "error"
    # Optional executive HTML report & Pro exports:
    # html-file: "stackguard-report.html"
    # client: "Acme Production"
    # agency: "Internal SecOps"
    # sarif-file: "stackguard.sarif"
    # markdown-file: "stackguard-compliance.md"
    # license-key: ${{ secrets.STACKGUARD_LICENSE_KEY }}
```

Or enable shift-left scanning via `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/oriancy/stackguard
    rev: v0.4.4
    hooks:
      - id: stackguard
```

---

## Rule Coverage (74 Static AST Rules)

| Target | Rule IDs | Count | Key Failure Modes Caught |
|---|---|---:|---|
| **MCP Configs** (`mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`) | `MCP001`–`MCP018` | 18 | Hardcoded API keys (OpenAI, Anthropic, Supabase, Groq, HuggingFace, n8n, Stripe, GitHub, AWS), unpinned `npx -y` / `uvx` / `docker` packages, `curl \| sh` pipes, `eval`/shell wrappers, `--allow-all` / `--dangerously-skip-permissions`, `0.0.0.0` binds, `~/.ssh` / `~/.aws` / `/` mounts, cleartext `http://`, TLS bypass, tool-poisoning / prompt-injection strings |
| **n8n Workflows** (`*.n8n.json`, `*workflow*.json`) | `N8N001`–`N8N022` | 22 | Unauthenticated webhooks (`authentication: "none"`), SSRF / Cloud IMDS (`169.254.169.254`, `metadata.google.internal`, `file://`), unrestricted dynamic HTTP Request URLs (`={{ $json.url }}`), wildcard CORS `*`, `Execute Command` OS injection, `Code` node `eval` / `child_process`, `allowUnauthorizedCerts: true`, hardcoded Bearer/API tokens, `$env` leaks in URLs, SQL interpolation, missing `errorWorkflow` / `retryOnFail` / `timeout`, `pinData` PII & `meta.instanceId` leaks |
| **Docker Compose** (`docker-compose*.yml`, `compose*.yml`) | `DKR001`–`DKR018` | 18 | Postgres/Redis/Mongo/n8n ports exposed on `0.0.0.0` (bypassing UFW), `privileged: true`, `/var/run/docker.sock` mount, sensitive host mounts, `:latest` tags, `network_mode: host`, dangerous `cap_add`, plaintext secrets, missing `N8N_ENCRYPTION_KEY`, missing `healthcheck` / `mem_limit` / non-root `user` / `no-new-privileges` / `read_only` / log rotation (13 1-click Quick Fixes) |
| **Caddy & Traefik** (`Caddyfile`, `*.caddy`, `traefik*.yml`, `traefik*.toml`) | `PRX001`–`PRX016` | 16 | Exposed Caddy admin API (`0.0.0.0:2019`), `auto_https off`, cleartext `:80` without HTTPS redirect, `tls_insecure_skip_verify`, missing HSTS / security headers, `file_server browse`, `debug` / `log_credentials`, Traefik `api.insecure: true`, `exposedByDefault: true`, writable `docker.sock`, TLS `< 1.2`, weak `basicAuth`, missing `rateLimit` |
| **Total** | **`MCP` + `N8N` + `DKR` + `PRX`** | **74** | **100% deterministic AST analysis — 74/74 rule parity across TypeScript & Rust (`stackguard-rs`)** |

---

## Hybrid Architecture & Rust Core Benchmarks (`stackguard-rs`)

StackGuard ships one verified 74-rule specification across two runtimes:
- **TypeScript (`esbuild`)**: VS Code / Cursor / Windsurf extension (`263.5 KB`), 0-egress browser checker (`249.4 KB`), GitHub Action (Node 20 native), and `npx` CLI (`264.5 KB`).
- **Rust (`rust/stackguard-rs`)**: Standalone **5.83 MB** static binary (zero Node.js runtime, `FROM scratch` Docker container, Homebrew native binary) with **74/74 golden-matrix rule parity** (`cargo test` + `node rust/parity-test.mjs`).

Measured locally on `darwin/arm64` (8 cores, Node `v22.23.4`, reproducible via `node rust/deep-before-after-bench.mjs` → [`rust/benchmark-before-after.json`](rust/benchmark-before-after.json)):

| Scenario | Node CLI (`p50` / RSS) | Rust `stackguard-rs` (`p50` / RSS) | Speedup / RAM |
|---|---:|---:|---:|
| Cold start (`--version`) | `40.03 ms` / `45.55 MB` | **`3.76 ms`** / **`5.55 MB`** | **10.6×** faster · **8.2×** less RAM |
| Single `docker-compose.yml` (JSON) | `47.45 ms` / `46.77 MB` | **`7.48 ms`** / **`9.80 MB`** | **6.3×** faster · **4.8×** less RAM |
| 50-file monorepo stress scan | `70.39 ms` / `55.44 MB` (`710 files/s`) | **`17.65 ms`** / **`13.38 MB`** (**`2,833 files/s`**) | **4.0×** faster · **4.1×** less RAM |
| MCP JSON-RPC stdio session (5 reqs) | `49.31 ms` / `46.80 MB` | **`7.70 ms`** / **`10.06 MB`** | **6.4×** faster · **4.7×** less RAM |

---

## Comparisons & Hardening Guides

Explore side-by-side comparisons and zero-upload hardening playbooks on [stackguard.oriancy.com](https://stackguard.oriancy.com/):

### Tool Comparisons
- [**StackGuard vs Checkov (2026)**](https://stackguard.oriancy.com/vs/checkov.html) — Structural AST coverage for Docker Compose, MCP & n8n vs traditional IaC scanning
- [**StackGuard vs Semgrep (2026)**](https://stackguard.oriancy.com/vs/semgrep.html) — Zero-config MCP, n8n & reverse-proxy security linting vs custom SAST rules
- [**StackGuard vs Snyk IaC (2026)**](https://stackguard.oriancy.com/vs/snyk-iac.html) — Zero-upload one-time local auditing vs cloud seat subscriptions

### Hardening Guides & Checklists
- [**Cursor `mcp.json` Security Hardening Guide**](https://stackguard.oriancy.com/guides/cursor-mcp-security.html) — Hardening `.cursor/mcp.json` against token leaks, unpinned `npx`, shell pipes & tool poisoning (`MCP001`–`MCP018`)
- [**Claude Desktop MCP Hardening Guide**](https://stackguard.oriancy.com/guides/claude-desktop-mcp-hardening.html) — Locking down `claude_desktop_config.json` with loopback bindings, pinned packages & minimal filesystem mounts
- [**n8n Self-Hosted Security Checklist (2026)**](https://stackguard.oriancy.com/guides/n8n-self-hosted-security-checklist.html) — Production hardening for n8n webhooks, SSRF/IMDS guards, Docker UFW bypasses & `N8N_ENCRYPTION_KEY`

---

## Development & Verification

```bash
npm ci
npm run typecheck
npm test
(cd rust/stackguard-rs && cargo test)
node rust/parity-test.mjs
npm audit --omit=dev
```

## Privacy & Zero-Telemetry Guarantee

- StackGuard never transmits your source code, `mcp.json`, `*.n8n.json`, `docker-compose.yml`, `Caddyfile`, or `traefik.yml` contents over the network.
- CLI `--free` mode, GitHub Action without a license key, the local `--mcp` server without a license key, and `/checker.html` (zero analytics beacons) make **0 network requests**.
- Optional Pro license keys are validated directly against Polar.sh's public Customer Portal API (`POST https://api.polar.sh/v1/customer-portal/license-keys/validate`) with no middleman backend (IDE extension caches activation for 14 days offline; CLI `--license` validates online per run).

## License & Publisher

MIT License — see [LICENSE](LICENSE).

Published by [Oriancy](https://oriancy.com/) · [Legal notice](https://oriancy.com/legal.html) · `support@oriancy.com`