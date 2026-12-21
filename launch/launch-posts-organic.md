# StackGuard v0.4.4 — Organic Launch Pack (Zero-Upload Scanner + 74 Local Rules)

The free [browser scanner](https://stackguard.oriancy.com/#scanner) runs 74 rules locally (18 MCP, 22 n8n, 18 Docker Compose, 16 Caddy/Traefik). The [MIT core](https://github.com/oriancy/stackguard) is public. Describe the privacy guarantee precisely. Scanned files stay in the browser. The site uses Cloudflare Web Analytics.

---

## 1. Hacker News — Show HN

- Tuesday, December 22, 2026
- https://stackguard.oriancy.com/#scanner
- `Show HN: StackGuard – A local linter for MCP, n8n, Docker Compose and proxies`

### First comment

Hi HN,

I built StackGuard because a single project can have an MCP server running an unpinned package, an n8n webhook with no authentication and a database port open to the world. I wanted to check all three before starting any services.

Try the MCP sample in the browser, pin the package to an exact version and scan again. The scanner runs 74 rules locally across MCP, n8n, Docker Compose, Caddy and Traefik. You can disconnect after the page loads. The site uses Cloudflare Web Analytics, and the scanner keeps your config in the browser.

In our December 16 sample of 154 public artifacts, MCP002 flagged unpinned `npx` packages in **11/18 MCP configs (61.1%)**. The other files were 120 n8n workflows and 16 infrastructure templates. One GitHub search explicitly included `npx`, so this sample can't estimate how common the problem is across MCP projects. The [benchmark](https://stackguard.oriancy.com/n8n-mcp-security-benchmark-2026.html) used v0.3.4.

StackGuard v0.4.4 has a free [MIT core](https://github.com/oriancy/stackguard) and browser scanner. I sell a one-time Pro license ($29 Solo or $39.20 Founding Team) for the full rule set in the IDE and CLI, SARIF output and client reports.

Which config would you expect to pass that the scanner flags? A redacted example would help me improve the rules.

---

## 2. Reddit — `r/mcp`

- **Title:**
  `Built a 0-upload browser & IDE linter for mcp.json (18 MCP rules: unpinned npx -y, hardcoded keys, ~/.ssh mounts, tool poisoning)`

- **Body:**
  I kept seeing `.cursor/mcp.json`, `.vscode/mcp.json`, and `claude_desktop_config.json` files checked into repos or shared in docs with `npx -y` unpinned packages, hardcoded API keys, `0.0.0.0` binds, or overly broad filesystem roots (`~`, `/`, `~/.ssh`).

  So I built **StackGuard v0.4.4**—a static JSONC/YAML/Caddyfile/TOML AST linter that runs 100% locally.

  You can try it right in your browser (check in the Network tab that your config stays local):
  https://stackguard.oriancy.com/#scanner

  The 18 MCP rules (`MCP001–MCP018`) check for:
  - Hardcoded secrets/API keys in `env` or `headers` (with Quick Fix to `${input:VAR}`)
  - Unpinned `npx -y` / `uvx` / `pipx` / `docker` packages (supply-chain risk)
  - Remote shell pipes (`curl | sh`), inline `eval`, `sudo` wrappers
  - Bypass flags (`--allow-all`, `--dangerously-skip-permissions`, wildcard `alwaysAllow: ["*"]`)
  - Cleartext `http://` remote SSE/HTTP endpoints and `0.0.0.0` listeners
  - Sensitive host directory exposure (`~/.ssh`, `~/.aws`, `/`, `~`)
  - Prompt-injection / tool-poisoning strings embedded in server metadata
  - `NODE_TLS_REJECT_UNAUTHORIZED=0`, `LD_PRELOAD`, and oversized server blast radius

  The web scanner runs all 74 rules (18 MCP + 22 n8n + 18 Docker Compose + 16 Caddy/Traefik) for free locally in your browser, and there is a free `.vsix` (`stackguard-0.4.4.vsix`, 25 critical IDE rules, also on Open VSX) for VS Code / Cursor / Windsurf (optional one-time Pro upgrade for SARIF 2.1.0 CI output & compliance reports).

  If any rule flags a valid MCP setup you use in production, drop a redacted snippet and I will fix the false positive.

---

## 3. Reddit — `r/n8n`

- **Title:**
  `Free 0-upload browser auditor for n8n workflow JSONs (22 static rules: unauth webhooks, SSRF/IMDS, TLS bypass, OS/SQL injection, $env leaks)`

- **Body:**
  Exporting `*.n8n.json` workflows to Git is great for version control, until an unauthenticated webhook, `allowUnauthorizedCerts: true`, cloud IMDS SSRF, hardcoded Bearer token, or `pinData` customer record slips into production.

  I put together **StackGuard v0.4.4**, a local static analyzer for n8n workflows (plus Docker Compose, Caddy/Traefik reverse proxies & MCP configs). You can paste any exported workflow JSON into the browser scanner here:
  https://stackguard.oriancy.com/#scanner

  Everything runs client-side in `scanner-bundle.js`—zero bytes are uploaded (you can verify in DevTools Network tab or even disconnect Wi-Fi after page load).

  What the 22 n8n rules (`N8N001–N8N022`) check:
  - Webhook triggers with `authentication: "none"` or wildcard `allowedOrigins: "*"`
  - `Execute Command` nodes interpolating untrusted `$json` expressions (OS command injection)
  - `Code` nodes using `eval`, `Function`, or `child_process`
  - `allowUnauthorizedCerts: true` and cleartext `http://` requests
  - Cloud metadata IMDS & SSRF targets (`N8N021`: `169.254.169.254`, `169.254.170.2`, `fd00:ec2::254`, `::ffff:169.254.169.254`, `metadata.google.internal`) and unrestricted dynamic HTTP Request URLs (`N8N022`)
  - Hardcoded Bearer tokens / API keys and `$env` secrets interpolated into URL query strings
  - SQL injection patterns in database nodes
  - Reliability gaps: missing `errorWorkflow`, `retryOnFail`, HTTP `timeout`, workflow `executionTimeout`
  - Hygiene leaks: `pinData` payloads left in exported JSON and `meta.instanceId` exposure

  It also audits `docker-compose.yml` for n8n deployments (missing `N8N_ENCRYPTION_KEY`, exposed port `5678` on `0.0.0.0`, unpinned `:latest` tags) and Caddy/Traefik reverse proxies (`https://stackguard.oriancy.com/caddy-traefik-hardening.html`).

  Browser scanner is free (all 74 rules, no login). Free `.vsix` (`stackguard-0.4.4.vsix`) for VS Code/Cursor/Windsurf is available on GitHub Releases & Open VSX, with an optional one-time Pro license for SARIF/CI reports. Feedback on false positives or missing n8n node checks is welcome.

---

## 4. Reddit — `r/selfhosted`

- **Title:**
  `Built a 100% client-side browser scanner for Docker Compose, Caddy/Traefik, n8n & MCP configs (0 bytes uploaded, 74 static rules)`

- **Body:**
  A lot of self-hosted stacks combine Docker Compose with a reverse proxy (Caddy or Traefik), automation tools like n8n, and local AI MCP servers—and the same misconfigurations show up repeatedly: Postgres/Redis/n8n ports bound to `0.0.0.0` (bypassing UFW on Docker!), `privileged: true`, writable `/var/run/docker.sock`, Traefik `api.insecure: true` / `exposedByDefault: true`, exposed Caddy admin APIs, plaintext DB passwords, and missing `N8N_ENCRYPTION_KEY`.

  I built **StackGuard v0.4.4** so you can paste a `docker-compose.yml`, `Caddyfile`, `traefik.yml`/`traefik.toml` (or n8n workflow / `mcp.json`) and get an instant line-by-line audit with exact remediations:
  - Full 74-rule scanner: https://stackguard.oriancy.com/#scanner
  - Dedicated Caddyfile & Traefik 16-rule hardening scanner: https://stackguard.oriancy.com/caddy-traefik-hardening.html

  Privacy note: the entire 74-rule parser is compiled to JS and executes strictly inside your browser. The site uses Cloudflare Web Analytics. Scans send no configuration data and work offline after the page loads.

  Docker Compose (`DKR001–DKR018`, 18 rules) + Caddy/Traefik (`PRX001–PRX016`, 16 rules) include:
  - Sensitive ports (`5432`, `6379`, `27017`, `5678`, etc.) exposed on `0.0.0.0` instead of `127.0.0.1`
  - `privileged: true`, writable `/var/run/docker.sock`, sensitive host mounts (`/etc`, `/root`, `~/.ssh`)
  - `network_mode: host`, `pid: host`, `ipc: host`, dangerous `cap_add` (`SYS_ADMIN`, `NET_ADMIN`, `ALL`)
  - Unpinned `:latest` tags, plaintext secrets in `environment`, missing `N8N_ENCRYPTION_KEY`, hardening (`healthcheck`, `mem_limit`, non-root `user`, `no-new-privileges`, `read_only`)
  - Caddy admin API exposure, `auto_https off`, `tls_insecure_skip_verify`, `file_server browse`, missing HSTS/security headers, debug credential logging
  - Traefik `api.insecure: true`, `exposedByDefault: true`, writable Docker socket, `insecureSkipVerify: true`, cleartext `:80` without redirect, TLS `< 1.2`, weak `basicAuth`, missing rate limits

  Free to use in the browser and available as a free local `.vsix` extension (`stackguard-0.4.4.vsix`, 25 critical IDE rules) for VS Code / Cursor / Windsurf (with an optional one-time Pro license for SARIF 2.1.0 & CI compliance reports). Would love feedback from the self-hosted crowd on any rules that feel too noisy.

---

## 5. Reddit — `r/devops`

- **Title:**
  `StackGuard v0.4.4: local AST linter for mcp.json, n8n, Docker Compose & Caddy/Traefik (74 rules, SARIF 2.1.0 + 0-upload browser demo)`

- **Body:**
  Traditional SAST/IaC scanners cover Terraform and Dockerfiles well, but developer workstations and self-hosted automation repos increasingly ship four config surfaces that slip past CI gates:
  1. AI agent configs (`.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`) — 18 rules (`MCP001–MCP018`)
  2. Exported workflow JSONs (`*.n8n.json`) — 22 rules (`N8N001–N8N022`)
  3. Local/self-hosted `docker-compose.yml` stacks — 18 rules (`DKR001–DKR018`)
  4. Reverse proxies (`Caddyfile`, `traefik.yml`, `traefik.toml`) — 16 rules (`PRX001–PRX016`)

  I built **StackGuard v0.4.4** (74 deterministic JSONC/YAML/Caddyfile/TOML AST rules, CWE + SOC 2 + ISO 27001 + DORA mappings, zero telemetry).

  - **0-upload browser demo (all 74 rules):** https://stackguard.oriancy.com/#scanner
  - **Dedicated Caddyfile & Traefik hardening scanner (16 rules):** https://stackguard.oriancy.com/caddy-traefik-hardening.html
  - **IDE extension (`stackguard-0.4.4.vsix` on GitHub Releases & Open VSX for VS Code / Cursor / Windsurf):** 25 critical rules + 1-click Quick Fixes free (MIT)
  - **CI CLI (`brew install oriancy/tap/stackguard`) & Pro (one-time $29 Solo / $49 Team, $39.20 Founding -20%, no SaaS seat tax):** unlocks all 74 rules in IDE/CLI, multi-repo scans, SARIF 2.1.0 for GitHub Code Scanning, and SHA-256 sealed print-PDF HTML / Markdown audit reports.

  Quick CLI example for GitHub Code Scanning:
  ```bash
  stackguard scan . --format sarif --out stackguard.sarif
  ```

  Curious what MCP, workflow-automation, or reverse-proxy guardrails your AppSec / DevSecOps teams are enforcing in CI today.
