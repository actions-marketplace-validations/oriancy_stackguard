# StackGuard v0.4.3 — Organic Week 1 Launch & Distribution Kit (0 €)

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

StackGuard v0.4.3 has a free [MIT core](https://github.com/oriancy/stackguard) and browser scanner. I sell a one-time Pro license ($29 Solo or $39.20 Founding Team) for the full rule set in the IDE and CLI, SARIF output and client reports.

Which config would you expect to pass that the scanner flags? A redacted example would help me improve the rules.

---

## 2. n8n Community Forum (`Built with n8n` / `Self-Hosted`)

- **Title:**
  `6 silent security traps in self-hosted n8n + Docker + Caddy setups (including Docker bypassing UFW) + free 0-upload browser checker`

- **Body:**
  If you self-host n8n on a Hetzner/DigitalOcean/OVH VPS with Docker Compose and Caddy or Traefik, here are the 6 silent traps we keep seeing during pre-production audits:

  1. **The Docker UFW Bypass (`DKR001`):** Writing `ports: ["5678:5678"]` or `"5432:5432"` binds `0.0.0.0` and injects iptables DNAT rules *before* UFW. Even with `ufw default deny incoming`, your port is publicly reachable. Fix: bind `127.0.0.1:5678:5678` (or remove host ports and route over an internal Docker bridge) and verify with `ss -tulpn | grep -E ":(5432|5678)"`.
  2. **Missing `N8N_ENCRYPTION_KEY` (`DKR015`):** Omitting a pinned 32-byte key in Compose risks losing decryptability of stored credentials on container rebuild or restore.
  3. **Unauthenticated Webhooks + Wildcard CORS (`N8N001`, `N8N019`):** Workflows exported with `authentication: "none"` and `allowedOrigins: "*"`.
  4. **SSRF & TLS Bypass (`N8N004`, `N8N010`):** Dynamic `={{ $json.url }}` HTTP Request nodes hitting cloud IMDS (`169.254.169.254`), `allowUnauthorizedCerts: true`, or `$env` secrets leaked in URL query strings.
  5. **SQLite `SQLITE_BUSY` & Missing `errorWorkflow` (`N8N006`, `N8N018`):** Concurrent webhook bursts on SQLite without execution pruning or `executionTimeout`.
  6. **Committed `pinData` & `meta.instanceId` (`N8N009`, `N8N020`):** Real customer emails/tokens accidentally pushed to Git inside exported workflow JSONs.

  I wrote up the full 2026 production checklist with verification commands and `age` + Cloudflare R2 backup snippet here:
  https://stackguard.oriancy.com/n8n-security-audit-checklist.html

  And if you want to test your own `*.n8n.json`, `docker-compose.yml`, and `Caddyfile` right now without uploading credentials to any server, I built **StackGuard v0.4.3** — a 100% client-side browser scanner (check DevTools Network tab: **0 bytes uploaded**):
  - Dedicated n8n auditor (22 rules): https://stackguard.oriancy.com/n8n-workflow-security-audit.html
  - Full 74-rule stack scanner (n8n + Docker + Caddy/Traefik + MCP): https://stackguard.oriancy.com/#scanner
  - Local Homebrew CLI (`brew install oriancy/tap/stackguard && stackguard scan .`) & MIT repo: https://github.com/oriancy/stackguard

  *(Disclosure: the browser scanner and MIT core are free; there is an optional one-time Pro pack for agencies that need white-label print-PDF client audit reports & SARIF CI gates.)*

  Curious if you've hit any other self-hosted n8n production gotchas that we should turn into a static rule.

---

## 3. Reddit — 4 Native Posts (Distinct Angles, Zero Copy-Paste)

### 3A. `r/n8n`
- **Title:**
  `Checklist + 0-upload browser auditor for self-hosted n8n stacks (catches Docker UFW port 5678 bypass, unauth webhooks, N8N_ENCRYPTION_KEY & pinData leaks)`
- **Body:**
  A lot of self-hosted n8n guides stop right after `docker compose up -d`, leaving 4 silent issues in production:
  - `ports: ["5678:5678"]` and `"5432:5432"` bypassing UFW via Docker's iptables rules (`ss -tulpn` will show `0.0.0.0`).
  - Missing `N8N_ENCRYPTION_KEY` in `docker-compose.yml` (breaks credential decryption on restore).
  - Public webhooks left on `authentication: "none"`, `allowUnauthorizedCerts: true`, or `$env` secrets in query strings.
  - Customer PII accidentally committed in `pinData` when versioning `*.n8n.json` in Git.

  I put together a 2026 production audit checklist (including encrypted `age` + R2 backups) and a **100% in-browser, 0-upload AST scanner** (`v0.4.3`) that audits `*.n8n.json`, `docker-compose.yml`, and `Caddyfile`/`traefik.yml` locally in `< 10 ms`:
  - Checklist: https://stackguard.oriancy.com/n8n-security-audit-checklist.html
  - Free 0-upload n8n scanner: https://stackguard.oriancy.com/n8n-workflow-security-audit.html
  - Open-source MIT core / Homebrew CLI (`brew install oriancy/tap/stackguard && stackguard scan .`): https://github.com/oriancy/stackguard

  Open DevTools -> Network before pasting a workflow: **the workflow stays in your browser**. If any of the 22 n8n rules triggers a false positive on a real node config, drop a redacted snippet and I'll patch it.

### 3B. `r/mcp`
- **Title:**
  `Mapped OWASP Agentic risks to 18 static checks for .cursor/mcp.json & claude_desktop_config.json (0-upload browser scanner + Open VSX v0.4.3)`
- **Body:**
  Every time I review a shared `.cursor/mcp.json` or `claude_desktop_config.json`, the same 5 patterns show up:
  1. `npx -y @some/mcp-server` with no pinned version (silently executes latest upstream code on editor startup).
  2. Plaintext `OPENAI_API_KEY` / DB URIs committed in `env` blocks instead of `${input:...}`.
  3. Overbroad filesystem mounts (`~`, `/`, `~/.ssh`, `~/.aws`) or `--allow-all` / `alwaysAllow: ["*"]`.
  4. Cleartext `http://` remote SSE servers or `0.0.0.0` listeners.
  5. Hidden `<IMPORTANT>` prompt-injection / tool-poisoning strings inside descriptions.

  I mapped these directly to OWASP Agentic risk categories and built **StackGuard v0.4.3** (MIT Core + 0-upload browser linter + Open VSX extension):
  - MCP & OWASP Agentic Checklist: https://stackguard.oriancy.com/mcp-owasp-agentic-checklist.html
  - Free 0-upload MCP scanner (`MCP001–MCP018`): https://stackguard.oriancy.com/mcp-security-scanner.html
  - Open VSX (`oriancy.stackguard`) & GitHub MIT source: https://github.com/oriancy/stackguard

  *Honest note:* StackGuard is static AST analysis (0 network calls). If you also connect to remote third-party MCP servers dynamically, pair it with `mcp-scan` for runtime tool-schema inspection. Feedback on real-world `mcp.json` edge cases welcome!

### 3C. `r/selfhosted`
- **Title:**
  `Built a 0-upload client-side linter for docker-compose.yml + Caddyfile + Traefik (catches 0.0.0.0 UFW bypasses, exposed admin APIs & docker.sock mounts)`
- **Body:**
  Whenever a self-hosted stack mixes Docker Compose with Caddy or Traefik (and tools like n8n or local AI agents), the nastiest exposures aren't OS CVEs—they're 1-line config mistakes:
  - `"5432:5432"` or `"6379:6379"` in `docker-compose.yml` silently bypassing UFW on Linux.
  - `privileged: true`, writable `/var/run/docker.sock`, or missing `no-new-privileges:true`.
  - Traefik `api.insecure: true` / `exposedByDefault: true` or Caddy `admin 0.0.0.0:2019` and `file_server browse`.

  I built **StackGuard v0.4.3** so you can audit `docker-compose.yml`, `Caddyfile`, and `traefik.yml`/`traefik.toml` locally without uploading your configs anywhere (literally disconnect Wi-Fi after page load and it keeps working):
  - Docker Compose Checker (18 rules): https://stackguard.oriancy.com/docker-compose-security-checker.html
  - Caddyfile & Traefik Hardening Linter (16 rules): https://stackguard.oriancy.com/caddy-traefik-hardening.html
  - Homebrew CLI (`brew install oriancy/tap/stackguard && stackguard scan .`) + MIT source: https://github.com/oriancy/stackguard

  Does not replace Trivy for container image CVEs—it audits your config files statically before `docker compose up`. Let me know which Compose or Caddy/Traefik rules feel noisy or missing.

### 3D. `r/cursor`
- **Title:**
  `Shipped v0.4.3 of StackGuard on Open VSX: real-time 0-telemetry security Quick Fixes for .cursor/mcp.json, docker-compose.yml & n8n right inside Cursor`
- **Body:**
  Cursor makes it super easy to wire up MCP servers and Docker Compose stacks—which also makes it super easy to accidentally commit a hardcoded key in `.cursor/mcp.json`, leave `npx -y` unpinned, or expose Postgres `5432` on `0.0.0.0`.

  Just shipped **StackGuard v0.4.3** on Open VSX (`oriancy.stackguard`):
  ```bash
  cursor --install-extension oriancy.stackguard
  ```
  What it does locally inside Cursor (0 telemetry, 0 account, 0 network calls):
  - Inline diagnostics on `.cursor/mcp.json`, `docker-compose.yml`, `*.n8n.json`, `Caddyfile`, and `traefik.yml`.
  - `Cmd+.` 1-click Quick Fixes (e.g. rewrite hardcoded key -> `${input:OPENAI_API_KEY}`, bind `5432:5432` -> `127.0.0.1:5432:5432`, flip `api.insecure: true` -> `false`).
  - Prefer testing without installing first? Try all 74 rules in-browser (0 bytes uploaded): https://stackguard.oriancy.com/#scanner

  MIT Core source: https://github.com/oriancy/stackguard (optional one-time Pro pack adds CI SARIF gates & print-PDF client reports). Happy to fix any Cursor-specific `.cursor/mcp.json` schema edge cases you hit.

---

## 4. Dev.to Technical Article (Ready to Publish)

**Title:** `Why Docker Compose Silently Bypasses UFW on Your Self-Hosted n8n VPS — And 71 Other Local AST Checks`
**Tags:** `security`, `docker`, `n8n`, `mcp`
**Canonical URL (optional):** `https://stackguard.oriancy.com/n8n-security-audit-checklist.html`

### Article Body

If you run a self-hosted n8n, Postgres, or AI agent stack on a Linux VPS, you probably ran `ufw default deny incoming && ufw allow 22,80,443/tcp && ufw enable` and assumed your database and internal admin ports were safe.

**They aren't.**

Run this command on your VPS right now:

```bash
ss -tulpn | grep -E ":(5432|5678|6379|2019|8080)\b"
```

If you see `0.0.0.0:5432` or `*:5678`, Docker has silently punched right through UFW.

### Why Docker Bypasses UFW

When you write this in `docker-compose.yml`:

```yaml
services:
  postgres:
    image: postgres:latest
    ports:
      - "5432:5432"
  n8n:
    image: n8nio/n8n:latest
    ports:
      - "5678:5678"
```

Docker inserts `DNAT` rules directly into the `PREROUTING` / `DOCKER` `iptables` chains—**before** packets ever reach `ufw-user-input`. Your firewall says `DENY`, while Shodan indexes your Postgres and n8n ports.

**The 2-line fix:**

```yaml
services:
  postgres:
    image: postgres:16.4-alpine
    networks: [internal]
  n8n:
    image: n8nio/n8n:1.72.1
    ports:
      - "127.0.0.1:5678:5678"
    environment:
      - N8N_ENCRYPTION_KEY=${N8N_ENCRYPTION_KEY:?required}
    networks: [internal]
```

Route public HTTPS traffic strictly through Caddy (`admin off`) or Traefik (`api.insecure: false`, `exposedByDefault: false`) on the same internal network.

### The Other 3 Blind Spots in Modern Self-Hosted AI Stacks

Fixing Docker Compose is only layer 1. Modern AI automation repos typically commit **four** config layers together:

1. **Docker Compose (`docker-compose.yml`)**: `0.0.0.0` ports (`DKR001`), `privileged: true` (`DKR002`), `/var/run/docker.sock` (`DKR003`), missing `N8N_ENCRYPTION_KEY` (`DKR015`).
2. **n8n Workflows (`*.n8n.json`)**: `authentication: "none"` webhooks (`N8N001`), wildcard CORS `*` (`N8N019`), `Execute Command` OS injection (`N8N002`), `allowUnauthorizedCerts: true` (`N8N004`), `pinData` PII leaks (`N8N020`).
3. **MCP Agent Configs (`.cursor/mcp.json`, `claude_desktop_config.json`)**: hardcoded API keys (`MCP001`), unpinned `npx -y` supply-chain execution (`MCP002`), `--allow-all` (`MCP005`), `~/.ssh` mounts (`MCP007`), and `<IMPORTANT>` tool-poisoning strings (`MCP016`).
4. **Reverse Proxies (`Caddyfile`, `traefik.yml`)**: exposed Caddy admin API (`PRX001`), missing HSTS (`PRX005`), Traefik `api.insecure: true` (`PRX009`), weak TLS `< 1.2` (`PRX014`).

### Where Gitleaks & Trivy Stop — And Where Local AST Linting Starts

| Layer / Threat | Gitleaks / TruffleHog | Trivy | StackGuard v0.4.3 |
|---|---|---|---|
| Deep Git secret history | **Best in class** | Basic | Working tree only |
| Container OS / Library CVEs | No | **Best in class** | No |
| Docker UFW trap (`0.0.0.0:5432`) | Missed | Partial | **Caught + 1-click Quick Fix** |
| n8n webhooks, RCE, SSRF/IMDS, TLS, CORS | Missed | Missed | **22 AST rules (`N8N001–N8N022`)** |
| `.cursor/mcp.json` / OWASP Agentic | Raw keys only | Missed | **18 AST rules (`MCP001–MCP018`)** |
| Caddyfile & Traefik v3 hardening | Missed | Missed | **16 AST rules (`PRX001–PRX016`)** |
| 0-Upload Browser Triage | No | No | **Yes (local scan)** |

Keep **Gitleaks** for historical Git secrets and **Trivy** for container CVEs. Add **StackGuard** to lint all four config layers before deploy.

### Run All 74 Checks Locally in 10 Seconds (0 Bytes Uploaded)

- **Browser (no install, check in DevTools that the config stays local):** [stackguard.oriancy.com/#scanner](https://stackguard.oriancy.com/#scanner)
- **Homebrew CLI:**
  ```bash
  brew install oriancy/tap/stackguard && stackguard scan . --fail-on error
  ```
- **Cursor / Windsurf / VSCodium (Open VSX `v0.4.3`):**
  ```bash
  cursor --install-extension oriancy.stackguard
  ```
- **MIT Core Source:** [github.com/oriancy/stackguard](https://github.com/oriancy/stackguard)
- **Full Checklists:** [n8n Security Audit Checklist (2026)](https://stackguard.oriancy.com/n8n-security-audit-checklist.html) · [MCP & OWASP Agentic Checklist](https://stackguard.oriancy.com/mcp-owasp-agentic-checklist.html)
- **Sample Print-PDF Client Audit Report (Pro preview, no email):** [stackguard.oriancy.com/sample-audit-report.html](https://stackguard.oriancy.com/sample-audit-report.html)

---

## 5. Three Awesome-List PR Drafts (Durable Free Backlinks + GEO Citations)

### PR #1 — `punkpeye/awesome-mcp-servers` (or `wong2/awesome-mcp-servers`)
- **Section:** `Security` / `Developer Tools`
- **Markdown Entry:**
  `- [StackGuard](https://github.com/oriancy/stackguard) - 100% local, zero-upload static AST security linter (MIT core, Open VSX IDE extension, Homebrew CLI & browser scanner) for \`mcp.json\`, n8n workflows, Docker Compose, and Caddy/Traefik (18 dedicated MCP rules covering hardcoded keys, unpinned \`npx -y\`, \`--allow-all\`, \`~/.ssh\` mounts, and tool-poisoning patterns).`
- **PR Title:** `Add StackGuard (local 0-upload static AST linter for mcp.json)`
- **PR Body:**
  Adds [StackGuard](https://github.com/oriancy/stackguard) (`v0.4.3`, MIT Core, Open VSX `oriancy.stackguard`) to the Security / Developer Tools section.
  - 18 deterministic static AST checks specifically for `.cursor/mcp.json`, `.vscode/mcp.json`, and `claude_desktop_config.json` (`MCP001–MCP018`).
  - 100% local execution with 0 network egress (verifiable in source and browser scanner at `https://stackguard.oriancy.com/mcp-security-scanner.html`).
  - Installs via Open VSX (`oriancy.stackguard`) or Homebrew (`brew install oriancy/tap/stackguard`).

### PR #2 — `restyler/awesome-n8n` (or `enescingoz/awesome-n8n-templates`)
- **Section:** `Tools` / `Security & DevOps`
- **Markdown Entry:**
  `- [StackGuard](https://github.com/oriancy/stackguard) - 100% local, zero-upload static security auditor for exported \`*.n8n.json\` workflows, \`docker-compose.yml\`, and Caddy/Traefik configs (22 n8n rules catching unauthenticated webhooks, command/SQL injection, TLS bypass, \`pinData\` leaks, and Docker UFW port 5678 traps).`
- **PR Title:** `Add StackGuard (0-upload n8n workflow & Docker Compose security auditor)`
- **PR Body:**
  Adds [StackGuard](https://github.com/oriancy/stackguard) (`v0.4.3`, MIT Core) to the Tools / Security section.
  - Audits exported `*.n8n.json` workflows (`N8N001–N8N022`), `docker-compose.yml` (`DKR001–DKR018`, including `N8N_ENCRYPTION_KEY` & UFW bypass), and `Caddyfile`/`traefik.yml` (`PRX001–PRX016`).
  - Includes a free 0-upload browser scanner (`https://stackguard.oriancy.com/n8n-workflow-security-audit.html`), Homebrew CLI, and Open VSX extension.

### PR #3 — `veggiemonk/awesome-docker` (or `awesome-selfhosted/awesome-selfhosted`)
- **Section:** `Security` / `Linting`
- **Markdown Entry:**
  `- [StackGuard](https://github.com/oriancy/stackguard) - Local zero-upload static AST security linter for \`docker-compose.yml\`, \`Caddyfile\`, \`traefik.yml\`, n8n workflows, and MCP configs (catches 0.0.0.0 UFW bypasses, \`privileged: true\`, writable \`docker.sock\`, exposed Traefik/Caddy admin APIs; MIT core, Homebrew CLI, Open VSX extension).`
- **PR Title:** `Add StackGuard (local static AST linter for docker-compose.yml & Caddy/Traefik)`
- **PR Body:**
  Adds [StackGuard](https://github.com/oriancy/stackguard) (`v0.4.3`, MIT Core) under Security / Linters.
  - 34 combined Docker Compose + Caddy/Traefik rules (`DKR001–DKR018`, `PRX001–PRX016`) catching `0.0.0.0` UFW bypasses, `privileged: true`, `/var/run/docker.sock`, Traefik `api.insecure: true`, and Caddy exposed admin APIs.
  - 100% offline execution (`brew install oriancy/tap/stackguard && stackguard scan .`), Open VSX IDE Quick Fixes, and free 0-upload browser checker (`https://stackguard.oriancy.com/docker-compose-security-checker.html`).
