/* Oriancy Waitlist v2 — Instant Client-Side Blob Lead-Magnet Unlock + Polar Prefill (0 SMTP, strict CSP) */
(() => {
  "use strict";

  const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
  const QUARTET_SOLO_URL = "/go/quartet";
  const QUARTET_TEAM_URL = "/go/quartet-team";

  const PACKS = {
    stackguard: {
      title: "MCP, n8n & Docker Security Checklist (.md)",
      filename: "stackguard-mcp-security-checklist-2026.md",
      polarUrl: "/go/solo",
      polarLabel: "Unlock StackGuard Pro Solo — $29",
      secondaryUrl: QUARTET_SOLO_URL,
      secondaryLabel: "All 4 DevSecOps Tools (Quartet Solo) — $111.20 Founding (-20%)",
      buildMarkdown: () => [
        "# StackGuard 2026 — MCP, n8n, Docker & Reverse-Proxy Hardening Checklist",
        "",
        "> Generated locally in your browser (0 bytes uploaded) · https://stackguard.oriancy.com/",
        "",
        "## 1. Model Context Protocol (`mcp.json` / Cursor / Claude Desktop)",
        "- [ ] Remove hardcoded API keys, PATs, and database URLs from `env` blocks; inject via secret manager or runtime env.",
        "- [ ] Pin `npx` / `uvx` package versions (`@scope/pkg@1.2.3`) instead of floating `@latest` tags.",
        "- [ ] Restrict filesystem and shell MCP servers to explicit read-only workspace paths; disable unrestricted `bash` tools in prod.",
        "- [ ] Reject plaintext `http://` remote SSE/Streamable-HTTP endpoints outside `127.0.0.1`.",
        "",
        "## 2. n8n Self-Hosted Workflows (`*.n8n.json`)",
        "- [ ] Enforce authentication (`headerAuth`, HMAC signature, or Basic/JWT) on every public Webhook trigger.",
        "- [ ] Eliminate hardcoded Bearer tokens and DB passwords inside HTTP Request / Code nodes; use n8n Credentials store.",
        "- [ ] Validate webhook input before passing into SQL queries, shell nodes, or dynamic `Function` / `Code` expressions.",
        "- [ ] Enable execution pruning (`EXECUTIONS_DATA_PRUNE=true`) and bind Postgres/Redis exclusively to private Docker networks.",
        "",
        "## 3. Docker Compose (`docker-compose.yml`)",
        "- [ ] Bind admin/database ports to `127.0.0.1:PORT:PORT` instead of `0.0.0.0` (avoid bypassing UFW via iptables).",
        "- [ ] Set `read_only: true`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, and a non-root `user:`.",
        "- [ ] Remove `privileged: true`, `network_mode: host`, and `/var/run/docker.sock` mounts unless strictly isolated.",
        "- [ ] Pin base images by digest (`@sha256:...`) and configure deterministic `healthcheck` directives.",
        "",
        "## 4. Caddyfile & Traefik Reverse Proxies",
        "- [ ] Never bind Caddy admin (`:2019`) or Traefik dashboard (`--api.insecure=true`) on `0.0.0.0`.",
        "- [ ] Enforce automatic HTTPS, HSTS (`max-age=31536000; includeSubDomains`), `X-Content-Type-Options: nosniff`, and `X-Frame-Options: DENY`.",
        "",
        "## 5. Offline CLI & CI Gate Quickstart",
        "```bash",
        "brew install oriancy/tap/stackguard && stackguard scan . --fail-on error",
        "# Pro exports: SARIF 2.1.0 + SOC 2 / ISO 27001 / DORA Markdown + SHA-256 manifest",
        "stackguard-cli . --sarif-out stackguard.sarif --markdown-out stackguard-compliance.md --fail-on error",
        "```",
        "",
        "Full 74-rule catalog: https://stackguard.oriancy.com/rules.html",
      ].join("\n"),
    },
    runnerproof: {
      title: "GitHub Actions Supply-Chain Hardening Checklist (.md)",
      filename: "runnerproof-gha-hardening-checklist-2026.md",
      polarUrl: "/go/runnerproof",
      polarLabel: "Unlock RunnerProof Pro Solo — $49",
      secondaryUrl: QUARTET_SOLO_URL,
      secondaryLabel: "All 4 DevSecOps Tools (Quartet Solo) — $111.20 Founding (-20%)",
      buildMarkdown: () => [
        "# RunnerProof 2026 — GitHub Actions Supply-Chain & EU CRA Hardening Checklist",
        "",
        "> Generated locally in your browser (0 bytes uploaded) · https://runnerproof.oriancy.com/",
        "",
        "## 1. Commit SHA Pinning & Supply-Chain IOC Defense (GHA001–GHA006)",
        "- [ ] Pin every third-party `uses:` action to an immutable 40-character commit SHA (`@<sha> # vX.Y.Z`), never `@main` or mutable tags.",
        "- [ ] Retro-scan workflow history for compromised 2025–2026 IOCs (`tj-actions/changed-files` CVE-2025-30066, `reviewdog/action-setup`, GhostAction, Shai-Hulud).",
        "- [ ] Pin `npx`, `pip install`, and `curl | sh` tool versions inside `run:` blocks and verify SHA-256 checksums.",
        "",
        "## 2. Least-Privilege Tokens & Checkout Isolation (GHA007–GHA014)",
        "- [ ] Declare top-level `permissions: { contents: read }` on every workflow; elevate only per job (`security-events: write`, `id-token: write`).",
        "- [ ] Pass `persist-credentials: false` on `actions/checkout` unless the job explicitly pushes commits.",
        "- [ ] Set `timeout-minutes` on every job and add `concurrency:` groups with `cancel-in-progress: true` for PR workflows.",
        "",
        "## 3. Pwn Request & Script Injection Prevention (GHA015–GHA024)",
        "- [ ] Never checkout untrusted PR head (`github.event.pull_request.head.sha`) inside `pull_request_target` or `workflow_run`.",
        "- [ ] Never interpolate `${{ github.event.issue.title }}`, `pull_request.body`, or `head_ref` directly inside `run:` shells — bind via `env:` first.",
        "- [ ] Avoid `secrets: inherit` on reusable workflows; pass only explicitly scoped secrets.",
        "- [ ] Require protected `environment:` gates with reviewers on production deploy jobs and cap `upload-artifact` retention (`<= 30` days).",
        "",
        "## 4. SOC 2 CC8.1 / SLSA / EU CRA Art. 14 Audit Trail",
        "```bash",
        "npx @oriancy/runnerproof audit .github/workflows --fail-on error",
        "# Pro CLI: auto-pin all workflows to verified 40-char SHAs + export SARIF 2.1.0 & SHA-256 dossier",
        "runnerproof audit .github/workflows --fix --sarif runnerproof.sarif --dossier auditor-dossier.md",
        "```",
        "",
        "Full 32-rule catalog (`GHA001–GHA032`): https://runnerproof.oriancy.com/rules.html",
      ].join("\n"),
    },
    leastproof: {
      title: "AWS IAM & Terraform Zero-Trust Checklist (.md)",
      filename: "leastproof-iam-zero-trust-checklist-2026.md",
      polarUrl: "/go/leastproof",
      polarLabel: "Unlock LeastProof Pro Solo — $49",
      secondaryUrl: QUARTET_SOLO_URL,
      secondaryLabel: "All 4 DevSecOps Tools (Quartet Solo) — $111.20 Founding (-20%)",
      buildMarkdown: () => [
        "# LeastProof 2026 — AWS IAM & Terraform Zero-Trust Hardening Checklist",
        "",
        "> Generated locally in your browser (0 bytes uploaded) · https://leastproof.oriancy.com/",
        "",
        "## 1. AWS IAM Privilege Escalation & Wildcards (IAM001–IAM018)",
        "- [ ] Eliminate `Action: \"*\"` and `Resource: \"*\"` statements; scope actions to exact service verbs and ARNs.",
        "- [ ] Restrict `iam:PassRole` with explicit role ARNs and `iam:PassedToService` conditions to block Lambda/EC2/ECS escalation.",
        "- [ ] Block self-escalation verbs (`iam:AttachRolePolicy`, `iam:PutRolePolicy`, `iam:CreatePolicyVersion`, `sts:AssumeRole` wildcard).",
        "- [ ] Require `sts:ExternalId` or `aws:PrincipalOrgID` on every cross-account trust policy; disallow `Principal: \"*\"`.",
        "- [ ] Enforce `aws:SecureTransport: true` on S3/SQS/SNS resource policies and `aws:MultiFactorAuthPresent` on sensitive admin roles.",
        "",
        "## 2. Terraform Cloud Infrastructure Hardening (TF001–TF018)",
        "- [ ] Attach `aws_s3_bucket_public_access_block` (all 4 flags `true`) and KMS/SSE-S3 encryption on every S3 bucket.",
        "- [ ] Remove `0.0.0.0/0` and `::/0` ingress rules on SSH (`22`), RDP (`3389`), and database/cache ports (`5432`, `3306`, `6379`, `27017`).",
        "- [ ] Enforce EC2 IMDSv2 (`http_tokens = \"required\"`, `http_put_response_hop_limit = 1`) on all instances and launch templates.",
        "- [ ] Enable `storage_encrypted = true`, `publicly_accessible = false`, and `deletion_protection = true` on RDS clusters.",
        "- [ ] Enable KMS key rotation (`enable_key_rotation = true`) and CloudTrail multi-region log file validation.",
        "",
        "## 3. CIS AWS v5.0 / SOC 2 CC6.1 / ISO 27001 Local Audit",
        "```bash",
        "npx @oriancy/leastproof audit ./infra --fail-on high",
        "# Pro CLI: SARIF 2.1.0 + SOC 2 CC6.1 / CIS AWS v5.0 dossier + MANIFEST.sha256",
        "leastproof audit ./infra --format sarif --out leastproof.sarif --dossier dossier.md",
        "```",
        "",
        "Full 36-rule catalog: https://leastproof.oriancy.com/rules.html",
      ].join("\n"),
    },
    complyproof: {
      title: "EU AI Act & DORA / NIS2 Readiness Checklist (.md)",
      filename: "complyproof-dora-nis2-readiness-checklist-2026.md",
      polarUrl: "/go/complyproof",
      polarLabel: "Unlock ComplyProof Pro Solo — $59",
      secondaryUrl: QUARTET_SOLO_URL,
      secondaryLabel: "All 4 DevSecOps Tools (Quartet Solo) — $111.20 Founding (-20%)",
      buildMarkdown: () => [
        "# ComplyProof 2026 — EU AI Act (Omnibus 2026/1744), DORA & NIS2 Readiness Checklist",
        "",
        "> Generated locally in your browser (0 bytes uploaded) · https://complyproof.oriancy.com/",
        "",
        "## 1. CycloneDX 1.5 AI-BOM Inventory (Zero Blind Spots)",
        "- [ ] Inventory every LLM SDK (`openai`, `@anthropic-ai/sdk`, `@google/genai`, `langchain`, `llamaindex`), vector DB, and embedding endpoint across repos.",
        "- [ ] Document model versions, hosting regions (EU vs US cross-border transfer), and sub-processors for every AI dependency.",
        "- [ ] Record explicit documented negatives for non-AI packages so auditors can verify scope completeness.",
        "",
        "## 2. EU AI Act Reg. (EU) 2026/1744 Obligations",
        "- [ ] **Article 5 (In force)**: Confirm zero prohibited practices (subliminal manipulation, social scoring, untargeted facial scraping, workplace emotion inference).",
        "- [ ] **Article 50 (Active 2026)**: Publish machine-readable & user-facing transparency notices for chatbots and synthetic text/image/audio outputs.",
        "- [ ] **Annex III / Annex IV (Deferred to Dec 2027 by Omnibus 2026/1744)**: Prepare technical documentation, human-oversight logs, and post-market monitoring early.",
        "",
        "## 3. DORA (EU Financial Entities) & NIS2 Supply-Chain Evidence",
        "- [ ] Maintain an up-to-date DORA ICT Third-Party Register mapping every AI vendor to criticality tier, data residency, and documented exit plan.",
        "- [ ] Generate timestamped, SHA-256 sealed evidence packs on every release (`MANIFEST.sha256`) rather than ad-hoc spreadsheets.",
        "",
        "## 4. Local Offline Audit Command",
        "```bash",
        "npx @oriancy/complyproof scan . --fail-on critical",
        "# Pro CLI: 8-file Auditor Pack (CycloneDX 1.5 AI-BOM + Annex IV + DORA Register + MANIFEST.sha256)",
        "complyproof export . --out ./audit-pack",
        "```",
        "",
        "Full detector & control catalog: https://complyproof.oriancy.com/rules.html",
      ].join("\n"),
    },
    oriancy: {
      title: "Oriancy DevSecOps & Local Compliance Starter Checklist (.md)",
      filename: "oriancy-devsecops-starter-checklist-2026.md",
      polarUrl: QUARTET_SOLO_URL,
      polarLabel: "Unlock DevSecOps Quartet Solo — $139",
      secondaryUrl: QUARTET_TEAM_URL,
      secondaryLabel: "Quartet Team (10 seats) — $249",
      buildMarkdown: () => [
        "# Oriancy 2026 — Local DevSecOps & Compliance Starter Checklist",
        "",
        "> Generated locally in your browser (0 bytes uploaded) · https://oriancy.com/",
        "",
        "## Pillar 1 — GitHub Actions Supply-Chain (RunnerProof)",
        "- [ ] Pin all third-party actions to 40-char commit SHAs (`GHA001`) and enforce `permissions: { contents: read }`.",
        "- [ ] Eliminate `pull_request_target` untrusted checkouts and `${{ github.event.* }}` shell interpolation.",
        "- [ ] Run `https://runnerproof.oriancy.com/` locally before merging workflow edits.",
        "",
        "## Pillar 2 — AWS IAM & Terraform Least Privilege (LeastProof)",
        "- [ ] Remove `Action: \"*\"` / `Resource: \"*\"`, unscoped `iam:PassRole`, and `0.0.0.0/0` DB/SSH security group rules.",
        "- [ ] Enforce S3 public-access blocks, EC2 IMDSv2 (`http_tokens = \"required\"`), and RDS storage encryption.",
        "- [ ] Run `https://leastproof.oriancy.com/` against IAM policies and `.tf` modules.",
        "",
        "## Pillar 3 — EU AI Act & DORA AI-BOM (ComplyProof)",
        "- [ ] Maintain a CycloneDX 1.5 AI-BOM of all LLM SDKs, model vendors, and cross-border data transfers.",
        "- [ ] Publish Article 50 transparency notices and maintain a DORA ICT Third-Party Register with exit plans.",
        "- [ ] Run `https://complyproof.oriancy.com/` on `package.json`, `requirements.txt`, and `pyproject.toml`.",
        "",
        "## Pillar 4 — MCP, n8n, Docker & Reverse Proxies (StackGuard)",
        "- [ ] Strip hardcoded secrets from `mcp.json`, authenticate n8n webhooks, bind Docker admin ports to `127.0.0.1`.",
        "- [ ] Lock Caddy `:2019` and Traefik dashboards off `0.0.0.0`.",
        "- [ ] Run `https://stackguard.oriancy.com/` or install the VS Code / Open VSX extension.",
        "",
        "## All-in-One Offline Licensing (0 Subscription, 0 Egress)",
        "- **DevSecOps Quartet Solo ($139 one-time)**: RunnerProof + LeastProof + ComplyProof + StackGuard (save $47).",
        "- **DevSecOps Quartet Team ($249 one-time)**: Up to 10 seats, expense-ready MoR VAT invoice, 14-day refund via Polar.sh.",
        "- Trust Center: https://oriancy.com/security.html",
      ].join("\n"),
    },
  };

  function resolvePack(form) {
    const product = (form && form.dataset && form.dataset.product ? form.dataset.product : "oriancy").toLowerCase();
    const packKey = (form && form.dataset && form.dataset.unlockPack ? form.dataset.unlockPack : product).toLowerCase();
    const base = PACKS[packKey] || PACKS[product] || PACKS.oriancy;
    return {
      product,
      packKey,
      source: (form && form.dataset && form.dataset.source) || `${product}-web`,
      title: (form && form.dataset && form.dataset.unlockTitle) || base.title,
      filename: (form && form.dataset && form.dataset.unlockFilename) || base.filename,
      polarUrl: (form && form.dataset && form.dataset.polarUrl) || base.polarUrl,
      polarLabel: (form && form.dataset && form.dataset.polarLabel) || base.polarLabel,
      secondaryUrl:
        (form && form.dataset && (form.dataset.polarSecondaryUrl || form.dataset.secondaryUrl)) || base.secondaryUrl,
      secondaryLabel:
        (form && form.dataset && (form.dataset.polarSecondaryLabel || form.dataset.secondaryLabel)) ||
        base.secondaryLabel,
      buildMarkdown: base.buildMarkdown,
    };
  }

  function buildPolarPrefillUrl(baseUrl, email, product, source) {
    const origin =
      typeof window !== "undefined" && window.location && window.location.origin
        ? window.location.origin
        : "https://oriancy.com";
    const u = new URL(baseUrl, origin);
    if (email) {
      u.searchParams.set("customer_email", email);
    }
    u.searchParams.set("utm_source", "waitlist_unlock");
    u.searchParams.set("utm_medium", product || "oriancy");
    u.searchParams.set("utm_campaign", source || "web");
    if (u.pathname.startsWith("/go/")) {
      return `${u.pathname}${u.search}${u.hash}`;
    }
    return u.toString();
  }

  function buildChecklistPayload(pack, email) {
    const providers = typeof window !== "undefined" && window.OriancyUnlockProviders ? window.OriancyUnlockProviders : null;
    const provider = providers && (providers[pack.packKey] || providers[pack.product]);
    if (typeof provider === "function") {
      try {
        const custom = provider({ email, product: pack.product, source: pack.source, defaultPack: pack });
        if (typeof custom === "string" && custom.trim()) {
          return { filename: pack.filename, content: custom, mimeType: "text/markdown;charset=utf-8" };
        }
        if (custom && typeof custom.content === "string" && custom.content.trim()) {
          return {
            filename: custom.filename || pack.filename,
            content: custom.content,
            mimeType: custom.mimeType || "text/markdown;charset=utf-8",
          };
        }
      } catch {
        // Fallback to built-in checklist below
      }
    }
    const baseMd = pack.buildMarkdown();
    const footer = `\n\n---\nPrepared locally for: ${email}\nDate: ${new Date().toISOString().slice(0, 10)}\n`;
    return {
      filename: pack.filename,
      content: baseMd + footer,
      mimeType: "text/markdown;charset=utf-8",
    };
  }

  function triggerBlobDownload(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType || "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    if (typeof URL.revokeObjectURL === "function") {
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }
    return { filename, size: blob.size, url };
  }

  function renderUnlockCard(form, statusEl, capturedEmail, serverStatus) {
    const pack = resolvePack(form);
    const parent = statusEl ? statusEl.parentNode : form;
    if (!parent) return null;

    const existing = form.querySelector("[data-waitlist-unlock-card]");
    if (existing) existing.remove();

    const card = document.createElement("div");
    card.className = "wl-unlock-card";
    card.setAttribute("data-waitlist-unlock-card", "true");
    card.setAttribute("role", "region");
    card.setAttribute("aria-label", "Unlocked checklist and checkout");

    const head = document.createElement("div");
    head.className = "wl-unlock-head";
    const badge = document.createElement("span");
    badge.className = "wl-unlock-badge";
    badge.textContent = serverStatus === "already_subscribed" ? "Unlocked · Returning" : "Unlocked";
    const who = document.createElement("span");
    who.className = "wl-unlock-who";
    who.textContent = `Ready for ${capturedEmail}`;
    head.appendChild(badge);
    head.appendChild(who);
    card.appendChild(head);

    const actions = document.createElement("div");
    actions.className = "wl-unlock-actions";

    if (form.dataset && form.dataset.pdfExport === "1") {
      const printBtn = document.createElement("button");
      printBtn.type = "button";
      printBtn.className = "wl-unlock-btn wl-unlock-print";
      printBtn.setAttribute("data-testid", "waitlist-pdf-print");
      printBtn.textContent = form.dataset.pdfLabel || "Print / Save Audit PDF";
      printBtn.addEventListener("click", () => {
        if (typeof window !== "undefined" && typeof window.print === "function") {
          window.print();
        }
      });
      actions.appendChild(printBtn);
    }

    const dlBtn = document.createElement("button");
    dlBtn.type = "button";
    dlBtn.className = "wl-unlock-btn wl-unlock-download";
    dlBtn.setAttribute("data-testid", "waitlist-blob-download");
    dlBtn.textContent = `Download ${pack.title}`;
    const dlNote = document.createElement("p");
    dlNote.className = "wl-unlock-meta";

    dlBtn.addEventListener("click", () => {
      const payload = buildChecklistPayload(pack, capturedEmail);
      triggerBlobDownload(payload.filename, payload.content, payload.mimeType);
      dlNote.textContent = `Downloaded ${payload.filename} locally (client-side Blob · 0 server requests).`;
    });
    actions.appendChild(dlBtn);

    if (pack.polarUrl) {
      const polarA = document.createElement("a");
      polarA.className = "wl-unlock-btn wl-unlock-polar";
      polarA.setAttribute("data-testid", "waitlist-polar-prefill");
      polarA.href = buildPolarPrefillUrl(pack.polarUrl, capturedEmail, pack.product, pack.source);
      polarA.rel = "noopener";
      polarA.textContent = pack.polarLabel;
      actions.appendChild(polarA);
    }

    if (pack.secondaryUrl && pack.secondaryLabel) {
      const secA = document.createElement("a");
      secA.className = "wl-unlock-link";
      secA.href = buildPolarPrefillUrl(pack.secondaryUrl, capturedEmail, pack.product, pack.source);
      secA.rel = "noopener";
      secA.textContent = pack.secondaryLabel;
      actions.appendChild(secA);
    }

    card.appendChild(actions);

    dlNote.textContent = "Instant local Blob download · Polar.sh checkout prefilled with your email · 14-day money-back guarantee (0 subscription).";
    card.appendChild(dlNote);

    if (statusEl && statusEl.parentNode) {
      statusEl.parentNode.insertBefore(card, statusEl.nextSibling);
    } else {
      form.appendChild(card);
    }
    return card;
  }

  function bindWaitlistForm(form) {
    if (!form || form.dataset.waitlistBound === "1") return;
    form.dataset.waitlistBound = "1";

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const emailInput = form.querySelector('input[name="email"]');
      const hpInput = form.querySelector('input[name="website_hp"]');
      const statusEl = form.querySelector("[data-waitlist-status]");
      const submitBtn = form.querySelector('button[type="submit"]');
      const email = emailInput ? emailInput.value.trim() : "";

      if (!email || !EMAIL_RE.test(email)) {
        if (statusEl) {
          statusEl.dataset.state = "err";
          statusEl.textContent = "Enter a valid email address.";
        }
        if (emailInput && typeof emailInput.focus === "function") emailInput.focus();
        return;
      }

      const capturedEmail = email;
      const product = form.dataset.product || "oriancy";
      const source = form.dataset.source || "web";

      if (submitBtn) submitBtn.disabled = true;
      if (statusEl) {
        statusEl.dataset.state = "pending";
        statusEl.textContent = "Unlocking your checklist…";
      }

      try {
        const bodyPayload = {
          email: capturedEmail,
          product,
          source,
          website_hp: hpInput ? hpInput.value : "",
        };
        if (typeof window !== "undefined" && typeof window.OriancyWaitlistSummary === "function") {
          const summary = window.OriancyWaitlistSummary(product, source, form);
          if (typeof summary === "string" && summary.trim()) {
            bodyPayload.summary = summary.trim().slice(0, 240);
          }
        }
        const res = await fetch(form.action || "https://waitlist.oriancy.com/api/waitlist", {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify(bodyPayload),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok || !data.ok) {
          throw new Error(data.error || `HTTP ${res.status}`);
        }
        if (statusEl) {
          statusEl.dataset.state = "ok";
          const isPdf = form.dataset && form.dataset.pdfExport === "1";
          statusEl.textContent =
            data.status === "already_subscribed"
              ? form.dataset.alreadyMsg ||
                (isPdf
                  ? "Already subscribed — Audit PDF export & hardening checklist are unlocked below."
                  : "Already subscribed — your checklist and prefilled checkout are ready below.")
              : form.dataset.successMsg ||
                (isPdf
                  ? "Audit PDF export unlocked — click \"Print / Save Audit PDF\" below (0 files uploaded)."
                  : "Confirmed — your checklist and prefilled checkout are unlocked below.");
        }
        if (emailInput) emailInput.value = "";

        renderUnlockCard(form, statusEl, capturedEmail, data.status || "subscribed");

        if (
          form.dataset &&
          form.dataset.pdfExport === "1" &&
          typeof window !== "undefined" &&
          typeof window.print === "function" &&
          !(typeof navigator !== "undefined" && navigator.webdriver)
        ) {
          setTimeout(() => window.print(), 180);
        }

        if (typeof window !== "undefined" && typeof window.dispatchEvent === "function" && typeof CustomEvent === "function") {
          window.dispatchEvent(
            new CustomEvent("oriancy:waitlist:unlocked", {
              detail: { product, email: capturedEmail, source, status: data.status || "subscribed" },
            }),
          );
        }
      } catch {
        if (statusEl) {
          statusEl.dataset.state = "err";
          statusEl.textContent = "Could not submit right now. Please retry or email support@oriancy.com.";
        }
      } finally {
        if (submitBtn) submitBtn.disabled = false;
      }
    });
  }

  function initWaitlistForms(root) {
    const scope = root || (typeof document !== "undefined" ? document : null);
    if (!scope || typeof scope.querySelectorAll !== "function") return;
    const forms = scope.querySelectorAll("form[data-waitlist-form]");
    for (const form of forms) {
      bindWaitlistForm(form);
    }
  }

  const api = {
    VERSION: "2.0.0",
    PACKS,
    resolvePack,
    buildPolarPrefillUrl,
    buildChecklistPayload,
    triggerBlobDownload,
    renderUnlockCard,
    bindWaitlistForm,
    initWaitlistForms,
  };

  if (typeof globalThis !== "undefined") {
    globalThis.OriancyWaitlist = api;
  }
  if (typeof document !== "undefined") {
    initWaitlistForms(document);
  }
})();
