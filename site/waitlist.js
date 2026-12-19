/* Oriancy Waitlist v2 — Instant Client-Side Blob Lead-Magnet Unlock + Polar Prefill (0 SMTP, strict CSP) */
(() => {
  "use strict";

  const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
  const DEFAULT_WAITLIST_ENDPOINT = "https://waitlist.oriancy.com/api/waitlist";
  const STACKGUARD_SOLO_URL = "/go/solo";
  const STACKGUARD_TEAM_URL = "/go/team";

  function isValidEmail(email) {
    return typeof email === "string" && EMAIL_RE.test(email.trim());
  }

  function resolveFormAction(form) {
    const attr = form && typeof form.getAttribute === "function" ? form.getAttribute("action") : "";
    if (typeof attr === "string" && attr.trim()) return attr.trim();
    if (form && typeof form.action === "string" && form.action.trim()) return form.action.trim();
    return DEFAULT_WAITLIST_ENDPOINT;
  }

  const PACKS = {
    stackguard: {
      title: "MCP, n8n & Docker Security Checklist (.md)",
      filename: "stackguard-mcp-security-checklist-2026.md",
      polarUrl: STACKGUARD_SOLO_URL,
      polarLabel: "Unlock StackGuard Pro Solo — $29",
      secondaryUrl: STACKGUARD_TEAM_URL,
      secondaryLabel: "StackGuard Pro Team (10 seats) — $39.20 Founding (-20%)",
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
  };

  function resolvePack(form) {
    const product = (form && form.dataset && form.dataset.product ? form.dataset.product : "stackguard").toLowerCase();
    const packKey = (form && form.dataset && form.dataset.unlockPack ? form.dataset.unlockPack : product).toLowerCase();
    const base = PACKS[packKey] || PACKS[product] || PACKS.stackguard;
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

  const CLIENT_HEADER_NAME = "X-Oriancy-Waitlist";
  const CLIENT_HEADER_VALUE = "2";

  function deriveChallengeUrl(actionUrl) {
    try {
      const u = new URL(actionUrl || "https://waitlist.oriancy.com/api/waitlist");
      u.pathname = "/api/challenge";
      u.search = "";
      return u.toString();
    } catch {
      return "https://waitlist.oriancy.com/api/challenge";
    }
  }

  function attachChallengePrefetch(form) {
    const state = { token: "", issuedAt: 0, minDwellMs: 1500, inflight: null };
    const prefetch = () => {
      if (state.token && Date.now() - state.issuedAt < 25 * 60 * 1000) return state.inflight;
      if (state.inflight) return state.inflight;
      const endpoint = deriveChallengeUrl(resolveFormAction(form));
      state.inflight = fetch(endpoint, { method: "GET", headers: { Accept: "application/json" } })
        .then((r) => (r && r.ok ? r.json() : null))
        .then((d) => {
          if (d && d.ok && typeof d.challenge === "string" && d.challenge) {
            state.token = d.challenge;
            state.issuedAt = Date.now();
            const dwell = Number(d.minDwellMs);
            state.minDwellMs = Number.isFinite(dwell) && dwell >= 0 ? dwell : 1500;
          }
        })
        .catch(() => {})
        .finally(() => { state.inflight = null; });
      return state.inflight;
    };
    if (form && typeof form.addEventListener === "function") {
      form.addEventListener("focusin", prefetch);
      form.addEventListener("pointerdown", prefetch);
    }
    return {
      prefetch,
      getToken() { return state.token; },
      consume() { state.token = ""; state.issuedAt = 0; },
      async waitDwell() {
        const ms = Math.max(0, state.minDwellMs - (Date.now() - state.issuedAt));
        if (ms > 0) await new Promise((r) => setTimeout(r, Math.min(ms, 3000)));
      },
    };
  }

  async function submitWaitlistPayload(endpoint, payload, challengeCtrl) {
    const send = async (token) => {
      const bodyObj = token ? { ...payload, challenge: token } : { ...payload };
      const res = await fetch(endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          [CLIENT_HEADER_NAME]: CLIENT_HEADER_VALUE,
        },
        body: JSON.stringify(bodyObj),
      });
      const data = await res.json().catch(() => ({}));
      return { res, data };
    };
    const prefetched = challengeCtrl ? challengeCtrl.getToken() : "";
    if (prefetched && challengeCtrl) await challengeCtrl.waitDwell();
    let result = await send(prefetched);
    if (result.res.status === 403 && result.data && typeof result.data.challenge === "string" && result.data.challenge) {
      const dwell = Number(result.data.minDwellMs);
      const waitMs = (Number.isFinite(dwell) && dwell >= 0 ? dwell : 1500) + 100;
      await new Promise((r) => setTimeout(r, Math.min(waitMs, 3000)));
      result = await send(result.data.challenge);
    }
    if (challengeCtrl) challengeCtrl.consume();
    return result;
  }

  async function submitLead(form, payload, challengeCtrl) {
    const email = payload && typeof payload.email === "string" ? payload.email.trim() : "";
    if (!isValidEmail(email)) {
      throw new Error("Invalid email address");
    }
    const endpoint = resolveFormAction(form);
    const bodyPayload = {
      email,
      product: (payload && typeof payload.product === "string" && payload.product.trim()) || "oriancy",
      source: (payload && typeof payload.source === "string" && payload.source.trim()) || "web",
      website_hp: payload && typeof payload.website_hp === "string" ? payload.website_hp : "",
    };
    if (payload && typeof payload.summary === "string" && payload.summary.trim()) {
      bodyPayload.summary = payload.summary.trim().slice(0, 240);
    }
    const { res, data } = await submitWaitlistPayload(endpoint, bodyPayload, challengeCtrl);
    if (!res || !res.ok || !data || !data.ok) {
      const err = new Error((data && data.error) || `HTTP ${res ? res.status : "network"}`);
      err.status = res ? res.status : 0;
      throw err;
    }
    return { res, data };
  }

  function bindWaitlistForm(form) {
    if (!form || form.dataset.waitlistBound === "1") return;
    form.dataset.waitlistBound = "1";
    const challengeCtrl = attachChallengePrefetch(form);

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const emailInput = form.querySelector('input[name="email"]');
      const hpInput = form.querySelector('input[name="website_hp"]');
      const statusEl = form.querySelector("[data-waitlist-status]");
      const submitBtn = form.querySelector('button[type="submit"]');
      const email = emailInput ? emailInput.value.trim() : "";

      if (!isValidEmail(email)) {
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
        const { res, data } = await submitWaitlistPayload(
          form.action || "https://waitlist.oriancy.com/api/waitlist",
          bodyPayload,
          challengeCtrl,
        );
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
    isValidEmail,
    resolvePack,
    buildPolarPrefillUrl,
    buildChecklistPayload,
    triggerBlobDownload,
    renderUnlockCard,
    attachChallengePrefetch,
    submitWaitlistPayload,
    submitLead,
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
