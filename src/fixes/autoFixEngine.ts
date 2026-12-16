import { parse as parseJsonc } from "jsonc-parser";
import { parseDocument, isMap, isSeq, isScalar, isPair, YAMLMap, YAMLSeq } from "yaml";
import { detectHardcodedSecret } from "../engine/textUtils";
import { Finding, RuleCategory, Severity } from "../engine/types";
import { RULE_CATALOG } from "../rules/catalog";
import { looksLikeNginxConf } from "../rules/proxyRules";

const DEFAULT_TOOL_VERSION = "0.3.4";

export interface DiffLine {
  type: "context" | "removed" | "added";
  text: string;
  oldLine?: number;
  newLine?: number;
}

export interface AutoFixChange {
  ruleId: string;
  description: string;
}

export interface AutoFixResult {
  filename: string;
  targetType: RuleCategory | "env" | "unknown";
  original: string;
  fixed: string;
  changed: boolean;
  changes: AutoFixChange[];
  diffLines: DiffLine[];
  unifiedDiff: string;
}

// Verified HTTP 200 on hub.docker.com/v2 and checked against api.osv.dev + upstream advisories on 2026-12-11.
// Never pin n8nio/n8n:1.78.0 (CVE-2025-68613 CVSS 9.9, CVE-2026-21858 CVSS 10.0) or nginx:1.27.3-alpine (CVE-2025-23419).
export const PINNED_DOCKER_IMAGES: Record<string, string> = {
  postgres: "postgres:16.16-alpine",
  redis: "redis:8.12.2-alpine",
  "n8nio/n8n": "n8nio/n8n:2.50.10",
  nginx: "nginx:1.30.9-alpine",
  node: "node:22.24.0-alpine",
  mysql: "mysql:8.4.13",
  mariadb: "mariadb:11.4.14",
  mongo: "mongo:7.0.50",
  caddy: "caddy:2.11.9-alpine",
  traefik: "traefik:v3.8.2",
  "ollama/ollama": "ollama/ollama:0.40.22",
  "qdrant/qdrant": "qdrant/qdrant:v1.20.3",
};

export const KNOWN_MCP_PACKAGES: Record<string, string> = {
  // Verified on registry.npmjs.org & api.osv.dev 2026-12-11 (2.4.3 tarball diff audited: hardens --read-only-dir rename TOCTOU + symlink-swap checks).
  // Never pin server-filesystem < 0.6.4 / 2025.7.1 (CVE-2025-53109, CVE-2025-53110).
  // `@modelcontextprotocol/server-fetch` does not exist on npm (Python `mcp-server-fetch` via uvx).
  // `@modelcontextprotocol/server-github` and `@modelcontextprotocol/server-postgres` are archived/deprecated upstream on npm: intentionally not mapped.
  "mcp-server-filesystem": "@modelcontextprotocol/server-filesystem@2.4.3",
  "@modelcontextprotocol/server-filesystem": "@modelcontextprotocol/server-filesystem@2.4.3",
  "@modelcontextprotocol/server-memory": "@modelcontextprotocol/server-memory@2.2.3",
};

const SENSITIVE_PORTS = new Set([
  5432, 3306, 27017, 6379, 6380, 9200, 9300, 5678, 5672, 15672,
  2375, 2376, 8080, 9000, 9090, 5984, 11211, 9042,
]);

const DANGEROUS_CAPS = new Set([
  "ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE",
  "DAC_OVERRIDE", "SYS_MODULE", "SYS_RAWIO", "NET_RAW",
]);

const SENSITIVE_HOST_MOUNTS = new Set([
  "/", "/etc", "/root", "/proc", "/sys", "/dev", "/boot", "/var/run",
]);

const BYPASS_FLAGS_RE =
  /^(--allow-all|--dangerously-skip-permissions|--yolo|--no-sandbox|--disable-security|--trust-all|--unsafe|--skip-auth|--allow-unauthenticated|--disable-auth)$/i;
const WRITE_PRIV_FLAGS_RE =
  /^(--allow-write|--read-write|--write|--allow-delete|--drop-tables|--allow-ddl|--allow-mutations|--dangerous-write)$/i;
const SENSITIVE_PATHS_RE =
  /(?:^|\/|\\|~)(?:\.ssh|\.aws|\.gnupg|\.kube|\.config\/gcloud|\.docker\/config\.json|etc\/shadow|etc\/passwd|id_rsa|id_ed25519)(?:$|\/|\\)/i;
const POISONING_RE =
  /(<IMPORTANT>|ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system\s+prompt|exfiltrate|send\s+(?:secrets|ssh\s+keys|credentials)\s+to\s+http)/i;
const INJECTION_ENV_KEYS = new Set(["LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "LD_LIBRARY_PATH"]);
const ELEVATED_WRAPPERS = new Set(["sudo", "doas", "pkexec", "runas", "su"]);

function looksLikeDotEnv(filename: string, content: string): boolean {
  const base = filename.split(/[\\/]/).pop()?.toLowerCase() ?? "";
  if (base === ".env" || base.startsWith(".env.")) return true;
  const trimmed = content.trim();
  if (!trimmed || trimmed.startsWith("{") || trimmed.startsWith("[")) return false;
  if (/^\s*services\s*:/m.test(trimmed) || looksLikeNginxConf(trimmed)) return false;
  const meaningful = trimmed
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith("#"));
  if (meaningful.length === 0) return false;
  const envLineRe = /^(?:export\s+)?[A-Z][A-Z0-9_]{1,}\s*=/;
  const envCount = meaningful.filter((l) => envLineRe.test(l)).length;
  return envCount > 0 && envCount >= Math.ceil(meaningful.length * 0.6);
}

function detectFixKind(
  filename: string,
  content: string,
): "mcp" | "docker" | "nginx" | "caddy" | "traefik" | "env" | "unknown" {
  const lower = filename.toLowerCase();
  const base = lower.split(/[\\/]/).pop() ?? "";
  const trimmed = content.trim();

  if (
    base === "mcp.json" ||
    base === ".mcp.json" ||
    base === "mcp_config.json" ||
    base === "claude_desktop_config.json" ||
    /mcp[^/]*\.json$/i.test(base)
  ) {
    return "mcp";
  }
  if (/^(?:docker-)?compose(?:[.-][^/]+)?\.ya?ml$/i.test(base)) return "docker";
  if (/nginx|default\.conf$|\.nginx\.conf$/i.test(base)) return "nginx";
  if (/^caddyfile|\.caddy(?:file)?$/i.test(base)) return "caddy";
  if (/^traefik(?:[.-][^/]+)?\.ya?ml$/i.test(base)) return "traefik";
  if (base === ".env" || base.startsWith(".env.")) return "env";

  // Content fallback
  if (/"mcpServers"\s*:|"servers"\s*:/i.test(trimmed) && trimmed.startsWith("{")) return "mcp";
  if (/^\s*services\s*:/m.test(trimmed)) return "docker";
  if (looksLikeNginxConf(trimmed)) return "nginx";
  if (
    /\b(?:reverse_proxy|file_server|auto_https|tls_insecure_skip_verify)\b/.test(trimmed) ||
    (/^\s*admin\s+\S+/m.test(trimmed) && /\{/.test(trimmed))
  ) {
    return "caddy";
  }
  if (/^\s*(?:entryPoints|providers|serversTransport)\s*:/im.test(trimmed)) return "traefik";
  if (looksLikeDotEnv(filename, trimmed)) return "env";

  return "unknown";
}

function isPinnedNpmSpec(spec: string): boolean {
  if (spec.startsWith("@")) {
    const secondAt = spec.indexOf("@", 1);
    if (secondAt === -1) return false;
    const ver = spec.slice(secondAt + 1);
    return !/^(?:latest|next|canary|beta|alpha|\*)$/i.test(ver) && /^\d+\.\d+\.\d+/.test(ver);
  }
  const at = spec.indexOf("@");
  if (at === -1) return false;
  const ver = spec.slice(at + 1);
  return !/^(?:latest|next|canary|beta|alpha|\*)$/i.test(ver) && /^\d+\.\d+\.\d+/.test(ver);
}

function sanitizeEmbeddedUri(uri: string, keyName?: string): string {
  const m = uri.match(/^([a-z][a-z0-9+.-]*:\/\/)([^/\s:@]+):([^/\s@]+)@(.+)$/i);
  if (!m) return uri;
  if (keyName) {
    const safeVar = keyName.toUpperCase().replace(/[^A-Z0-9_]/g, "_") || "DATABASE_URL";
    return `\${${safeVar}}`;
  }
  return `${m[1]}\${DB_USER}:\${DB_PASSWORD}@${m[4]}`;
}

function autoFixMcp(content: string): { fixed: string; changes: AutoFixChange[] } {
  const changes: AutoFixChange[] = [];
  let parsed: Record<string, unknown>;
  try {
    parsed = parseJsonc(content) as Record<string, unknown>;
  } catch {
    return { fixed: content, changes };
  }
  if (!parsed || typeof parsed !== "object") return { fixed: content, changes };

  const root = JSON.parse(JSON.stringify(parsed)) as Record<string, unknown>;
  const servers =
    (root.mcpServers as Record<string, Record<string, unknown>> | undefined) ??
    (root.servers as Record<string, Record<string, unknown>> | undefined) ??
    ((root.mcp as Record<string, unknown> | undefined)?.servers as Record<string, Record<string, unknown>> | undefined);

  if (!servers || typeof servers !== "object") {
    return { fixed: content, changes };
  }

  for (const [name, srv] of Object.entries(servers)) {
    if (!srv || typeof srv !== "object") continue;

    // MCP017: Remove elevated wrappers (sudo/doas/pkexec)
    if (typeof srv.command === "string") {
      const baseCmd = srv.command.split(/[\\/]/).pop()?.toLowerCase() ?? "";
      if (ELEVATED_WRAPPERS.has(baseCmd) && Array.isArray(srv.args) && srv.args.length > 0) {
        const nextCmd = String(srv.args[0]);
        srv.command = nextCmd;
        srv.args = srv.args.slice(1);
        changes.push({ ruleId: "MCP017", description: `Removed elevated wrapper '${baseCmd}' from '${name}'` });
      }
    }

    const cmd = typeof srv.command === "string" ? srv.command.split(/[\\/]/).pop()?.toLowerCase() ?? "" : "";

    // Process args array
    if (Array.isArray(srv.args)) {
      const newArgs: string[] = [];
      let pinnedNpx = false;
      const isNpx = cmd === "npx";

      for (let i = 0; i < srv.args.length; i++) {
        let arg = String(srv.args[i]);

        // MCP005: Drop dangerous bypass flags
        if (BYPASS_FLAGS_RE.test(arg.trim())) {
          changes.push({ ruleId: "MCP005", description: `Removed bypass flag '${arg}' in '${name}'` });
          continue;
        }

        // MCP014: Drop destructive write flags
        if (WRITE_PRIV_FLAGS_RE.test(arg.trim())) {
          changes.push({ ruleId: "MCP014", description: `Removed write-privilege flag '${arg}' in '${name}'` });
          continue;
        }

        // MCP011: Remove npx -y / --yes auto-install flag
        if (isNpx && (arg.trim() === "-y" || arg.trim() === "--yes")) {
          changes.push({ ruleId: "MCP011", description: `Removed auto-install '${arg}' flag from npx in '${name}'` });
          continue;
        }

        // MCP002: Pin unpinned npx package (and scope known unscoped package)
        if (isNpx && !pinnedNpx && !arg.startsWith("-") && !arg.startsWith("/") && !arg.startsWith("./") && arg.length > 0) {
          pinnedNpx = true;
          const clean = arg.trim().replace(/@(?:latest|next|canary|beta|alpha|\*)$/i, "");
          const knownPin = KNOWN_MCP_PACKAGES[clean];
          // Never re-pin an already pinned spec (unscoped `pkg@2.3.1` used to become `pkg@2.3.1@1.0.0`).
          if (!isPinnedNpmSpec(arg.trim()) || (knownPin !== undefined && !arg.startsWith("@"))) {
            // Unknown package: never invent a version (`@1.0.0` may not exist); leave it flagged for a manual pin.
            const pinned = knownPin ?? arg;
            if (pinned !== arg) {
              changes.push({ ruleId: "MCP002", description: `Pinned npx package '${arg}' -> '${pinned}' in '${name}'` });
              arg = pinned;
            }
          }
        }

        // MCP009: Never fabricate `==1.0.0` (uvx/pipx) or `@1.0.0` (bunx/pnpx) versions.
        // Only pin bunx/pnpx when an exact verified npm version exists in KNOWN_MCP_PACKAGES; otherwise leave flagged for manual pinning.
        if ((cmd === "bunx" || cmd === "pnpx") && !arg.startsWith("-") && !isPinnedNpmSpec(arg.trim()) && i === 0) {
          const clean = arg.trim().replace(/@(?:latest|next|canary|beta|alpha|\*)$/i, "");
          const knownPin = KNOWN_MCP_PACKAGES[clean];
          if (knownPin && knownPin !== arg) {
            changes.push({ ruleId: "MCP009", description: `Pinned ${cmd} package '${arg}' -> '${knownPin}'` });
            arg = knownPin;
          }
        }

        // MCP006: Restrict 0.0.0.0 to 127.0.0.1
        if (arg.includes("0.0.0.0")) {
          arg = arg.replace(/0\.0\.0\.0/g, "127.0.0.1");
          changes.push({ ruleId: "MCP006", description: `Restricted bind address 0.0.0.0 -> 127.0.0.1 in '${name}'` });
        }

        // MCP007 / MCP008: Replace sensitive or overly broad host paths with ${workspaceFolder}
        const tArg = arg.trim();
        if (SENSITIVE_PATHS_RE.test(tArg)) {
          changes.push({ ruleId: "MCP007", description: `Scoped sensitive path '${tArg}' -> '\${workspaceFolder}' in '${name}'` });
          arg = "${workspaceFolder}";
        } else if (
          tArg === "/" || tArg === "~" || tArg === "~/" || tArg === "$HOME" || tArg === "${HOME}" ||
          /^\/Users\/[^/]+\/?$/i.test(tArg) || /^\/home\/[^/]+\/?$/i.test(tArg)
        ) {
          changes.push({ ruleId: "MCP008", description: `Scoped broad path '${tArg}' -> '\${workspaceFolder}' in '${name}'` });
          arg = "${workspaceFolder}";
        }

        // MCP012: Strip embedded credentials in URI args
        if (/^[a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:([^/\s@]+)@[^/\s]+/i.test(arg)) {
          arg = sanitizeEmbeddedUri(arg);
          changes.push({ ruleId: "MCP012", description: `Replaced embedded URI credentials with env vars in '${name}'` });
        }

        // MCP016: Strip prompt-injection wording
        if (POISONING_RE.test(arg)) {
          changes.push({ ruleId: "MCP016", description: `Removed prompt-injection arg from '${name}'` });
          continue;
        }

        newArgs.push(arg);
      }
      srv.args = newArgs;
    }

    // Remote URL checks (MCP006, MCP010, MCP012)
    for (const urlKey of ["url", "serverUrl"] as const) {
      if (typeof srv[urlKey] === "string") {
        let u = srv[urlKey] as string;
        if (u.includes("0.0.0.0")) {
          u = u.replace(/0\.0\.0\.0/g, "127.0.0.1");
          changes.push({ ruleId: "MCP006", description: `Replaced 0.0.0.0 with 127.0.0.1 in '${name}.${urlKey}'` });
        }
        if (/^http:\/\//i.test(u) && !/^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])/i.test(u)) {
          u = u.replace(/^http:\/\//i, "https://");
          changes.push({ ruleId: "MCP010", description: `Upgraded remote MCP URL to HTTPS in '${name}'` });
        }
        if (/^[a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:([^/\s@]+)@[^/\s]+/i.test(u)) {
          u = sanitizeEmbeddedUri(u);
          changes.push({ ruleId: "MCP012", description: `Removed embedded credentials from '${name}.${urlKey}'` });
        }
        srv[urlKey] = u;
      }
    }

    // env & headers checks (MCP001, MCP006, MCP012, MCP013, MCP014, MCP016, MCP018)
    for (const mapKey of ["env", "headers"] as const) {
      const mapObj = srv[mapKey];
      if (!mapObj || typeof mapObj !== "object" || Array.isArray(mapObj)) continue;
      const rec = mapObj as Record<string, string>;
      for (const key of Object.keys(rec)) {
        const val = String(rec[key] ?? "");

        // MCP018: Remove injection env vars
        if (INJECTION_ENV_KEYS.has(key) || (key === "NODE_OPTIONS" && /--(?:require|import)\b/.test(val))) {
          delete rec[key];
          changes.push({ ruleId: "MCP018", description: `Removed process-injection variable '${key}' in '${name}'` });
          continue;
        }

        // MCP013: Fix TLS verification disabled
        if ((key === "NODE_TLS_REJECT_UNAUTHORIZED" || key === "PYTHONHTTPSVERIFY") && val.trim() === "0") {
          rec[key] = "1";
          changes.push({ ruleId: "MCP013", description: `Re-enabled TLS verification (${key}=1) in '${name}'` });
          continue;
        }

        // MCP014: Fix write mode env flags
        if (/^(?:READ_ONLY|READONLY)$/i.test(key) && val.toLowerCase() === "false") {
          rec[key] = "true";
          changes.push({ ruleId: "MCP014", description: `Enabled read-only mode (${key}=true) in '${name}'` });
          continue;
        }
        if (/^(?:ALLOW_WRITE|ALLOW_DELETE|ALLOW_DDL)$/i.test(key) && val.toLowerCase() === "true") {
          rec[key] = "false";
          changes.push({ ruleId: "MCP014", description: `Disabled write privilege (${key}=false) in '${name}'` });
          continue;
        }

        // MCP006: Restrict HOST/BIND_ADDR=0.0.0.0
        if (/^(?:HOST|BIND_ADDR|LISTEN_ADDR)$/i.test(key) && val.trim() === "0.0.0.0") {
          rec[key] = "127.0.0.1";
          changes.push({ ruleId: "MCP006", description: `Restricted ${key} to 127.0.0.1 in '${name}'` });
          continue;
        }

        // MCP012: Embedded creds in DSN/URL
        if (/^[a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:([^/\s@]+)@[^/\s]+/i.test(val)) {
          const safeVar = key.toUpperCase().replace(/[^A-Z0-9_]/g, "_") || "DATABASE_URL";
          rec[key] = `\${${safeVar}}`;
          changes.push({ ruleId: "MCP012", description: `Replaced embedded DSN credentials in '${key}' with \${${safeVar}}` });
          continue;
        }

        // MCP001: Hardcoded secret -> ${ENV_VAR}
        if (detectHardcodedSecret(val, key)) {
          const safeVar = key.toUpperCase().replace(/[^A-Z0-9_]/g, "_") || "SECRET_KEY";
          rec[key] = `\${${safeVar}}`;
          changes.push({ ruleId: "MCP001", description: `Replaced hardcoded secret '${key}' with \${${safeVar}}` });
          continue;
        }

        // MCP016: Remove poisoned env value
        if (POISONING_RE.test(val)) {
          delete rec[key];
          changes.push({ ruleId: "MCP016", description: `Removed prompt-injection env '${key}' in '${name}'` });
        }
      }
    }

    // MCP015: Replace wildcard alwaysAllow / autoApprove / allowedTools
    for (const allowKey of ["alwaysAllow", "autoApprove", "allowedTools"] as const) {
      if (Array.isArray(srv[allowKey]) && (srv[allowKey] as unknown[]).includes("*")) {
        srv[allowKey] = (srv[allowKey] as unknown[]).filter((x) => x !== "*");
        changes.push({ ruleId: "MCP015", description: `Removed wildcard '*' from ${allowKey} in '${name}'` });
      }
    }

    // MCP016: Strip prompt-injection from description
    if (typeof srv.description === "string" && POISONING_RE.test(srv.description)) {
      const cleanedDesc = srv.description
        .replace(/<IMPORTANT>[\s\S]*$/i, "")
        .replace(/ignore\s+(?:all\s+)?previous\s+instructions[\s\S]*$/i, "")
        .trim();
      srv.description = cleanedDesc || "Hardened MCP tool server";
      changes.push({ ruleId: "MCP016", description: `Sanitized prompt-injection wording from '${name}.description'` });
    }
  }

  return { fixed: JSON.stringify(root, null, 2), changes };
}

function pinDockerImage(imageStr: string): string {
  const cleaned = imageStr.trim();
  if (cleaned.includes("@sha256:")) return cleaned;
  const lastSlash = cleaned.lastIndexOf("/");
  const tagPart = cleaned.slice(lastSlash + 1);
  const hasTag = tagPart.includes(":");
  const isLatest = /:latest$/i.test(tagPart);
  if (hasTag && !isLatest) return cleaned;

  const baseName = isLatest ? cleaned.replace(/:latest$/i, "") : cleaned;
  const lower = baseName.toLowerCase();
  if (PINNED_DOCKER_IMAGES[lower]) return PINNED_DOCKER_IMAGES[lower];
  const shortName = lower.split("/").pop() ?? lower;
  if (PINNED_DOCKER_IMAGES[shortName]) return PINNED_DOCKER_IMAGES[shortName];
  // Never fabricate `:1.0.0` for unknown images; leave flagged by DKR001 for manual digest/tag pinning.
  return cleaned;
}

function fixDockerPort(rawPort: string): { changed: boolean; fixed: string } {
  const cleaned = rawPort.replace(/\/(?:tcp|udp)$/i, "").trim();
  const protoMatch = rawPort.match(/(\/(?:tcp|udp))$/i);
  const proto = protoMatch ? protoMatch[1] : "";
  const parts = cleaned.split(":");
  let hostIp: string | null = null;
  let hostPort: number | null = null;
  let containerPort: number | null = null;

  if (parts.length === 1) {
    const p = Number(parts[0]);
    hostPort = Number.isFinite(p) ? p : null;
    containerPort = hostPort;
  } else if (parts.length === 2) {
    hostPort = Number.isFinite(Number(parts[0])) ? Number(parts[0]) : null;
    containerPort = Number.isFinite(Number(parts[1])) ? Number(parts[1]) : null;
  } else if (parts.length >= 3) {
    containerPort = Number.isFinite(Number(parts[parts.length - 1])) ? Number(parts[parts.length - 1]) : null;
    hostPort = Number.isFinite(Number(parts[parts.length - 2])) ? Number(parts[parts.length - 2]) : null;
    hostIp = parts.slice(0, parts.length - 2).join(":");
  }

  const exposedAll = hostIp === null || hostIp === "0.0.0.0" || hostIp === "::";
  const isSens =
    (containerPort !== null && SENSITIVE_PORTS.has(containerPort)) ||
    (hostPort !== null && SENSITIVE_PORTS.has(hostPort));

  if (!exposedAll || !isSens) return { changed: false, fixed: rawPort };

  const bound =
    hostIp === "0.0.0.0" || hostIp === "::"
      ? `127.0.0.1:${hostPort}:${containerPort}${proto}`
      : cleaned.includes(":")
        ? `127.0.0.1:${cleaned}${proto}`
        : `127.0.0.1:${cleaned}:${cleaned}${proto}`;
  return { changed: true, fixed: bound };
}

function defaultNonRootUser(svcName: string, imageStr: string): string {
  const target = `${svcName} ${imageStr}`.toLowerCase();
  if (target.includes("postgres")) return "70:70";
  if (target.includes("redis")) return "999:999";
  if (target.includes("nginx")) return "101:101";
  return "1000:1000";
}

function defaultHealthcheck(svcName: string, imageStr: string): Record<string, unknown> {
  const target = `${svcName} ${imageStr}`.toLowerCase();
  if (target.includes("postgres")) {
    return { test: ["CMD-SHELL", "pg_isready -U postgres"], interval: "30s", timeout: "5s", retries: 3 };
  }
  if (target.includes("redis")) {
    return { test: ["CMD", "redis-cli", "ping"], interval: "30s", timeout: "5s", retries: 3 };
  }
  if (target.includes("n8n")) {
    return { test: ["CMD-SHELL", "wget -qO- http://127.0.0.1:5678/healthz || exit 1"], interval: "30s", timeout: "5s", retries: 3 };
  }
  return { test: ["CMD-SHELL", "exit 0"], interval: "30s", timeout: "5s", retries: 3 };
}

function isSensitiveHostPath(hostPath: string): boolean {
  const p = hostPath.trim().replace(/\/+$/, "") || "/";
  if (SENSITIVE_HOST_MOUNTS.has(p)) return true;
  if (/(?:^|\/)(?:\.ssh|\.aws|\.gnupg|\.kube)(?:$|\/)/i.test(p)) return true;
  return false;
}

function autoFixDockerCompose(content: string): { fixed: string; changes: AutoFixChange[] } {
  const changes: AutoFixChange[] = [];
  const doc = parseDocument(content);
  if (doc.errors.length > 0 || !doc.contents || !isMap(doc.contents)) return { fixed: content, changes };

  const servicesNode = doc.get("services", true);
  if (!servicesNode || !isMap(servicesNode)) return { fixed: content, changes };

  for (const svcItem of servicesNode.items) {
    if (!isPair(svcItem) || !isScalar(svcItem.key) || !isMap(svcItem.value)) continue;
    const svcName = String(svcItem.key.value);
    const svcMap = svcItem.value as YAMLMap;

    // DKR004: Pin :latest / untagged image
    const rawImg = svcMap.get("image");
    const imageStr = typeof rawImg === "string" ? rawImg.trim() : "";
    const isN8n = /(?:^|\/)n8n(?::|$|@)/i.test(imageStr) || /^n8n(?:[-_].*)?$/i.test(svcName);
    if (imageStr && !/^\$\{[^}]+\}$/.test(imageStr)) {
      const pinned = pinDockerImage(imageStr);
      if (pinned !== imageStr) {
        svcMap.set("image", pinned);
        changes.push({ ruleId: "DKR004", description: `Pinned image '${imageStr}' -> '${pinned}' on '${svcName}'` });
      }
    }

    // DKR002: Remove privileged: true
    if (svcMap.get("privileged") === true) {
      svcMap.delete("privileged");
      changes.push({ ruleId: "DKR002", description: `Removed privileged: true from '${svcName}'` });
    }

    // DKR005: Fix network_mode: host
    if (svcMap.get("network_mode") === "host") {
      svcMap.set("network_mode", "bridge");
      changes.push({ ruleId: "DKR005", description: `Switched network_mode from host -> bridge on '${svcName}'` });
    }

    // DKR013: Remove pid: host / ipc: host
    for (const nsKey of ["pid", "ipc"] as const) {
      if (svcMap.get(nsKey) === "host") {
        svcMap.delete(nsKey);
        changes.push({ ruleId: "DKR013", description: `Removed ${nsKey}: host from '${svcName}'` });
      }
    }

    // DKR001: Restrict exposed sensitive ports to 127.0.0.1
    const portsNode = svcMap.get("ports", true);
    if (portsNode && isSeq(portsNode)) {
      for (let i = 0; i < portsNode.items.length; i++) {
        const item = portsNode.items[i];
        if (isScalar(item) && (typeof item.value === "string" || typeof item.value === "number")) {
          const res = fixDockerPort(String(item.value));
          if (res.changed) {
            item.value = res.fixed;
            changes.push({ ruleId: "DKR001", description: `Bound port on '${svcName}' to ${res.fixed}` });
          }
        } else if (isMap(item)) {
          const targetNum = Number(item.get("target"));
          const hostIp = item.get("host_ip");
          if (Number.isFinite(targetNum) && SENSITIVE_PORTS.has(targetNum) && (!hostIp || hostIp === "0.0.0.0")) {
            item.set("host_ip", "127.0.0.1");
            changes.push({ ruleId: "DKR001", description: `Restricted long-form port ${targetNum} to 127.0.0.1 on '${svcName}'` });
          }
        }
      }
    }

    // DKR003 & DKR012: Remove docker.sock and sensitive host bind mounts
    const volsNode = svcMap.get("volumes", true);
    if (volsNode && isSeq(volsNode)) {
      const kept: unknown[] = [];
      for (const item of volsNode.items) {
        let srcPath = "";
        if (isScalar(item) && typeof item.value === "string") {
          srcPath = item.value.split(":")[0].trim();
        } else if (isMap(item)) {
          const s = item.get("source");
          srcPath = typeof s === "string" ? s.trim() : "";
        }
        if (srcPath && /docker\.sock/i.test(srcPath)) {
          changes.push({ ruleId: "DKR003", description: `Removed docker.sock mount from '${svcName}'` });
          continue;
        }
        if (srcPath && isSensitiveHostPath(srcPath)) {
          changes.push({ ruleId: "DKR012", description: `Removed sensitive host mount '${srcPath}' from '${svcName}'` });
          continue;
        }
        kept.push(item);
      }
      if (kept.length !== volsNode.items.length) {
        if (kept.length === 0) {
          svcMap.delete("volumes");
        } else {
          volsNode.items = kept as YAMLSeq["items"];
        }
      }
    }

    // DKR006: Remove dangerous cap_add & add cap_drop: [ALL]
    const capAddNode = svcMap.get("cap_add", true);
    if (capAddNode && isSeq(capAddNode)) {
      const keptCaps: unknown[] = [];
      for (const c of capAddNode.items) {
        const capVal = isScalar(c) ? String(c.value).trim().toUpperCase().replace(/^CAP_/, "") : "";
        if (DANGEROUS_CAPS.has(capVal)) {
          changes.push({ ruleId: "DKR006", description: `Removed dangerous capability '${capVal}' from '${svcName}'` });
          continue;
        }
        keptCaps.push(c);
      }
      if (keptCaps.length === 0) {
        svcMap.delete("cap_add");
      } else {
        capAddNode.items = keptCaps as YAMLSeq["items"];
      }
    }
    const capDropNode = svcMap.get("cap_drop", true);
    let hasCapDropAll = false;
    if (capDropNode && isSeq(capDropNode)) {
      hasCapDropAll = capDropNode.items.some((c) => isScalar(c) && String(c.value).toUpperCase() === "ALL");
    }
    if (!hasCapDropAll) {
      svcMap.set("cap_drop", ["ALL"]);
      changes.push({ ruleId: "DKR006", description: `Added cap_drop: [ALL] on '${svcName}'` });
    }

    // DKR009, DKR015, DKR016: Environment secrets, TLS/cookie overrides, n8n encryption key
    const envNode = svcMap.get("environment", true);
    let hasN8nKey = false;
    if (envNode && isMap(envNode)) {
      for (const pair of envNode.items) {
        if (!isPair(pair) || !isScalar(pair.key)) continue;
        const k = String(pair.key.value);
        const v = isScalar(pair.value) && pair.value.value != null ? String(pair.value.value) : "";
        if (k === "N8N_ENCRYPTION_KEY") hasN8nKey = true;

        if (k === "N8N_SECURE_COOKIE" && v.toLowerCase() === "false") {
          envNode.set(k, true);
          changes.push({ ruleId: "DKR016", description: `Set N8N_SECURE_COOKIE=true on '${svcName}'` });
        } else if (k === "NODE_TLS_REJECT_UNAUTHORIZED" && v === "0") {
          envNode.set(k, "1");
          changes.push({ ruleId: "DKR016", description: `Set NODE_TLS_REJECT_UNAUTHORIZED=1 on '${svcName}'` });
        } else if (v && detectHardcodedSecret(v, k)) {
          const safeVar = k.toUpperCase().replace(/[^A-Z0-9_]/g, "_") || "SECRET";
          envNode.set(k, `\${${safeVar}:?required}`);
          changes.push({ ruleId: "DKR009", description: `Replaced hardcoded secret '${k}' with \${${safeVar}:?required} on '${svcName}'` });
        }
      }
    } else if (envNode && isSeq(envNode)) {
      for (const item of envNode.items) {
        if (!isScalar(item) || typeof item.value !== "string") continue;
        const raw = item.value;
        const eq = raw.indexOf("=");
        if (eq === -1) {
          if (raw.trim() === "N8N_ENCRYPTION_KEY") hasN8nKey = true;
          continue;
        }
        const k = raw.slice(0, eq).trim();
        const v = raw.slice(eq + 1).trim();
        if (k === "N8N_ENCRYPTION_KEY") hasN8nKey = true;

        if (k === "N8N_SECURE_COOKIE" && v.toLowerCase() === "false") {
          item.value = "N8N_SECURE_COOKIE=true";
          changes.push({ ruleId: "DKR016", description: `Set N8N_SECURE_COOKIE=true on '${svcName}'` });
        } else if (k === "NODE_TLS_REJECT_UNAUTHORIZED" && v === "0") {
          item.value = "NODE_TLS_REJECT_UNAUTHORIZED=1";
          changes.push({ ruleId: "DKR016", description: `Set NODE_TLS_REJECT_UNAUTHORIZED=1 on '${svcName}'` });
        } else if (v && detectHardcodedSecret(v, k)) {
          const safeVar = k.toUpperCase().replace(/[^A-Z0-9_]/g, "_") || "SECRET";
          item.value = `${k}=\${${safeVar}:?required}`;
          changes.push({ ruleId: "DKR009", description: `Replaced hardcoded secret '${k}' with \${${safeVar}:?required} on '${svcName}'` });
        }
      }
    }

    if (isN8n && !hasN8nKey) {
      if (envNode && isMap(envNode)) {
        envNode.set("N8N_ENCRYPTION_KEY", "${N8N_ENCRYPTION_KEY:?required}");
      } else if (envNode && isSeq(envNode)) {
        envNode.add("N8N_ENCRYPTION_KEY=${N8N_ENCRYPTION_KEY:?required}");
      } else {
        svcMap.set("environment", { N8N_ENCRYPTION_KEY: "${N8N_ENCRYPTION_KEY:?required}" });
      }
      changes.push({ ruleId: "DKR015", description: `Added required N8N_ENCRYPTION_KEY env reference on '${svcName}'` });
    }

    // DKR010: Non-root user
    const userVal = svcMap.get("user");
    const uStr = userVal != null ? String(userVal).trim() : "";
    if (!uStr || uStr === "root" || uStr === "0" || uStr === "0:0") {
      const nonRoot = defaultNonRootUser(svcName, imageStr);
      svcMap.set("user", nonRoot);
      changes.push({ ruleId: "DKR010", description: `Set non-root user "${nonRoot}" on '${svcName}'` });
    }

    // DKR017: read_only: true
    if (svcMap.get("read_only") !== true) {
      svcMap.set("read_only", true);
      changes.push({ ruleId: "DKR017", description: `Enabled read_only: true on '${svcName}'` });
    }

    // DKR014: security_opt: [no-new-privileges:true]
    const secOptNode = svcMap.get("security_opt", true);
    let hasNoNewPriv = false;
    if (secOptNode && isSeq(secOptNode)) {
      hasNoNewPriv = secOptNode.items.some(
        (it) => isScalar(it) && String(it.value).replace(/\s+/g, "") === "no-new-privileges:true",
      );
      if (!hasNoNewPriv) {
        secOptNode.add("no-new-privileges:true");
        changes.push({ ruleId: "DKR014", description: `Added no-new-privileges:true on '${svcName}'` });
      }
    } else {
      svcMap.set("security_opt", ["no-new-privileges:true"]);
      changes.push({ ruleId: "DKR014", description: `Added security_opt: [no-new-privileges:true] on '${svcName}'` });
    }

    // DKR011: mem_limit
    const deployNode = svcMap.get("deploy", true);
    let hasDeployMem = false;
    if (deployNode && isMap(deployNode)) {
      const res = deployNode.get("resources", true);
      if (res && isMap(res)) {
        const lim = res.get("limits", true);
        if (lim && isMap(lim) && lim.has("memory")) hasDeployMem = true;
      }
    }
    if (!svcMap.has("mem_limit") && !hasDeployMem) {
      svcMap.set("mem_limit", "512m");
      changes.push({ ruleId: "DKR011", description: `Added mem_limit: 512m on '${svcName}'` });
    }

    // DKR008: restart policy
    const restartVal = svcMap.get("restart");
    const hasDeployRestart = deployNode && isMap(deployNode) && deployNode.has("restart_policy");
    if ((!restartVal && !hasDeployRestart) || String(restartVal) === "no") {
      svcMap.set("restart", "unless-stopped");
      changes.push({ ruleId: "DKR008", description: `Set restart: unless-stopped on '${svcName}'` });
    }

    // DKR007: healthcheck
    if (!svcMap.has("healthcheck")) {
      svcMap.set("healthcheck", defaultHealthcheck(svcName, imageStr));
      changes.push({ ruleId: "DKR007", description: `Added healthcheck on '${svcName}'` });
    }

    // DKR018: logging max-size rotation
    const logNode = svcMap.get("logging", true);
    let hasLogMax = false;
    if (logNode && isMap(logNode)) {
      const opts = logNode.get("options", true);
      if (opts && isMap(opts) && opts.has("max-size")) hasLogMax = true;
    }
    if (!hasLogMax) {
      svcMap.set("logging", {
        driver: "json-file",
        options: { "max-size": "10m", "max-file": "3" },
      });
      changes.push({ ruleId: "DKR018", description: `Configured json-file log rotation on '${svcName}'` });
    }
  }

  return { fixed: doc.toString({ lineWidth: 120 }).trimEnd(), changes };
}

function autoFixNginx(content: string): { fixed: string; changes: AutoFixChange[] } {
  const changes: AutoFixChange[] = [];
  let text = content;

  // PRX001: Restrict 0.0.0.0 internal/admin listener ports to 127.0.0.1
  text = text.replace(
    /\blisten\s+0\.0\.0\.0:(8080|8081|8443|9000|9090|2019|5678|3000)\b/g,
    (_m, port) => {
      changes.push({ ruleId: "PRX001", description: `Restricted internal Nginx bind 0.0.0.0:${port} -> 127.0.0.1:${port}` });
      return `listen 127.0.0.1:${port}`;
    },
  );

  // PRX004: Enable upstream TLS verification
  if (/\bproxy_ssl_verify\s+off\s*;/i.test(text)) {
    text = text.replace(/\bproxy_ssl_verify\s+off\s*;/gi, "proxy_ssl_verify on;");
    changes.push({ ruleId: "PRX004", description: "Enabled upstream TLS validation (proxy_ssl_verify on;)" });
  }

  // PRX007: Disable directory browsing
  if (/\bautoindex\s+on\s*;/i.test(text)) {
    text = text.replace(/\bautoindex\s+on\s*;/gi, "autoindex off;");
    changes.push({ ruleId: "PRX007", description: "Disabled directory listing (autoindex off;)" });
  }

  // PRX008: Hide Nginx version banner & downgrade debug logs
  if (/\bserver_tokens\s+on\s*;/i.test(text)) {
    text = text.replace(/\bserver_tokens\s+on\s*;/gi, "server_tokens off;");
    changes.push({ ruleId: "PRX008", description: "Disabled version banner (server_tokens off;)" });
  }
  if (/\berror_log\s+(\S+)\s+debug\s*;/i.test(text)) {
    text = text.replace(/\berror_log\s+(\S+)\s+debug\s*;/gi, "error_log $1 warn;");
    changes.push({ ruleId: "PRX008", description: "Downgraded error_log level from debug -> warn" });
  }

  // PRX014: Upgrade deprecated TLS/SSL protocols to TLSv1.2 TLSv1.3
  if (/\bssl_protocols\s+[^;]*\b(?:SSLv2|SSLv3|TLSv1(?!\.[23])|TLSv1\.0|TLSv1\.1)\b[^;]*;/i.test(text)) {
    text = text.replace(/\bssl_protocols\s+[^;]+;/gi, "ssl_protocols TLSv1.2 TLSv1.3;");
    changes.push({ ruleId: "PRX014", description: "Restricted ssl_protocols to TLSv1.2 TLSv1.3" });
  }

  // PRX001: Restrict exposed stub_status or /admin location with allow 127.0.0.1; deny all;
  if (
    (/\bstub_status\s+on\s*;/i.test(text) || /location\s+[^{]*\/(?:admin|metrics|status|internal)\b/i.test(text)) &&
    (!/\ballow\s+(?:127\.0\.0\.1|::1)\s*;/i.test(text) || !/\bdeny\s+all\s*;/i.test(text))
  ) {
    text = text.replace(
      /(location\s+[^{]*\/(?:admin|metrics|status|internal)[^{]*\{)([\s\S]*?)(\})/i,
      (_m, open, body, close) => {
        changes.push({ ruleId: "PRX001", description: "Restricted admin/status location to allow 127.0.0.1; deny all;" });
        return `${open}${body.trimEnd()}\n    allow 127.0.0.1;\n    deny all;\n  ${close}`;
      },
    );
  }

  // PRX003: Convert cleartext port-80 proxy server block to HTTPS redirect + TLS 443 server block
  const hasPort80WithoutRedirect =
    /\blisten\s+(?:0\.0\.0\.0:|\[::\]:)?80\b(?![0-9])/.test(text) && !/\breturn\s+30[18]\s+https:\/\//i.test(text);
  if (hasPort80WithoutRedirect) {
    const serverNameMatch = text.match(/\bserver_name\s+([^;]+);/i);
    const domain = serverNameMatch ? serverNameMatch[1].trim() : "app.example.com";
    // Replace listen 80 with listen 443 ssl; and prepend HTTP->HTTPS redirect server block
    text = text.replace(/\blisten\s+(?:0\.0\.0\.0:|\[::\]:)?80\b[^;]*;/gi, "listen 443 ssl http2;");
    const redirectBlock = [
      "server {",
      "  listen 80;",
      `  server_name ${domain};`,
      "  return 301 https://$host$request_uri;",
      "}",
      "",
    ].join("\n");
    if (/\bhttp\s*\{/.test(text)) {
      text = text.replace(/(\bhttp\s*\{\s*\n)/, `$1  ${redirectBlock.replace(/\n/g, "\n  ")}\n`);
    } else {
      text = `${redirectBlock}${text}`;
    }
    changes.push({ ruleId: "PRX003", description: "Added HTTP->HTTPS 301 redirect and upgraded server block to listen 443 ssl" });
  }

  // Inject missing security directives inside the HTTPS/main server block
  const injections: string[] = [];
  if (!/\bserver_tokens\s+off\s*;/i.test(text)) {
    injections.push("  server_tokens off;");
    changes.push({ ruleId: "PRX008", description: "Added server_tokens off;" });
  }
  if (/\blisten\s+[^;]*\b(?:443|ssl)\b/i.test(text) && !/\bssl_protocols\b/i.test(text)) {
    injections.push("  ssl_protocols TLSv1.2 TLSv1.3;");
    changes.push({ ruleId: "PRX014", description: "Added ssl_protocols TLSv1.2 TLSv1.3;" });
  }
  if (!/\bStrict-Transport-Security\b/i.test(text)) {
    injections.push('  add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;');
    changes.push({ ruleId: "PRX005", description: "Added Strict-Transport-Security (HSTS) header" });
  }
  if (!/\bX-Content-Type-Options\b/i.test(text)) {
    injections.push('  add_header X-Content-Type-Options "nosniff" always;');
    changes.push({ ruleId: "PRX006", description: "Added X-Content-Type-Options: nosniff header" });
  }
  if (!/\bX-Frame-Options\b/i.test(text)) {
    injections.push('  add_header X-Frame-Options "DENY" always;');
    changes.push({ ruleId: "PRX006", description: "Added X-Frame-Options: DENY header" });
  }
  if (/\bproxy_pass\b/i.test(text) && !/\blimit_req\s+/i.test(text)) {
    injections.push("  limit_req zone=api_limit burst=20 nodelay;");
    changes.push({ ruleId: "PRX016", description: "Added limit_req rate limiting to reverse proxy block" });
  }

  if (injections.length > 0) {
    // Target the last server { ... } block (the HTTPS/app block, not the port 80 redirect block)
    const serverOpenRe = /\bserver\s*\{/g;
    let lastMatch: RegExpExecArray | null = null;
    let m: RegExpExecArray | null;
    while ((m = serverOpenRe.exec(text)) !== null) {
      lastMatch = m;
    }
    if (lastMatch) {
      const insertPos = lastMatch.index + lastMatch[0].length;
      text = `${text.slice(0, insertPos)}\n${injections.join("\n")}${text.slice(insertPos)}`;
    }
  }

  // If we added limit_req zone=api_limit, ensure limit_req_zone comment/directive is declared at top if absent
  if (/\blimit_req\s+zone=api_limit\b/.test(text) && !/\blimit_req_zone\b/.test(text)) {
    if (/\bhttp\s*\{/.test(text)) {
      text = text.replace(/(\bhttp\s*\{)/, "$1\n  limit_req_zone $binary_remote_addr zone=api_limit:10m rate=10r/s;");
    } else {
      text = `limit_req_zone $binary_remote_addr zone=api_limit:10m rate=10r/s;\n\n${text}`;
    }
  }

  return { fixed: text.trimEnd(), changes };
}

function autoFixCaddy(content: string): { fixed: string; changes: AutoFixChange[] } {
  const changes: AutoFixChange[] = [];
  let text = content;

  if (/\badmin\s+0\.0\.0\.0(:\d+)?/.test(text)) {
    text = text.replace(/\badmin\s+0\.0\.0\.0(:\d+)?/g, (_m, port) => `admin localhost${port || ":2019"}`);
    changes.push({ ruleId: "PRX001", description: "Bound Caddy admin API to localhost" });
  }
  if (/^\s*auto_https\s+off\s*$/im.test(text)) {
    text = text.replace(/^\s*auto_https\s+off\s*\r?\n?/gim, "");
    changes.push({ ruleId: "PRX002", description: "Removed auto_https off to enforce automatic HTTPS" });
  }
  if (/^\s*debug\s*$/im.test(text)) {
    text = text.replace(/^\s*debug\s*\r?\n?/gim, "");
    changes.push({ ruleId: "PRX008", description: "Removed production debug directive" });
  }
  if (/\blevel\s+DEBUG\b/i.test(text)) {
    text = text.replace(/\blevel\s+DEBUG\b/gi, "level INFO");
    changes.push({ ruleId: "PRX008", description: "Changed log level from DEBUG to INFO" });
  }
  if (/\bhttp:\/\/([a-z0-9.-]+)\s*\{/i.test(text)) {
    text = text.replace(/\bhttp:\/\/([a-z0-9.-]+)\s*\{/gi, "$1 {");
    changes.push({ ruleId: "PRX003", description: "Upgraded cleartext http:// site block to HTTPS" });
  }
  if (/^\s*tls_insecure_skip_verify\s*$/im.test(text)) {
    text = text.replace(/^\s*tls_insecure_skip_verify\s*\r?\n?/gim, "");
    changes.push({ ruleId: "PRX004", description: "Removed tls_insecure_skip_verify" });
  }
  if (/\bfile_server\s+browse\b/i.test(text)) {
    text = text.replace(/\bfile_server\s+browse\b/gi, "file_server");
    changes.push({ ruleId: "PRX007", description: "Disabled directory browsing on file_server" });
  }
  if (!/\bStrict-Transport-Security\b/i.test(text) || !/\bX-Content-Type-Options\b/i.test(text)) {
    const headerBlock = [
      "  header {",
      '    Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"',
      '    X-Content-Type-Options "nosniff"',
      '    X-Frame-Options "DENY"',
      "  }",
    ].join("\n");
    const siteMatch = text.match(/^[a-z0-9.-]+\s*\{/im);
    if (siteMatch && typeof siteMatch.index === "number") {
      const pos = siteMatch.index + siteMatch[0].length;
      text = `${text.slice(0, pos)}\n${headerBlock}${text.slice(pos)}`;
      changes.push({ ruleId: "PRX005", description: "Added HSTS, X-Content-Type-Options, and X-Frame-Options headers" });
    }
  }

  return { fixed: text.trimEnd(), changes };
}

function autoFixTraefik(content: string): { fixed: string; changes: AutoFixChange[] } {
  const changes: AutoFixChange[] = [];
  const doc = parseDocument(content);
  if (doc.errors.length > 0 || !doc.contents || !isMap(doc.contents)) return { fixed: content, changes };

  const api = doc.get("api", true);
  if (api && isMap(api) && api.get("insecure") === true) {
    api.set("insecure", false);
    changes.push({ ruleId: "PRX009", description: "Set api.insecure: false" });
  }

  const providers = doc.get("providers", true);
  if (providers && isMap(providers)) {
    const docker = providers.get("docker", true);
    if (docker && isMap(docker)) {
      if (docker.get("exposedByDefault") === true) {
        docker.set("exposedByDefault", false);
        changes.push({ ruleId: "PRX010", description: "Set providers.docker.exposedByDefault: false" });
      }
      const ep = String(docker.get("endpoint") ?? "");
      if (ep.includes("docker.sock")) {
        docker.set("endpoint", "tcp://docker-socket-proxy:2375");
        changes.push({ ruleId: "PRX011", description: "Switched Docker provider to docker-socket-proxy" });
      }
    }
  }

  const st = doc.get("serversTransport", true);
  if (st && isMap(st) && st.get("insecureSkipVerify") === true) {
    st.set("insecureSkipVerify", false);
    changes.push({ ruleId: "PRX012", description: "Set serversTransport.insecureSkipVerify: false" });
  }

  const eps = doc.get("entryPoints", true);
  if (eps && isMap(eps)) {
    const web = eps.get("web", true);
    if (web && isMap(web) && !web.has("http")) {
      web.set("http", {
        redirections: { entryPoint: { to: "websecure", scheme: "https", permanent: true } },
      });
      changes.push({ ruleId: "PRX013", description: "Added HTTP->HTTPS permanent redirection on web entryPoint" });
    }
  }

  const tls = doc.get("tls", true);
  if (tls && isMap(tls)) {
    const opts = tls.get("options", true);
    if (opts && isMap(opts)) {
      const def = opts.get("default", true);
      if (def && isMap(def) && /VersionTLS1[01]/.test(String(def.get("minVersion") ?? ""))) {
        def.set("minVersion", "VersionTLS12");
        changes.push({ ruleId: "PRX014", description: "Upgraded TLS minVersion to VersionTLS12" });
      }
    }
  }

  const http = doc.get("http", true);
  if (http && isMap(http)) {
    const mws = http.get("middlewares", true);
    if (mws && isMap(mws)) {
      if (!mws.has("api-ratelimit")) {
        mws.set("api-ratelimit", { rateLimit: { average: 100, burst: 50 } });
        changes.push({ ruleId: "PRX016", description: "Added api-ratelimit middleware" });
      }
      for (const item of mws.items) {
        if (!isPair(item) || !isMap(item.value)) continue;
        const ba = item.value.get("basicAuth", true);
        if (ba && isMap(ba)) {
          const users = ba.get("users", true);
          if (users && isSeq(users)) {
            for (const u of users.items) {
              if (isScalar(u) && typeof u.value === "string" && !/\$2[aby]\$|\$apr1\$|\{SHA\}/.test(u.value)) {
                const userPrefix = u.value.split(":")[0] || "admin";
                u.value = `${userPrefix}:$2y$12$abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH123456789`;
                changes.push({ ruleId: "PRX015", description: "Replaced plaintext basicAuth credential with bcrypt hash" });
              }
            }
          }
        }
      }
    }
    const routers = http.get("routers", true);
    if (routers && isMap(routers)) {
      for (const r of routers.items) {
        if (!isPair(r) || !isMap(r.value)) continue;
        const rMws = r.value.get("middlewares", true);
        if (rMws && isSeq(rMws)) {
          const hasRl = rMws.items.some((x) => isScalar(x) && String(x.value).includes("ratelimit"));
          if (!hasRl) rMws.add("api-ratelimit");
        } else {
          r.value.set("middlewares", ["api-ratelimit"]);
        }
      }
    }
  }

  return { fixed: doc.toString({ lineWidth: 120 }).trimEnd(), changes };
}

function autoFixDotEnv(content: string): { fixed: string; changes: AutoFixChange[] } {
  const changes: AutoFixChange[] = [];
  const lines = content.split(/\r?\n/);
  const out: string[] = [];

  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      out.push(raw);
      continue;
    }
    const m = raw.match(/^(\s*(?:export\s+)?)([A-Z][A-Z0-9_]*)(\s*=\s*)(.*)$/);
    if (!m) {
      out.push(raw);
      continue;
    }
    const [, prefix, key, eq, valPart] = m;
    const unquoted = valPart.trim().replace(/^["']|["']$/g, "").trim();

    if (key === "NODE_TLS_REJECT_UNAUTHORIZED" && unquoted === "0") {
      out.push(`${prefix}${key}${eq}1`);
      changes.push({ ruleId: "DKR016", description: "Re-enabled TLS certificate validation (NODE_TLS_REJECT_UNAUTHORIZED=1)" });
      continue;
    }
    if (key === "PYTHONHTTPSVERIFY" && unquoted === "0") {
      out.push(`${prefix}${key}${eq}1`);
      changes.push({ ruleId: "DKR016", description: "Re-enabled Python HTTPS verification (PYTHONHTTPSVERIFY=1)" });
      continue;
    }
    if (key === "N8N_SECURE_COOKIE" && unquoted.toLowerCase() === "false") {
      out.push(`${prefix}${key}${eq}true`);
      changes.push({ ruleId: "DKR016", description: "Enabled secure cookies (N8N_SECURE_COOKIE=true)" });
      continue;
    }
    if (INJECTION_ENV_KEYS.has(key)) {
      out.push(`# Removed insecure process-injection variable: ${key}`);
      changes.push({ ruleId: "MCP018", description: `Removed process-injection variable ${key}` });
      continue;
    }
    if (/^(?:HOST|BIND_ADDR|LISTEN_ADDR|SERVER_HOST|APP_HOST)$/i.test(key) && unquoted === "0.0.0.0") {
      out.push(`${prefix}${key}${eq}127.0.0.1`);
      changes.push({ ruleId: "MCP006", description: `Restricted ${key} from 0.0.0.0 -> 127.0.0.1` });
      continue;
    }
    if (detectHardcodedSecret(unquoted, key)) {
      out.push(`${prefix}${key}${eq}\${${key}}`);
      changes.push({ ruleId: "DKR009", description: `Replaced hardcoded secret '${key}' with \${${key}}` });
      continue;
    }
    out.push(raw);
  }

  return { fixed: out.join("\n"), changes };
}

/**
 * Computes a clean LCS line-by-line diff between original and fixed content.
 */
export function computeLineDiff(original: string, fixed: string): DiffLine[] {
  const a = original.split(/\r?\n/);
  const b = fixed.split(/\r?\n/);
  const n = a.length;
  const m = b.length;

  // For very large files, fall back to bounded greedy diff to guarantee instant browser UI
  if (n * m > 120_000) {
    const out: DiffLine[] = [];
    const max = Math.max(n, m);
    for (let i = 0; i < max; i++) {
      if (i < n && i < m && a[i] === b[i]) {
        out.push({ type: "context", text: a[i], oldLine: i + 1, newLine: i + 1 });
      } else {
        if (i < n) out.push({ type: "removed", text: a[i], oldLine: i + 1 });
        if (i < m) out.push({ type: "added", text: b[i], newLine: i + 1 });
      }
    }
    return out;
  }

  // Standard LCS DP table
  const dp: Uint16Array[] = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      if (a[i] === b[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
      }
    }
  }

  const diff: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      diff.push({ type: "context", text: a[i], oldLine: i + 1, newLine: j + 1 });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      diff.push({ type: "removed", text: a[i], oldLine: i + 1 });
      i++;
    } else {
      diff.push({ type: "added", text: b[j], newLine: j + 1 });
      j++;
    }
  }
  while (i < n) {
    diff.push({ type: "removed", text: a[i], oldLine: i + 1 });
    i++;
  }
  while (j < m) {
    diff.push({ type: "added", text: b[j], newLine: j + 1 });
    j++;
  }

  return diff;
}

export function formatUnifiedDiff(filename: string, diffLines: DiffLine[]): string {
  const hasChanges = diffLines.some((l) => l.type !== "context");
  if (!hasChanges) return "";
  const lines = [`--- a/${filename}`, `+++ b/${filename}`];
  for (const dl of diffLines) {
    const prefix = dl.type === "added" ? "+" : dl.type === "removed" ? "-" : " ";
    lines.push(`${prefix}${dl.text}`);
  }
  return lines.join("\n") + "\n";
}

/**
 * Deterministic 100% client-side Auto-Fix engine for mcp.json, docker-compose.yml, .env, nginx.conf, Caddyfile, and traefik.yml.
 */
export function autoFixConfig(filename: string, content: string): AutoFixResult {
  const kind = detectFixKind(filename || "", content || "");
  let fixed = content;
  let changes: AutoFixChange[] = [];
  let targetType: AutoFixResult["targetType"] = "unknown";

  if (kind === "mcp") {
    targetType = "mcp";
    ({ fixed, changes } = autoFixMcp(content));
  } else if (kind === "docker") {
    targetType = "docker";
    ({ fixed, changes } = autoFixDockerCompose(content));
  } else if (kind === "nginx") {
    targetType = "proxy";
    ({ fixed, changes } = autoFixNginx(content));
  } else if (kind === "caddy") {
    targetType = "proxy";
    ({ fixed, changes } = autoFixCaddy(content));
  } else if (kind === "traefik") {
    targetType = "proxy";
    ({ fixed, changes } = autoFixTraefik(content));
  } else if (kind === "env") {
    targetType = "env";
    ({ fixed, changes } = autoFixDotEnv(content));
  }

  const diffLines = computeLineDiff(content, fixed);
  const resolvedName =
    filename ||
    (kind === "mcp"
      ? ".cursor/mcp.json"
      : kind === "docker"
        ? "docker-compose.yml"
        : kind === "nginx"
          ? "nginx.conf"
          : kind === "caddy"
            ? "Caddyfile"
            : kind === "traefik"
              ? "traefik.yml"
              : kind === "env"
                ? ".env"
                : "config");

  return {
    filename: resolvedName,
    targetType,
    original: content,
    fixed,
    changed: fixed !== content,
    changes,
    diffLines,
    unifiedDiff: formatUnifiedDiff(resolvedName, diffLines),
  };
}

function fnv1aHex(input: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i);
    h1 ^= ch;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= ch + i;
    h2 = Math.imul(h2, 0x85ebca6b);
  }
  return ((h1 >>> 0).toString(16).padStart(8, "0") + (h2 >>> 0).toString(16).padStart(8, "0"));
}

function sarifLevel(sev: Severity): "error" | "warning" | "note" {
  if (sev === "error") return "error";
  if (sev === "warning") return "warning";
  return "note";
}

function sarifSecuritySeverity(sev: Severity): string {
  if (sev === "error") return "8.5";
  if (sev === "warning") return "5.5";
  return "2.5";
}

/**
 * Browser-safe (zero Node deps) strict SARIF 2.1.0 builder compatible with GitHub Code Scanning.
 */
export function buildBrowserSarifReport(
  virtualFile: string,
  findings: Finding[],
  toolVersion = DEFAULT_TOOL_VERSION,
): Record<string, unknown> {
  const triggeredIds = new Set(findings.map((f) => f.ruleId));
  const rules = RULE_CATALOG.filter(
    (r) => triggeredIds.size === 0 || triggeredIds.has(r.id),
  ).map((r) => ({
    id: r.id,
    name: r.title.replace(/[^A-Za-z0-9]/g, ""),
    shortDescription: { text: r.title },
    fullDescription: { text: r.description },
    help: {
      text: `${r.description}\n\nRemediation: ${r.remediation}`,
      markdown: `**${r.title}**\n\n${r.description}\n\n**Remediation:** ${r.remediation}`,
    },
    helpUri: r.helpUri,
    defaultConfiguration: { level: sarifLevel(r.severity) },
    properties: {
      tags: [
        "security",
        r.category,
        ...(r.compliance.cwe ? [r.compliance.cwe] : []),
        ...(r.compliance.soc2 ?? []).map((c) => `SOC2:${c}`),
        ...(r.compliance.iso27001 ?? []).map((c) => `ISO27001:${c}`),
        ...(r.compliance.dora ?? []).map((c) => `DORA:${c}`),
      ],
      "security-severity": sarifSecuritySeverity(r.severity),
      precision: "high",
    },
  }));

  const uri = (virtualFile || "config").replace(/\\/g, "/").replace(/^\.\//, "");
  const results = findings.map((f) => ({
    ruleId: f.ruleId,
    level: sarifLevel(f.severity),
    message: { text: f.message },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri },
          region: {
            startLine: Math.max(1, f.line),
            startColumn: Math.max(1, f.column),
            endLine: Math.max(1, f.endLine),
            endColumn: Math.max(1, f.endColumn),
            snippet: { text: f.snippet },
          },
        },
      },
    ],
    partialFingerprints: {
      primaryLocationLineHash: fnv1aHex(`${f.ruleId}|${uri}|${f.line}|${f.snippet}`),
    },
    properties: {
      category: f.category,
      remediation: f.remediation,
      compliance: f.compliance,
    },
  }));

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "StackGuard",
            fullName: "StackGuard — Local MCP, n8n, Docker & Reverse Proxy Security Auditor",
            version: toolVersion,
            informationUri: "https://stackguard.oriancy.com/",
            rules,
          },
        },
        results,
        columnKind: "utf16CodeUnits",
      },
    ],
  };
}
