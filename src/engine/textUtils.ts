import { RuleCategory, Severity } from "./types";

function posixBasename(normalizedPath: string): string {
  const trimmed = normalizedPath.replace(/\/+$/, "");
  const idx = trimmed.lastIndexOf("/");
  return idx === -1 ? trimmed : trimmed.slice(idx + 1);
}

export class LineIndex {
  private readonly lineStarts: number[];

  constructor(private readonly text: string) {
    this.lineStarts = [0];
    for (let i = 0; i < text.length; i++) {
      if (text.charCodeAt(i) === 10) {
        this.lineStarts.push(i + 1);
      }
    }
  }

  /** 1-based line and column */
  positionAt(offset: number): { line: number; column: number } {
    const clamped = Math.max(0, Math.min(offset, this.text.length));
    let low = 0;
    let high = this.lineStarts.length - 1;
    while (low <= high) {
      const mid = (low + high) >>> 1;
      if (this.lineStarts[mid] <= clamped) {
        low = mid + 1;
      } else {
        high = mid - 1;
      }
    }
    const lineIdx = Math.max(0, low - 1);
    return {
      line: lineIdx + 1,
      column: clamped - this.lineStarts[lineIdx] + 1,
    };
  }

  lineText(lineOneBased: number): string {
    const idx = Math.max(0, Math.min(lineOneBased - 1, this.lineStarts.length - 1));
    const start = this.lineStarts[idx];
    const end = idx + 1 < this.lineStarts.length ? this.lineStarts[idx + 1] - 1 : this.text.length;
    return this.text.slice(start, end).replace(/\r$/, "");
  }

  snippetAt(startOffset: number, endOffset: number): string {
    const raw = this.text.slice(Math.max(0, startOffset), Math.min(this.text.length, endOffset));
    const singleLine = raw.replace(/\s+/g, " ").trim();
    if (singleLine.length <= 120) return singleLine;
    return `${singleLine.slice(0, 117)}...`;
  }
}

const SECRET_PREFIX_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  { name: "Anthropic API key", regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/ },
  { name: "OpenAI API key", regex: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/ },
  { name: "GitHub token", regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b/ },
  { name: "AWS access key", regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { name: "Slack token", regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { name: "Stripe live key", regex: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/ },
  { name: "Polar OAT token", regex: /\bpolar_(?:oat|pat)_[A-Za-z0-9_-]{16,}\b/ },
  { name: "Supabase key", regex: /\bsbp_[a-f0-9]{32,}\b|\bsb_secret_[A-Za-z0-9_-]{20,}\b/ },
  { name: "Groq API key", regex: /\bgsk_[A-Za-z0-9]{20,}\b/ },
  { name: "HuggingFace token", regex: /\bhf_[A-Za-z0-9]{20,}\b/ },
  { name: "n8n API key", regex: /\bn8n_api_[A-Za-z0-9_-]{16,}\b/ },
  { name: "Perplexity API key", regex: /\bpplx-[A-Za-z0-9]{20,}\b/ },
  { name: "Resend API key", regex: /\bre_[A-Za-z0-9_]{20,}\b/ },
  { name: "Telegram Bot token", regex: /\b\d{8,10}:AA[A-Za-z0-9_-]{30,}\b/ },
  { name: "Google API key", regex: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { name: "Private key PEM", regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/ },
  { name: "Bearer JWT/token", regex: /\bBearer\s+[A-Za-z0-9._-]{20,}\b/i },
  { name: "Basic auth header", regex: /\bBasic\s+[A-Za-z0-9+/=]{12,}\b/ },
];

const SENSITIVE_KEY_NAME_RE =
  /(?:api[_-]?key|secret|token|password|passwd|pwd|private[_-]?key|auth(?:orization)?|credential|access[_-]?key|client[_-]?secret|webhook[_-]?secret|encryption[_-]?key|signing[_-]?key|dsn|connection[_-]?string)/i;

const PLACEHOLDER_RE =
  /^(?:your[_-].*|replace[_-].*|changeme|change[_-]?me|example.*|placeholder.*|todo.*|dummy.*|test[_-]?key|xxx+|redacted|\*+|<[^>]+>|\[\[.*\]\])$/i;

const NON_SECRET_METADATA_SUFFIXES = new Set([
  "method", "methods",
  "type", "types",
  "mode", "modes",
  "provider", "providers",
  "strategy", "strategies",
  "mechanism", "mechanisms",
  "scheme", "schemes",
  "driver", "drivers",
  "enabled", "required", "disabled",
  "backend", "backends",
  "flow", "flows",
  "policy", "policies",
  "header", "headers",
  "file", "filepath", "path",
  "ttl", "expiry", "timeout", "interval",
  "algorithm", "alg",
  "issuer", "audience", "scope", "scopes",
  "url", "uri", "endpoint",
]);

const NON_SECRET_AUTH_ENUM_RE =
  /^(?:true|false|none|null|headerAuth|basicAuth|digestAuth|customAuth|queryAuth|bearerAuth|jwtAuth|oAuth1|oAuth2|oAuth1Api|oAuth2Api|apiKey|serviceAccount|genericCredentialType|predefinedCredentialType|httpHeaderAuth|httpBasicAuth|httpDigestAuth|httpQueryAuth|httpCustomAuth)$/i;

function isNonSecretMetadataKey(keyName: string): boolean {
  const tokens = keyName
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  if (tokens.length === 0) return false;
  const last = tokens[tokens.length - 1];
  if (NON_SECRET_METADATA_SUFFIXES.has(last)) return true;
  if (tokens.length >= 2 && tokens[tokens.length - 2] === "header" && last === "name") return true;
  return false;
}

/** Returns true if the value safely references an environment variable or IDE input variable. */
export function isEnvVarReference(raw: string): boolean {
  const v = raw.trim();
  if (!v) return true;
  // ${VAR}, ${VAR:-default}, ${input:myKey}, ${env:MY_KEY}, $VAR
  if (/^\$\{[^}]+\}$/.test(v)) return true;
  if (/^\$[A-Z_][A-Z0-9_]*$/.test(v)) return true;
  // n8n expressions referencing $env or $vars or $credentials
  if (/^=\{\{\s*\$(?:env|vars|credentials)\b[^}]*\}\}$/.test(v)) return true;
  // Bearer ${TOKEN} or Bearer {{ $env.TOKEN }}
  if (/^Bearer\s+(?:\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|\{\{\s*\$env\.[^}]+\}\})$/i.test(v)) return true;
  return false;
}

/**
 * Checks whether a string contains a hardcoded secret.
 * Returns a human-readable secret label or null if clean / env-referenced / placeholder.
 */
export function detectHardcodedSecret(value: string, keyName?: string): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (trimmed.length < 6) return null;
  if (isEnvVarReference(trimmed)) return null;
  if (PLACEHOLDER_RE.test(trimmed)) return null;

  for (const pat of SECRET_PREFIX_PATTERNS) {
    if (pat.regex.test(trimmed)) {
      return pat.name;
    }
  }

  // Embedded password in URL (postgres://user:pass@host, https://user:pass@host)
  if (/^[a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:([^/\s@]+)@[^/\s]+/i.test(trimmed)) {
    const passMatch = trimmed.match(/^[a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:([^/\s@]+)@/i);
    if (passMatch && !isEnvVarReference(passMatch[1]) && !PLACEHOLDER_RE.test(passMatch[1])) {
      return "embedded URL credentials";
    }
  }

  if (keyName && SENSITIVE_KEY_NAME_RE.test(keyName)) {
    // Ignore non-secret auth/credential metadata selectors in snake_case, kebab-case, or camelCase
    // (e.g. POSTGRES_HOST_AUTH_METHOD, genericAuthType, nodeCredentialType, AUTH_SSO_PROVIDERS, PASSWORD_FILE).
    // Known secret prefixes & embedded URL credentials are already caught above regardless of keyName.
    if (isNonSecretMetadataKey(keyName)) {
      return null;
    }
    // Ignore booleans, known auth/credential enum selectors, pure paths, or env interpolation
    if (NON_SECRET_AUTH_ENUM_RE.test(trimmed)) {
      return null;
    }
    if (
      /\$\{[^}]+\}/.test(trimmed) ||
      /\{\{\s*\$(?:(?:env|vars|credentials|json|node|input|item|items|binary|execution|workflow|fromAI)\b|\()/.test(trimmed)
    ) {
      return null;
    }
    if (trimmed.startsWith("/") && !trimmed.includes("PRIVATE KEY")) {
      return null;
    }
    if (trimmed.length >= 8) {
      return `${keyName} value`;
    }
  }

  return null;
}

export function detectTargetType(filePath: string, content?: string): RuleCategory | "unknown" {
  const normalized = filePath.replace(/\\/g, "/");
  const base = posixBasename(normalized).toLowerCase();

  if (
    base === "mcp.json" ||
    base === ".mcp.json" ||
    base === "mcp_config.json" ||
    base === "mcp.config.json" ||
    base === "claude_desktop_config.json" ||
    /\/(?:\.cursor|\.vscode|\.windsurf|\.claude)\/mcp[^/]*\.json$/i.test(normalized)
  ) {
    return "mcp";
  }

  if (
    /^(?:docker-)?compose(?:[.-][^/]+)?\.ya?ml$/i.test(base)
  ) {
    return "docker";
  }

  if (
    /^caddyfile(?:[.-][^/]+)?$/i.test(base) ||
    base.endsWith(".caddy") ||
    base.endsWith(".caddyfile") ||
    /^traefik(?:[.-][^/]+)?\.(?:ya?ml|toml)$/i.test(base) ||
    /^nginx(?:[.-][^/]+)?\.conf$/i.test(base)
  ) {
    return "proxy";
  }

  if (
    base.endsWith(".n8n.json") ||
    (base.endsWith(".json") && /workflow/i.test(base))
  ) {
    return "n8n";
  }

  // Content-based fallback for arbitrary JSON/YAML/TOML/Caddyfile fixtures
  if (content && base.endsWith(".json")) {
    if (/"mcpServers"\s*:/.test(content) || (/"servers"\s*:/.test(content) && /"command"\s*:/.test(content))) {
      return "mcp";
    }
    if (/"nodes"\s*:\s*\[/.test(content) && /"connections"\s*:\s*\{/.test(content)) {
      return "n8n";
    }
  }

  if (content && (base.endsWith(".yml") || base.endsWith(".yaml"))) {
    if (/^services\s*:/m.test(content) && /\b(?:image|build|ports|volumes)\s*:/m.test(content)) {
      return "docker";
    }
    if (
      /^\s*(?:entryPoints|providers|serversTransport)\s*:/m.test(content) ||
      (/^\s*(?:api|http|tls)\s*:/m.test(content) &&
        /\b(?:exposedByDefault|insecureSkipVerify|redirections|minVersion|basicAuth|rateLimit|routers|middlewares|insecure)\b/.test(content))
    ) {
      return "proxy";
    }
  }

  if (content && base.endsWith(".toml")) {
    if (
      /^\s*\[(?:api|entryPoints|providers|serversTransport|tls|http)(?:\.[^\]]+)?\]/m.test(content)
    ) {
      return "proxy";
    }
  }

  if (content) {
    if (
      /\b(?:reverse_proxy|file_server|auto_https|tls_insecure_skip_verify|log_credentials)\b/.test(content) ||
      (/^\s*admin\s+\S+/m.test(content) && /\{/.test(content))
    ) {
      return "proxy";
    }
  }

  return "unknown";
}

const SEVERITY_RANK: Record<Severity, number> = {
  info: 1,
  warning: 2,
  error: 3,
};

export function meetsMinimumSeverity(sev: Severity, min: Severity = "info"): boolean {
  return SEVERITY_RANK[sev] >= SEVERITY_RANK[min];
}

export function computeHealthScore(findings: Array<{ severity: Severity }>): number {
  let penalty = 0;
  for (const f of findings) {
    if (f.severity === "error") penalty += 15;
    else if (f.severity === "warning") penalty += 6;
    else penalty += 2;
  }
  return Math.max(0, Math.min(100, 100 - penalty));
}
