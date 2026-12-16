import { parseDocument, isMap, isSeq, isScalar, isPair, YAMLMap, Pair } from "yaml";
import { LineIndex } from "../engine/textUtils";
import { Finding } from "../engine/types";
import { makeFinding } from "./findingBuilder";

function getRange(node: unknown): [number, number] {
  if (node && typeof node === "object" && "range" in node) {
    const r = (node as { range?: [number, number, number] }).range;
    if (Array.isArray(r) && typeof r[0] === "number" && typeof r[1] === "number") {
      return [r[0], r[1]];
    }
  }
  return [0, 0];
}

function getMapPairCI(map: YAMLMap, key: string): Pair | undefined {
  const target = key.toLowerCase();
  for (const item of map.items) {
    if (isPair(item) && isScalar(item.key) && String(item.key.value).toLowerCase() === target) {
      return item;
    }
  }
  return undefined;
}

function stripInlineComment(line: string): string {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && inDouble) {
      escaped = true;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
    } else if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === "#" && !inSingle && !inDouble) {
      return line.slice(0, i);
    }
  }
  return line;
}

interface LineSpan {
  raw: string;
  code: string;
  start: number;
  end: number;
}

function splitLineSpans(content: string): LineSpan[] {
  const spans: LineSpan[] = [];
  let offset = 0;
  const parts = content.split("\n");
  for (let i = 0; i < parts.length; i++) {
    const raw = parts[i];
    const start = offset;
    const end = start + raw.length;
    spans.push({
      raw,
      code: stripInlineComment(raw),
      start,
      end,
    });
    offset = end + 1;
  }
  return spans;
}

// ============================================================================
// CADDYFILE AUDITOR (PRX001 - PRX008)
// ============================================================================

interface CaddyBlock {
  kind: "global" | "snippet" | "site";
  header: string;
  snippetName?: string;
  headerStart: number;
  headerEnd: number;
  openBraceOffset: number;
  bodyStart: number;
  bodyEnd: number;
  bodyText: string;
}

function parseCaddyBlocks(content: string, lines: LineSpan[]): CaddyBlock[] {
  const blocks: CaddyBlock[] = [];
  let depth = 0;
  let current: {
    kind: "global" | "snippet" | "site";
    header: string;
    snippetName?: string;
    headerStart: number;
    headerEnd: number;
    openBraceOffset: number;
    bodyStart: number;
  } | null = null;

  for (const ln of lines) {
    const code = ln.code;
    const trimmed = code.trim();
    if (!trimmed) continue;

    // Scan braces outside quotes
    let inSingle = false;
    let inDouble = false;
    let escaped = false;
    for (let i = 0; i < code.length; i++) {
      const ch = code[i];
      if (escaped) {
        escaped = false;
        continue;
      }
      if (ch === "\\" && inDouble) {
        escaped = true;
        continue;
      }
      if (ch === '"' && !inSingle) inDouble = !inDouble;
      else if (ch === "'" && !inDouble) inSingle = !inSingle;
      else if (!inSingle && !inDouble) {
        if (ch === "{") {
          // Skip inline Caddy placeholders such as {$HOSTNAME}, {env.FOO}, {host}, {uri}
          const placeholderMatch = code.slice(i).match(/^\{[^\s{}]+\}/);
          if (placeholderMatch) {
            i += placeholderMatch[0].length - 1;
            continue;
          }
          if (depth === 0) {
            const beforeBrace = code.slice(0, i).trim();
            const openBraceOffset = ln.start + i;
            if (!beforeBrace) {
              current = {
                kind: "global",
                header: "",
                headerStart: openBraceOffset,
                headerEnd: openBraceOffset + 1,
                openBraceOffset,
                bodyStart: openBraceOffset + 1,
              };
            } else {
              const snippetMatch = beforeBrace.match(/^\(([^)\s]+)\)$/);
              const headerRelStart = code.indexOf(beforeBrace);
              current = {
                kind: snippetMatch ? "snippet" : "site",
                header: beforeBrace,
                snippetName: snippetMatch ? snippetMatch[1] : undefined,
                headerStart: ln.start + Math.max(0, headerRelStart),
                headerEnd: ln.start + Math.max(0, headerRelStart) + beforeBrace.length,
                openBraceOffset,
                bodyStart: openBraceOffset + 1,
              };
            }
          }
          depth++;
        } else if (ch === "}") {
          depth = Math.max(0, depth - 1);
          if (depth === 0 && current) {
            const bodyEnd = ln.start + i;
            blocks.push({
              ...current,
              bodyEnd,
              bodyText: content.slice(current.bodyStart, bodyEnd),
            });
            current = null;
          }
        }
      }
    }
  }

  // Fallback for braceless single-site Caddyfile (e.g. first non-empty line is domain/http://...)
  if (blocks.length === 0) {
    const nonEmpty = lines.filter((l) => l.code.trim().length > 0);
    if (nonEmpty.length > 0) {
      const first = nonEmpty[0];
      const header = first.code.trim();
      const firstRel = first.code.indexOf(header);
      blocks.push({
        kind: "site",
        header,
        headerStart: first.start + Math.max(0, firstRel),
        headerEnd: first.start + Math.max(0, firstRel) + header.length,
        openBraceOffset: first.end,
        bodyStart: first.end,
        bodyEnd: content.length,
        bodyText: content.slice(first.end),
      });
    }
  }

  return blocks;
}

function isSafeAdminAddress(addr: string): boolean {
  const cleaned = addr.trim().replace(/^["']|["']$/g, "");
  if (cleaned.toLowerCase() === "off") return true;
  if (/^unix\//i.test(cleaned)) return true;
  if (/^(?:localhost|127\.0\.0\.1|\[::1\]|::1)(?::\d+)?$/i.test(cleaned)) return true;
  return false;
}

function isLoopbackHttpSite(label: string): boolean {
  return /^https?:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/.*)?$/i.test(label);
}

function isRedirectOnlyBody(bodyCode: string): boolean {
  const meaningfulLines = bodyCode
    .split("\n")
    .map((l) => stripInlineComment(l).trim())
    .filter((l) => l.length > 0 && l !== "{" && l !== "}");
  if (meaningfulLines.length === 0) return false;
  return meaningfulLines.every((l) => /^redir\b/i.test(l));
}

function auditCaddyfile(filePath: string, content: string): Finding[] {
  const findings: Finding[] = [];
  const lineIndex = new LineIndex(content);
  const lines = splitLineSpans(content);
  const blocks = parseCaddyBlocks(content, lines);

  const snippets = new Map<string, string>();
  for (const b of blocks) {
    if (b.kind === "snippet" && b.snippetName) {
      snippets.set(b.snippetName, b.bodyText);
    }
  }

  const globalBlocks = blocks.filter((b) => b.kind === "global");
  const isInsideGlobal = (offset: number): boolean =>
    globalBlocks.some((g) => offset >= g.bodyStart && offset <= g.bodyEnd);

  // Track file_server { ... } nested blocks
  let fileServerBlockDepth = 0;

  for (const ln of lines) {
    const code = ln.code;
    const trimmed = code.trim();
    if (!trimmed) continue;

    // PRX001: Caddy admin API exposed outside localhost
    const adminMatch = code.match(/^(\s*admin\s+)(\S+)/);
    if (adminMatch) {
      const addr = adminMatch[2];
      if (!isSafeAdminAddress(addr)) {
        const addrStart = ln.start + adminMatch[1].length;
        const addrEnd = addrStart + addr.length;
        const portMatch = addr.match(/:(\d+)$/);
        const safeAddr = portMatch ? `localhost:${portMatch[1]}` : "localhost:2019";
        findings.push(
          makeFinding({
            ruleId: "PRX001",
            filePath,
            lineIndex,
            startOffset: addrStart,
            endOffset: addrEnd,
            message: `Caddy admin API is bound to '${addr}' outside localhost, exposing unauthenticated runtime reconfiguration.`,
            quickFix: {
              title: `Bind Caddy admin API to ${safeAddr}`,
              startOffset: addrStart,
              endOffset: addrEnd,
              replacement: safeAddr,
            },
          }),
        );
      }
    }

    // PRX002: auto_https off / disable_certs
    const autoHttpsMatch = code.match(/^(\s*)(auto_https\s+(?:off|disable_certs))\b/i);
    if (autoHttpsMatch) {
      const s = ln.start + autoHttpsMatch[1].length;
      const e = s + autoHttpsMatch[2].length;
      findings.push(
        makeFinding({
          ruleId: "PRX002",
          filePath,
          lineIndex,
          startOffset: s,
          endOffset: e,
          message: `Caddyfile disables automatic HTTPS via '${autoHttpsMatch[2]}'.`,
          quickFix: {
            title: "Re-enable Caddy automatic HTTPS",
            startOffset: s,
            endOffset: e,
            replacement: "# auto_https enabled (default)",
          },
        }),
      );
    }

    // PRX004: tls_insecure_skip_verify
    const skipVerifyMatch = code.match(/\btls_insecure_skip_verify\b/);
    if (skipVerifyMatch && skipVerifyMatch.index !== undefined) {
      const s = ln.start + skipVerifyMatch.index;
      const e = s + skipVerifyMatch[0].length;
      findings.push(
        makeFinding({
          ruleId: "PRX004",
          filePath,
          lineIndex,
          startOffset: s,
          endOffset: e,
          message: "Caddy upstream transport sets tls_insecure_skip_verify, disabling TLS certificate validation.",
          quickFix: {
            title: "Remove tls_insecure_skip_verify",
            startOffset: s,
            endOffset: e,
            replacement: "# tls_insecure_skip_verify removed",
          },
        }),
      );
    }

    // PRX007: file_server browse (inline or block)
    const fsInlineMatch = code.match(/^(\s*file_server\b[^\n]*?)(\s+browse\b)/);
    if (fsInlineMatch) {
      const browseStart = ln.start + fsInlineMatch[1].length;
      const browseEnd = browseStart + fsInlineMatch[2].length;
      findings.push(
        makeFinding({
          ruleId: "PRX007",
          filePath,
          lineIndex,
          startOffset: browseStart + 1,
          endOffset: browseEnd,
          message: "Caddy file_server enables directory browsing ('browse'), exposing directory listings publicly.",
          quickFix: {
            title: "Remove 'browse' from file_server",
            startOffset: browseStart,
            endOffset: browseEnd,
            replacement: "",
          },
        }),
      );
    } else if (/^\s*file_server\b.*\{\s*$/.test(code)) {
      fileServerBlockDepth = 1;
    } else if (fileServerBlockDepth > 0) {
      const browseBlockMatch = code.match(/^(\s*)(browse)\b/);
      if (browseBlockMatch) {
        const s = ln.start + browseBlockMatch[1].length;
        const e = s + browseBlockMatch[2].length;
        findings.push(
          makeFinding({
            ruleId: "PRX007",
            filePath,
            lineIndex,
            startOffset: s,
            endOffset: e,
            message: "Caddy file_server block enables directory browsing ('browse').",
            quickFix: {
              title: "Disable directory browsing",
              startOffset: s,
              endOffset: e,
              replacement: "# browse disabled",
            },
          }),
        );
      }
      if (code.includes("{")) fileServerBlockDepth++;
      if (code.includes("}")) fileServerBlockDepth = Math.max(0, fileServerBlockDepth - 1);
    }

    // PRX008: debug mode or sensitive logging (global debug, level DEBUG, log_credentials)
    const globalDebugMatch = code.match(/^(\s*)(debug)\s*$/);
    if (globalDebugMatch && (isInsideGlobal(ln.start) || globalBlocks.length === 0)) {
      const s = ln.start + globalDebugMatch[1].length;
      const e = s + globalDebugMatch[2].length;
      findings.push(
        makeFinding({
          ruleId: "PRX008",
          filePath,
          lineIndex,
          startOffset: s,
          endOffset: e,
          message: "Caddy global 'debug' mode is enabled, risking verbose internal state and header leaks in logs.",
          quickFix: {
            title: "Disable Caddy debug mode",
            startOffset: s,
            endOffset: e,
            replacement: "# debug disabled in production",
          },
        }),
      );
    }

    const levelDebugMatch = code.match(/^(\s*level\s+)(DEBUG)\b/i);
    if (levelDebugMatch) {
      const s = ln.start + levelDebugMatch[1].length;
      const e = s + levelDebugMatch[2].length;
      findings.push(
        makeFinding({
          ruleId: "PRX008",
          filePath,
          lineIndex,
          startOffset: s,
          endOffset: e,
          message: "Caddy logger sets 'level DEBUG', which can capture sensitive request metadata in production logs.",
          quickFix: {
            title: "Set Caddy log level to INFO",
            startOffset: s,
            endOffset: e,
            replacement: "INFO",
          },
        }),
      );
    }

    const logCredsMatch = code.match(/^(\s*)(log_credentials)\b/);
    if (logCredsMatch) {
      const s = ln.start + logCredsMatch[1].length;
      const e = s + logCredsMatch[2].length;
      findings.push(
        makeFinding({
          ruleId: "PRX008",
          filePath,
          lineIndex,
          startOffset: s,
          endOffset: e,
          message: "Caddy enables 'log_credentials', writing Authorization and Cookie headers to access logs in plaintext.",
          quickFix: {
            title: "Disable log_credentials",
            startOffset: s,
            endOffset: e,
            replacement: "# log_credentials disabled",
          },
        }),
      );
    }
  }

  // Site-block checks: PRX003, PRX005, PRX006
  for (const block of blocks) {
    if (block.kind !== "site") continue;

    // Resolve imported snippets for header inspection
    let effectiveBody = block.bodyText;
    const importMatches = block.bodyText.matchAll(/^\s*import\s+([^\s#]+)/gm);
    for (const im of importMatches) {
      const snip = snippets.get(im[1]);
      if (snip) effectiveBody += `\n${snip}`;
    }

    // Strip comments from effectiveBody for directive detection
    const cleanBody = effectiveBody
      .split("\n")
      .map((l) => stripInlineComment(l))
      .join("\n");

    const hasHttpsRedirect = /\bredir\b[^\n]*https:\/\//i.test(cleanBody);
    const labels = block.header
      .split(/[,\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);

    // PRX003: Cleartext http:// or :80 without HTTPS redirect
    for (const label of labels) {
      const isPlainHttp = /^http:\/\//i.test(label) && !isLoopbackHttpSite(label);
      const isPort80 = label === ":80" || /^0\.0\.0\.0:80$/i.test(label);
      if ((isPlainHttp || isPort80) && !hasHttpsRedirect) {
        const relIdx = block.header.indexOf(label);
        const s = block.headerStart + Math.max(0, relIdx);
        const e = s + label.length;
        findings.push(
          makeFinding({
            ruleId: "PRX003",
            filePath,
            lineIndex,
            startOffset: s,
            endOffset: e,
            message: `Caddy site '${label}' serves cleartext HTTP without redirecting to HTTPS.`,
            quickFix: isPlainHttp
              ? {
                  title: "Switch site scheme from http:// to https://",
                  startOffset: s,
                  endOffset: s + 7,
                  replacement: "https://",
                }
              : undefined,
          }),
        );
      }
    }

    // Skip security header checks on redirect-only blocks or loopback-only dev blocks
    if (isRedirectOnlyBody(block.bodyText)) continue;
    if (labels.length > 0 && labels.every((l) => isLoopbackHttpSite(l) || /^localhost(?::\d+)?$/i.test(l))) {
      continue;
    }

    const hasBraceBlock = content[block.openBraceOffset] === "{";

    // PRX005: Missing Strict-Transport-Security (HSTS)
    if (!/Strict-Transport-Security/i.test(cleanBody)) {
      findings.push(
        makeFinding({
          ruleId: "PRX005",
          filePath,
          lineIndex,
          startOffset: block.headerStart,
          endOffset: block.headerEnd,
          message: `Caddy site '${block.header}' is missing a Strict-Transport-Security (HSTS) response header.`,
          quickFix: hasBraceBlock
            ? {
                title: "Add Strict-Transport-Security header",
                startOffset: block.openBraceOffset + 1,
                endOffset: block.openBraceOffset + 1,
                replacement: '\n\theader Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"',
              }
            : undefined,
        }),
      );
    }

    // PRX006: Missing X-Content-Type-Options or X-Frame-Options (or CSP frame-ancestors)
    const hasNoSniff = /X-Content-Type-Options/i.test(cleanBody);
    const hasClickjack = /(?:X-Frame-Options|frame-ancestors)/i.test(cleanBody);
    if (!hasNoSniff || !hasClickjack) {
      const missing: string[] = [];
      const inserts: string[] = [];
      if (!hasNoSniff) {
        missing.push("X-Content-Type-Options");
        inserts.push('\n\theader X-Content-Type-Options "nosniff"');
      }
      if (!hasClickjack) {
        missing.push("X-Frame-Options");
        inserts.push('\n\theader X-Frame-Options "DENY"');
      }
      findings.push(
        makeFinding({
          ruleId: "PRX006",
          filePath,
          lineIndex,
          startOffset: block.headerStart,
          endOffset: block.headerEnd,
          message: `Caddy site '${block.header}' is missing security header(s): ${missing.join(", ")}.`,
          quickFix: hasBraceBlock
            ? {
                title: `Add ${missing.join(" & ")} header(s)`,
                startOffset: block.openBraceOffset + 1,
                endOffset: block.openBraceOffset + 1,
                replacement: inserts.join(""),
              }
            : undefined,
        }),
      );
    }
  }

  return findings;
}

// ============================================================================
// TRAEFIK SHARED HELPERS (PRX009 - PRX016)
// ============================================================================

const WEAK_TLS_VERSION_RE = /^(?:VersionTLS10|VersionTLS11|SSLv3|TLSv1|TLSv1\.0|TLSv1\.1)$/i;
const SENSITIVE_ROUTER_RE =
  /(?:admin|api|auth|login|signin|webhook|dashboard|oauth|token|graphql|internal)/i;

function isStrongBasicAuthEntry(entry: string): boolean {
  const trimmed = entry.trim().replace(/^["']|["']$/g, "");
  const colonIdx = trimmed.indexOf(":");
  if (colonIdx <= 0) return false;
  const secret = trimmed.slice(colonIdx + 1).trim();
  if (!secret) return false;
  // Accept bcrypt ($2a$/$2b$/$2y$, including Compose-escaped $$2y$$) or SHA-512 crypt ($6$)
  if (/^(?:\$\$?2[aby]\$\$?\d{2}\$\$?[./A-Za-z0-9]{40,}|\$\$?6\$\$?[^\s]{20,})$/.test(secret)) {
    return true;
  }
  return false;
}

function isPort80Address(address: string): boolean {
  const cleaned = address.trim().replace(/^["']|["']$/g, "").replace(/\/(?:tcp|udp)$/i, "");
  return cleaned === ":80" || /^0\.0\.0\.0:80$/i.test(cleaned) || /^\[::\]:80$/i.test(cleaned);
}

function auditTraefikFlagsAndMounts(
  filePath: string,
  content: string,
  lineIndex: LineIndex,
  findings: Finding[],
  seenRuleLines: Set<string>,
): void {
  const lines = splitLineSpans(content);
  const fullCode = lines.map((l) => l.code).join("\n");

  const addOnce = (ruleId: string, startOffset: number, endOffset: number, message: string, quickFix?: Finding["quickFix"]) => {
    const lineNum = lineIndex.positionAt(startOffset).line;
    const key = `${ruleId}:${lineNum}`;
    if (seenRuleLines.has(key)) return;
    seenRuleLines.add(key);
    findings.push(
      makeFinding({
        ruleId,
        filePath,
        lineIndex,
        startOffset,
        endOffset,
        message,
        quickFix,
      }),
    );
  };

  for (const ln of lines) {
    const code = ln.code;
    if (!code.trim()) continue;

    // PRX009: --api.insecure=true or standalone --api.insecure
    const apiFlag = code.match(/--api\.insecure(?:=(true|1))?(?=\s|["',]|$)/i);
    if (apiFlag && apiFlag.index !== undefined) {
      const s = ln.start + apiFlag.index;
      const e = s + apiFlag[0].length;
      addOnce(
        "PRX009",
        s,
        e,
        "Traefik enables '--api.insecure=true', exposing the unauthenticated dashboard publicly.",
        {
          title: "Set --api.insecure=false",
          startOffset: s,
          endOffset: e,
          replacement: "--api.insecure=false",
        },
      );
    }

    // PRX010: --providers.docker.exposedbydefault=true
    const expFlag = code.match(/--providers\.docker\.exposedbydefault=true\b/i);
    if (expFlag && expFlag.index !== undefined) {
      const s = ln.start + expFlag.index;
      const e = s + expFlag[0].length;
      addOnce(
        "PRX010",
        s,
        e,
        "Traefik flag '--providers.docker.exposedbydefault=true' auto-exposes every container.",
        {
          title: "Set --providers.docker.exposedbydefault=false",
          startOffset: s,
          endOffset: e,
          replacement: "--providers.docker.exposedbydefault=false",
        },
      );
    }

    // PRX011: /var/run/docker.sock mounted without :ro
    const sockMount = code.match(/(\/var\/run\/docker\.sock:\/var\/run\/docker\.sock)(?::(rw))?(?!:ro\b)/i);
    if (sockMount && sockMount.index !== undefined) {
      const s = ln.start + sockMount.index;
      const e = s + sockMount[0].length;
      addOnce(
        "PRX011",
        s,
        e,
        "Traefik mounts '/var/run/docker.sock' without ':ro' read-only protection.",
        {
          title: "Append :ro to Docker socket mount",
          startOffset: s,
          endOffset: e,
          replacement: `${sockMount[1]}:ro`,
        },
      );
    }

    // PRX012: --serversTransport.insecureSkipVerify=true
    const skipFlag = code.match(/--serversTransport\.insecureSkipVerify=true\b/i);
    if (skipFlag && skipFlag.index !== undefined) {
      const s = ln.start + skipFlag.index;
      const e = s + skipFlag[0].length;
      addOnce(
        "PRX012",
        s,
        e,
        "Traefik sets '--serversTransport.insecureSkipVerify=true', disabling upstream TLS validation.",
        {
          title: "Set --serversTransport.insecureSkipVerify=false",
          startOffset: s,
          endOffset: e,
          replacement: "--serversTransport.insecureSkipVerify=false",
        },
      );
    }

    // PRX013: --entrypoints.<name>.address=:80 without redirection flag
    const epFlag = code.match(/--entrypoints\.([A-Za-z0-9_-]+)\.address=(:80|0\.0\.0\.0:80)\b/i);
    if (epFlag && epFlag.index !== undefined) {
      const epName = epFlag[1];
      const hasRedirFlag = new RegExp(
        `--entrypoints\\.${epName}\\.http\\.redirections\\.entryPoint\\.(?:to|scheme)=`,
        "i",
      ).test(fullCode);
      if (!hasRedirFlag) {
        const s = ln.start + epFlag.index;
        const e = s + epFlag[0].length;
        addOnce(
          "PRX013",
          s,
          e,
          `Traefik HTTP entrypoint '${epName}' listens on '${epFlag[2]}' without an HTTPS redirection rule.`,
        );
      }
    }
  }
}

// ============================================================================
// TRAEFIK YAML AUDITOR (PRX009 - PRX016)
// ============================================================================

function detectIndent(content: string, offset: number): string {
  const lineStart = content.lastIndexOf("\n", offset) + 1;
  const prefix = content.slice(lineStart, offset);
  return prefix.match(/^\s*/)?.[0] ?? "";
}

function auditTraefikYaml(filePath: string, content: string): Finding[] {
  const findings: Finding[] = [];
  const lineIndex = new LineIndex(content);
  const seenRuleLines = new Set<string>();

  const pushFinding = (params: Parameters<typeof makeFinding>[0]) => {
    const lineNum = lineIndex.positionAt(params.startOffset).line;
    seenRuleLines.add(`${params.ruleId}:${lineNum}`);
    findings.push(makeFinding(params));
  };

  const doc = parseDocument(content, { keepSourceTokens: true });
  if (doc.contents && isMap(doc.contents)) {
    const root = doc.contents;

    // PRX009: api.insecure: true
    const apiPair = getMapPairCI(root, "api");
    if (apiPair && isMap(apiPair.value)) {
      const insecurePair = getMapPairCI(apiPair.value, "insecure");
      if (insecurePair && isScalar(insecurePair.value) && insecurePair.value.value === true) {
        const [s, e] = getRange(insecurePair.value);
        pushFinding({
          ruleId: "PRX009",
          filePath,
          lineIndex,
          startOffset: s,
          endOffset: e,
          message: "Traefik sets 'api.insecure: true', exposing the unauthenticated dashboard and route map publicly.",
          quickFix: {
            title: "Set api.insecure to false",
            startOffset: s,
            endOffset: e,
            replacement: "false",
          },
        });
      }
    }

    // PRX010 & PRX011: providers.docker
    const providersPair = getMapPairCI(root, "providers");
    if (providersPair && isMap(providersPair.value)) {
      const dockerPair = getMapPairCI(providersPair.value, "docker");
      if (dockerPair) {
        if (isMap(dockerPair.value)) {
          const exposedPair = getMapPairCI(dockerPair.value, "exposedByDefault");
          if (exposedPair && isScalar(exposedPair.value) && exposedPair.value.value === true) {
            const [s, e] = getRange(exposedPair.value);
            pushFinding({
              ruleId: "PRX010",
              filePath,
              lineIndex,
              startOffset: s,
              endOffset: e,
              message: "Traefik 'providers.docker.exposedByDefault: true' automatically exposes all Docker containers.",
              quickFix: {
                title: "Set exposedByDefault: false",
                startOffset: s,
                endOffset: e,
                replacement: "false",
              },
            });
          } else if (!exposedPair) {
            const [ks, ke] = getRange(dockerPair.key);
            const indent = `${detectIndent(content, ks)}  `;
            const lineEnd = content.indexOf("\n", ke);
            const insertAt = lineEnd === -1 ? content.length : lineEnd;
            pushFinding({
              ruleId: "PRX010",
              filePath,
              lineIndex,
              startOffset: ks,
              endOffset: ke,
              message: "Traefik 'providers.docker' omits 'exposedByDefault: false' (defaults to true, exposing every container).",
              quickFix: {
                title: "Add exposedByDefault: false under providers.docker",
                startOffset: insertAt,
                endOffset: insertAt,
                replacement: `\n${indent}exposedByDefault: false`,
              },
            });
          }

          // PRX011: providers.docker.endpoint pointing to raw docker.sock or insecure 2375
          const endpointPair = getMapPairCI(dockerPair.value, "endpoint");
          if (endpointPair && isScalar(endpointPair.value) && typeof endpointPair.value.value === "string") {
            const ep = endpointPair.value.value.trim();
            const isRawUnixSock = /^unix:\/\/\/var\/run\/docker\.sock$/i.test(ep);
            const isExposedTcp2375 =
              /^tcp:\/\/(?:0\.0\.0\.0|localhost|127\.0\.0\.1|\d+\.\d+\.\d+\.\d+):2375$/i.test(ep);
            if (isRawUnixSock || isExposedTcp2375) {
              const [s, e] = getRange(endpointPair.value);
              pushFinding({
                ruleId: "PRX011",
                filePath,
                lineIndex,
                startOffset: s,
                endOffset: e,
                message: `Traefik Docker provider connects directly to '${ep}' instead of a read-only Docker socket proxy (:ro).`,
              });
            }
          }
        } else {
          // providers.docker: {} or empty -> exposedByDefault defaults to true
          const [ks, ke] = getRange(dockerPair.key);
          pushFinding({
            ruleId: "PRX010",
            filePath,
            lineIndex,
            startOffset: ks,
            endOffset: ke,
            message: "Traefik 'providers.docker' omits 'exposedByDefault: false' (defaults to true).",
          });
        }
      }
    }

    // PRX012: serversTransport.insecureSkipVerify: true (or nested serversTransports.*.insecureSkipVerify)
    const stPair = getMapPairCI(root, "serversTransport");
    if (stPair && isMap(stPair.value)) {
      const skipPair = getMapPairCI(stPair.value, "insecureSkipVerify");
      if (skipPair && isScalar(skipPair.value) && skipPair.value.value === true) {
        const [s, e] = getRange(skipPair.value);
        pushFinding({
          ruleId: "PRX012",
          filePath,
          lineIndex,
          startOffset: s,
          endOffset: e,
          message: "Traefik sets 'serversTransport.insecureSkipVerify: true', disabling upstream TLS verification.",
          quickFix: {
            title: "Set insecureSkipVerify to false",
            startOffset: s,
            endOffset: e,
            replacement: "false",
          },
        });
      }
    }

    // PRX013: entryPoints.* listening on :80 without HTTPS redirection
    const epsPair = getMapPairCI(root, "entryPoints");
    if (epsPair && isMap(epsPair.value)) {
      for (const epItem of epsPair.value.items) {
        if (!isPair(epItem) || !isScalar(epItem.key) || !isMap(epItem.value)) continue;
        const epName = String(epItem.key.value);
        const epMap = epItem.value;
        const addrPair = getMapPairCI(epMap, "address");
        if (!addrPair || !isScalar(addrPair.value)) continue;
        const addrStr = String(addrPair.value.value ?? "");
        if (!isPort80Address(addrStr)) continue;

        let hasHttpsRedirect = false;
        const httpPair = getMapPairCI(epMap, "http");
        if (httpPair && isMap(httpPair.value)) {
          const redirPair = getMapPairCI(httpPair.value, "redirections");
          if (redirPair && isMap(redirPair.value)) {
            const epRedir = getMapPairCI(redirPair.value, "entryPoint");
            if (epRedir && isMap(epRedir.value)) {
              const toPair = getMapPairCI(epRedir.value, "to");
              const schemePair = getMapPairCI(epRedir.value, "scheme");
              if (toPair || (schemePair && isScalar(schemePair.value) && String(schemePair.value.value).toLowerCase() === "https")) {
                hasHttpsRedirect = true;
              }
            }
          }
        }

        if (!hasHttpsRedirect) {
          const [as, ae] = getRange(addrPair.value);
          const [ks] = getRange(addrPair.key);
          const indent = detectIndent(content, ks);
          const lineEnd = content.indexOf("\n", ae);
          const insertAt = lineEnd === -1 ? content.length : lineEnd;
          pushFinding({
            ruleId: "PRX013",
            filePath,
            lineIndex,
            startOffset: as,
            endOffset: ae,
            message: `Traefik HTTP entrypoint '${epName}' (${addrStr}) does not redirect traffic to HTTPS.`,
            quickFix: {
              title: `Add HTTPS redirection to entrypoint '${epName}'`,
              startOffset: insertAt,
              endOffset: insertAt,
              replacement: `\n${indent}http:\n${indent}  redirections:\n${indent}    entryPoint:\n${indent}      to: websecure\n${indent}      scheme: https\n${indent}      permanent: true`,
            },
          });
        }
      }
    }

    // PRX014: tls.options.*.minVersion < VersionTLS12
    const tlsPair = getMapPairCI(root, "tls");
    if (tlsPair && isMap(tlsPair.value)) {
      const optionsPair = getMapPairCI(tlsPair.value, "options");
      if (optionsPair && isMap(optionsPair.value)) {
        for (const optItem of optionsPair.value.items) {
          if (!isPair(optItem) || !isScalar(optItem.key) || !isMap(optItem.value)) continue;
          const optName = String(optItem.key.value);
          const minVerPair = getMapPairCI(optItem.value, "minVersion");
          if (minVerPair && isScalar(minVerPair.value) && typeof minVerPair.value.value === "string") {
            const ver = minVerPair.value.value.trim();
            if (WEAK_TLS_VERSION_RE.test(ver)) {
              const [s, e] = getRange(minVerPair.value);
              const raw = content.slice(s, e);
              const replacement = raw.startsWith('"')
                ? '"VersionTLS12"'
                : raw.startsWith("'")
                  ? "'VersionTLS12'"
                  : "VersionTLS12";
              pushFinding({
                ruleId: "PRX014",
                filePath,
                lineIndex,
                startOffset: s,
                endOffset: e,
                message: `Traefik TLS option '${optName}' allows deprecated protocol '${ver}' (< VersionTLS12).`,
                quickFix: {
                  title: "Upgrade minVersion to VersionTLS12",
                  startOffset: s,
                  endOffset: e,
                  replacement,
                },
              });
            }
          }
        }
      }
    }

    // PRX012 (dynamic http.serversTransports), PRX015 (basicAuth), PRX016 (rateLimit)
    const httpRootPair = getMapPairCI(root, "http");
    if (httpRootPair && isMap(httpRootPair.value)) {
      const httpMap = httpRootPair.value;

      // Dynamic http.serversTransports.*.insecureSkipVerify
      const dynStPair = getMapPairCI(httpMap, "serversTransports");
      if (dynStPair && isMap(dynStPair.value)) {
        for (const stItem of dynStPair.value.items) {
          if (!isPair(stItem) || !isScalar(stItem.key) || !isMap(stItem.value)) continue;
          const skipPair = getMapPairCI(stItem.value, "insecureSkipVerify");
          if (skipPair && isScalar(skipPair.value) && skipPair.value.value === true) {
            const [s, e] = getRange(skipPair.value);
            pushFinding({
              ruleId: "PRX012",
              filePath,
              lineIndex,
              startOffset: s,
              endOffset: e,
              message: `Traefik serversTransport '${String(stItem.key.value)}' disables upstream TLS validation (insecureSkipVerify: true).`,
              quickFix: {
                title: "Set insecureSkipVerify to false",
                startOffset: s,
                endOffset: e,
                replacement: "false",
              },
            });
          }
        }
      }

      // Inspect http.middlewares for basicAuth (PRX015) and rateLimit names (PRX016)
      const rateLimitMwNames = new Set<string>();
      const mwsPair = getMapPairCI(httpMap, "middlewares");
      if (mwsPair && isMap(mwsPair.value)) {
        for (const mwItem of mwsPair.value.items) {
          if (!isPair(mwItem) || !isScalar(mwItem.key) || !isMap(mwItem.value)) continue;
          const mwName = String(mwItem.key.value);
          const mwMap = mwItem.value;

          if (getMapPairCI(mwMap, "rateLimit")) {
            rateLimitMwNames.add(mwName.toLowerCase());
          }

          const baPair = getMapPairCI(mwMap, "basicAuth");
          if (baPair && isMap(baPair.value)) {
            const usersPair = getMapPairCI(baPair.value, "users");
            if (usersPair && isSeq(usersPair.value)) {
              for (const uNode of usersPair.value.items) {
                if (isScalar(uNode) && typeof uNode.value === "string") {
                  if (!isStrongBasicAuthEntry(uNode.value)) {
                    const [s, e] = getRange(uNode);
                    pushFinding({
                      ruleId: "PRX015",
                      filePath,
                      lineIndex,
                      startOffset: s,
                      endOffset: e,
                      message: `Traefik basicAuth middleware '${mwName}' uses a plaintext or weak password hash. Use bcrypt ($2y$/$2b$).`,
                    });
                  }
                }
              }
            }
          }
        }
      }

      // PRX016: Check http.routers for missing rateLimit middleware
      const routersPair = getMapPairCI(httpMap, "routers");
      if (routersPair && isMap(routersPair.value) && routersPair.value.items.length > 0) {
        let reportedOnRouter = false;
        for (const rItem of routersPair.value.items) {
          if (!isPair(rItem) || !isScalar(rItem.key) || !isMap(rItem.value)) continue;
          const rName = String(rItem.key.value);
          const rMap = rItem.value;
          const rulePair = getMapPairCI(rMap, "rule");
          const svcPair = getMapPairCI(rMap, "service");
          const ruleStr = rulePair && isScalar(rulePair.value) ? String(rulePair.value.value ?? "") : "";
          const svcStr = svcPair && isScalar(svcPair.value) ? String(svcPair.value.value ?? "") : "";

          const isSensitive =
            SENSITIVE_ROUTER_RE.test(rName) ||
            SENSITIVE_ROUTER_RE.test(ruleStr) ||
            SENSITIVE_ROUTER_RE.test(svcStr);

          const rMwPair = getMapPairCI(rMap, "middlewares");
          const attached: string[] = [];
          if (rMwPair && isSeq(rMwPair.value)) {
            for (const m of rMwPair.value.items) {
              if (isScalar(m) && typeof m.value === "string") {
                attached.push(m.value.replace(/@.*$/, "").toLowerCase());
              }
            }
          } else if (rMwPair && isScalar(rMwPair.value) && typeof rMwPair.value.value === "string") {
            attached.push(rMwPair.value.value.replace(/@.*$/, "").toLowerCase());
          }

          const hasRateLimit = attached.some(
            (m) => rateLimitMwNames.has(m) || /rate[-_]?limit|throttle/i.test(m),
          );

          if (isSensitive && !hasRateLimit) {
            const [s, e] = getRange(rItem.key);
            reportedOnRouter = true;
            pushFinding({
              ruleId: "PRX016",
              filePath,
              lineIndex,
              startOffset: s,
              endOffset: e,
              message: `Traefik sensitive router '${rName}' has no rateLimit middleware attached.`,
            });
          }
        }

        if (!reportedOnRouter && rateLimitMwNames.size === 0) {
          const [s, e] = getRange(routersPair.key);
          pushFinding({
            ruleId: "PRX016",
            filePath,
            lineIndex,
            startOffset: s,
            endOffset: e,
            message: "Traefik defines HTTP routers without any rateLimit middleware configured.",
          });
        }
      }
    }
  }

  auditTraefikFlagsAndMounts(filePath, content, lineIndex, findings, seenRuleLines);
  return findings;
}

// ============================================================================
// TRAEFIK TOML AUDITOR (PRX009 - PRX016)
// ============================================================================

interface TomlEntry {
  key: string;
  valueRaw: string;
  valStart: number;
  valEnd: number;
  lineStart: number;
}

interface TomlSection {
  name: string;
  headerStart: number;
  headerEnd: number;
  entries: TomlEntry[];
}

function parseTomlSections(lines: LineSpan[]): TomlSection[] {
  const sections: TomlSection[] = [];
  let current: TomlSection = { name: "", headerStart: 0, headerEnd: 0, entries: [] };
  sections.push(current);

  for (const ln of lines) {
    const code = ln.code;
    const trimmed = code.trim();
    if (!trimmed) continue;

    const secMatch = trimmed.match(/^\[\[?([^\]]+)\]\]?$/);
    if (secMatch) {
      const rel = code.indexOf(trimmed);
      current = {
        name: secMatch[1].trim(),
        headerStart: ln.start + Math.max(0, rel),
        headerEnd: ln.start + Math.max(0, rel) + trimmed.length,
        entries: [],
      };
      sections.push(current);
      continue;
    }

    const kvMatch = code.match(/^(\s*([A-Za-z0-9_.-]+)\s*=\s*)(.+?)\s*$/);
    if (kvMatch) {
      const valStart = ln.start + kvMatch[1].length;
      const valRaw = kvMatch[3].trim();
      current.entries.push({
        key: kvMatch[2].trim(),
        valueRaw: valRaw,
        valStart,
        valEnd: valStart + valRaw.length,
        lineStart: ln.start,
      });
    }
  }

  return sections;
}

function parseTomlStringList(raw: string): Array<{ value: string; relStart: number; relEnd: number }> {
  const items: Array<{ value: string; relStart: number; relEnd: number }> = [];
  const re = /"([^"]*)"|'([^']*)'/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(raw)) !== null) {
    items.push({
      value: m[1] ?? m[2] ?? "",
      relStart: m.index,
      relEnd: m.index + m[0].length,
    });
  }
  return items;
}

function auditTraefikToml(filePath: string, content: string): Finding[] {
  const findings: Finding[] = [];
  const lineIndex = new LineIndex(content);
  const lines = splitLineSpans(content);
  const sections = parseTomlSections(lines);
  const seenRuleLines = new Set<string>();

  const pushFinding = (params: Parameters<typeof makeFinding>[0]) => {
    const lineNum = lineIndex.positionAt(params.startOffset).line;
    seenRuleLines.add(`${params.ruleId}:${lineNum}`);
    findings.push(makeFinding(params));
  };

  const sectionNamesLower = new Set(sections.map((s) => s.name.toLowerCase()));
  const rateLimitMwNames = new Set<string>();

  for (const sec of sections) {
    const rlMatch = sec.name.match(/^http\.middlewares\.([^.]+)\.rateLimit$/i);
    if (rlMatch) {
      rateLimitMwNames.add(rlMatch[1].toLowerCase());
    }
  }

  const routerSections: TomlSection[] = [];

  for (const sec of sections) {
    const secLower = sec.name.toLowerCase();

    // PRX009: [api] insecure = true
    if (secLower === "api") {
      const ins = sec.entries.find((e) => e.key.toLowerCase() === "insecure");
      if (ins && ins.valueRaw.toLowerCase() === "true") {
        pushFinding({
          ruleId: "PRX009",
          filePath,
          lineIndex,
          startOffset: ins.valStart,
          endOffset: ins.valEnd,
          message: "Traefik TOML sets [api] insecure = true, exposing the unauthenticated dashboard publicly.",
          quickFix: {
            title: "Set insecure = false",
            startOffset: ins.valStart,
            endOffset: ins.valEnd,
            replacement: "false",
          },
        });
      }
    }

    // PRX010 & PRX011: [providers.docker]
    if (secLower === "providers.docker") {
      const exp = sec.entries.find((e) => e.key.toLowerCase() === "exposedbydefault");
      if (exp && exp.valueRaw.toLowerCase() === "true") {
        pushFinding({
          ruleId: "PRX010",
          filePath,
          lineIndex,
          startOffset: exp.valStart,
          endOffset: exp.valEnd,
          message: "Traefik [providers.docker] sets exposedByDefault = true, auto-exposing all containers.",
          quickFix: {
            title: "Set exposedByDefault = false",
            startOffset: exp.valStart,
            endOffset: exp.valEnd,
            replacement: "false",
          },
        });
      } else if (!exp) {
        pushFinding({
          ruleId: "PRX010",
          filePath,
          lineIndex,
          startOffset: sec.headerStart,
          endOffset: sec.headerEnd,
          message: "Traefik [providers.docker] omits exposedByDefault = false (defaults to true).",
          quickFix: {
            title: "Add exposedByDefault = false",
            startOffset: sec.headerEnd,
            endOffset: sec.headerEnd,
            replacement: "\n  exposedByDefault = false",
          },
        });
      }

      const ep = sec.entries.find((e) => e.key.toLowerCase() === "endpoint");
      if (ep) {
        const epVal = ep.valueRaw.replace(/^["']|["']$/g, "");
        if (/^unix:\/\/\/var\/run\/docker\.sock$/i.test(epVal) || /^tcp:\/\/(?:0\.0\.0\.0|localhost|127\.0\.0\.1|\d+\.\d+\.\d+\.\d+):2375$/i.test(epVal)) {
          pushFinding({
            ruleId: "PRX011",
            filePath,
            lineIndex,
            startOffset: ep.valStart,
            endOffset: ep.valEnd,
            message: `Traefik Docker provider connects directly to '${epVal}' instead of a read-only socket proxy.`,
          });
        }
      }
    }

    // PRX012: [serversTransport] or [http.serversTransports.*] insecureSkipVerify = true
    if (secLower === "serverstransport" || /^http\.serverstransports\.[^.]+$/i.test(secLower)) {
      const skip = sec.entries.find((e) => e.key.toLowerCase() === "insecureskipverify");
      if (skip && skip.valueRaw.toLowerCase() === "true") {
        pushFinding({
          ruleId: "PRX012",
          filePath,
          lineIndex,
          startOffset: skip.valStart,
          endOffset: skip.valEnd,
          message: "Traefik disables upstream TLS verification (insecureSkipVerify = true).",
          quickFix: {
            title: "Set insecureSkipVerify = false",
            startOffset: skip.valStart,
            endOffset: skip.valEnd,
            replacement: "false",
          },
        });
      }
    }

    // PRX013: [entryPoints.<name>] address = ":80" without redirections
    const epMatch = sec.name.match(/^entryPoints\.([^.]+)$/i);
    if (epMatch) {
      const epName = epMatch[1];
      const addr = sec.entries.find((e) => e.key.toLowerCase() === "address");
      if (addr && isPort80Address(addr.valueRaw)) {
        const hasRedir =
          sectionNamesLower.has(`entrypoints.${epName.toLowerCase()}.http.redirections.entrypoint`) ||
          sec.entries.some((e) => /redirections\.entrypoint/i.test(e.key));
        if (!hasRedir) {
          pushFinding({
            ruleId: "PRX013",
            filePath,
            lineIndex,
            startOffset: addr.valStart,
            endOffset: addr.valEnd,
            message: `Traefik HTTP entrypoint '${epName}' listens on ${addr.valueRaw} without HTTPS redirection.`,
          });
        }
      }
    }

    // PRX014: [tls.options.<name>] minVersion
    if (/^tls\.options\.[^.]+$/i.test(secLower)) {
      const mv = sec.entries.find((e) => e.key.toLowerCase() === "minversion");
      if (mv) {
        const cleaned = mv.valueRaw.replace(/^["']|["']$/g, "");
        if (WEAK_TLS_VERSION_RE.test(cleaned)) {
          pushFinding({
            ruleId: "PRX014",
            filePath,
            lineIndex,
            startOffset: mv.valStart,
            endOffset: mv.valEnd,
            message: `Traefik TLS option '${sec.name}' sets weak minVersion '${cleaned}' (< VersionTLS12).`,
            quickFix: {
              title: "Upgrade minVersion to VersionTLS12",
              startOffset: mv.valStart,
              endOffset: mv.valEnd,
              replacement: '"VersionTLS12"',
            },
          });
        }
      }
    }

    // PRX015: [http.middlewares.<name>.basicAuth] users = [...]
    const baMatch = sec.name.match(/^http\.middlewares\.([^.]+)\.basicAuth$/i);
    if (baMatch) {
      const usersEntry = sec.entries.find((e) => e.key.toLowerCase() === "users");
      if (usersEntry) {
        const parsedUsers = parseTomlStringList(usersEntry.valueRaw);
        for (const u of parsedUsers) {
          if (!isStrongBasicAuthEntry(u.value)) {
            pushFinding({
              ruleId: "PRX015",
              filePath,
              lineIndex,
              startOffset: usersEntry.valStart + u.relStart,
              endOffset: usersEntry.valStart + u.relEnd,
              message: `Traefik basicAuth middleware '${baMatch[1]}' uses a plaintext or weak password hash.`,
            });
          }
        }
      }
    }

    // Collect [http.routers.<name>] for PRX016
    if (/^http\.routers\.[^.]+$/i.test(secLower)) {
      routerSections.push(sec);
    }
  }

  // PRX016 on TOML routers
  if (routerSections.length > 0) {
    let reported = false;
    for (const rSec of routerSections) {
      const rName = rSec.name.split(".")[2] ?? rSec.name;
      const ruleEntry = rSec.entries.find((e) => e.key.toLowerCase() === "rule");
      const svcEntry = rSec.entries.find((e) => e.key.toLowerCase() === "service");
      const mwEntry = rSec.entries.find((e) => e.key.toLowerCase() === "middlewares");
      const attached = mwEntry
        ? parseTomlStringList(mwEntry.valueRaw).map((x) => x.value.replace(/@.*$/, "").toLowerCase())
        : [];
      const hasRateLimit = attached.some(
        (m) => rateLimitMwNames.has(m) || /rate[-_]?limit|throttle/i.test(m),
      );
      const isSensitive =
        SENSITIVE_ROUTER_RE.test(rName) ||
        SENSITIVE_ROUTER_RE.test(ruleEntry?.valueRaw ?? "") ||
        SENSITIVE_ROUTER_RE.test(svcEntry?.valueRaw ?? "");
      if (isSensitive && !hasRateLimit) {
        reported = true;
        pushFinding({
          ruleId: "PRX016",
          filePath,
          lineIndex,
          startOffset: rSec.headerStart,
          endOffset: rSec.headerEnd,
          message: `Traefik sensitive router '${rName}' has no rateLimit middleware attached.`,
        });
      }
    }
    if (!reported && rateLimitMwNames.size === 0) {
      const first = routerSections[0];
      pushFinding({
        ruleId: "PRX016",
        filePath,
        lineIndex,
        startOffset: first.headerStart,
        endOffset: first.headerEnd,
        message: "Traefik defines HTTP routers without any rateLimit middleware configured.",
      });
    }
  }

  auditTraefikFlagsAndMounts(filePath, content, lineIndex, findings, seenRuleLines);
  return findings;
}

// ============================================================================
// NGINX.CONF AUDITOR (reuses PRX001, PRX003-PRX008, PRX014, PRX016)
// ============================================================================

interface NginxServerBlock {
  headerStart: number;
  headerEnd: number;
  bodyStart: number;
  bodyEnd: number;
  bodyText: string;
}

function parseNginxServerBlocks(content: string, lines: LineSpan[]): NginxServerBlock[] {
  const blocks: NginxServerBlock[] = [];
  let inServer = false;
  let depth = 0;
  let current: { headerStart: number; headerEnd: number; bodyStart: number } | null = null;

  for (const ln of lines) {
    const code = ln.code;
    const trimmed = code.trim();
    if (!trimmed) continue;

    if (!inServer) {
      const m = code.match(/\bserver\s*\{/);
      if (m && typeof m.index === "number") {
        const headerStart = ln.start + m.index;
        const braceOffset = ln.start + m.index + m[0].length - 1;
        inServer = true;
        depth = 1;
        current = {
          headerStart,
          headerEnd: braceOffset + 1,
          bodyStart: braceOffset + 1,
        };
        // Scan remainder of line for nested/closing braces
        for (let i = m.index + m[0].length; i < code.length; i++) {
          if (code[i] === "{") depth++;
          else if (code[i] === "}") {
            depth--;
            if (depth === 0 && current) {
              const bodyEnd = ln.start + i;
              blocks.push({
                ...current,
                bodyEnd,
                bodyText: content.slice(current.bodyStart, bodyEnd),
              });
              inServer = false;
              current = null;
              break;
            }
          }
        }
        continue;
      }
    } else {
      for (let i = 0; i < code.length; i++) {
        if (code[i] === "{") depth++;
        else if (code[i] === "}") {
          depth--;
          if (depth === 0 && current) {
            const bodyEnd = ln.start + i;
            blocks.push({
              ...current,
              bodyEnd,
              bodyText: content.slice(current.bodyStart, bodyEnd),
            });
            inServer = false;
            current = null;
            break;
          }
        }
      }
    }
  }

  return blocks;
}

export function looksLikeNginxConf(content: string): boolean {
  const hasServerOrLocation = /\b(?:server|location|upstream|http)\s*(?:[^{;\n]+)?\{/.test(content);
  const hasNginxDirective =
    /\b(?:proxy_pass|server_name|ssl_protocols|autoindex|server_tokens|proxy_ssl_verify|stub_status|limit_req_zone|limit_req|add_header|listen\s+(?:0\.0\.0\.0:|127\.0\.0\.1:|\[::\]:)?\d+)/i.test(
      content,
    );
  const hasSemicolons = /;\s*(?:#.*)?$/m.test(content);
  return hasNginxDirective && (hasServerOrLocation || hasSemicolons);
}

function auditNginxConf(filePath: string, content: string): Finding[] {
  const findings: Finding[] = [];
  const lineIndex = new LineIndex(content);
  const lines = splitLineSpans(content);
  const serverBlocks = parseNginxServerBlocks(content, lines);

  // Line-level checks across whole file
  for (const ln of lines) {
    const code = ln.code;
    const trimmed = code.trim();
    if (!trimmed) continue;

    // PRX001: Exposed 0.0.0.0 admin/status/internal port or stub_status without allow 127.0.0.1 + deny all
    const bindAllMatch = code.match(/\blisten\s+(0\.0\.0\.0:(?:8080|8081|8443|9000|9090|2019|5678|3000))\b/);
    if (bindAllMatch && typeof bindAllMatch.index === "number") {
      const s = ln.start + bindAllMatch.index;
      const e = s + bindAllMatch[0].length;
      findings.push(
        makeFinding({
          ruleId: "PRX001",
          filePath,
          lineIndex,
          startOffset: s,
          endOffset: e,
          message: `Nginx admin/internal listener '${bindAllMatch[1]}' is bound to 0.0.0.0. Restrict to 127.0.0.1.`,
        }),
      );
    }

    // PRX004: Upstream TLS verification disabled
    const sslVerifyOff = code.match(/\bproxy_ssl_verify\s+off\s*;/i);
    if (sslVerifyOff && typeof sslVerifyOff.index === "number") {
      const s = ln.start + sslVerifyOff.index;
      const e = s + sslVerifyOff[0].length;
      findings.push(
        makeFinding({
          ruleId: "PRX004",
          filePath,
          lineIndex,
          startOffset: s,
          endOffset: e,
          message: "Nginx disables upstream TLS certificate verification (proxy_ssl_verify off;).",
          quickFix: {
            title: "Enable proxy_ssl_verify on;",
            startOffset: s,
            endOffset: e,
            replacement: "proxy_ssl_verify on;",
          },
        }),
      );
    }

    // PRX007: Directory listing enabled
    const autoindexOn = code.match(/\bautoindex\s+on\s*;/i);
    if (autoindexOn && typeof autoindexOn.index === "number") {
      const s = ln.start + autoindexOn.index;
      const e = s + autoindexOn[0].length;
      findings.push(
        makeFinding({
          ruleId: "PRX007",
          filePath,
          lineIndex,
          startOffset: s,
          endOffset: e,
          message: "Nginx directory browsing is enabled (autoindex on;), exposing server files.",
          quickFix: {
            title: "Disable directory browsing (autoindex off;)",
            startOffset: s,
            endOffset: e,
            replacement: "autoindex off;",
          },
        }),
      );
    }

    // PRX008: server_tokens on or debug error_log
    const tokensOn = code.match(/\bserver_tokens\s+on\s*;/i);
    if (tokensOn && typeof tokensOn.index === "number") {
      const s = ln.start + tokensOn.index;
      const e = s + tokensOn[0].length;
      findings.push(
        makeFinding({
          ruleId: "PRX008",
          filePath,
          lineIndex,
          startOffset: s,
          endOffset: e,
          message: "Nginx exposes exact version banner via server_tokens on;. Set server_tokens off;.",
          quickFix: {
            title: "Set server_tokens off;",
            startOffset: s,
            endOffset: e,
            replacement: "server_tokens off;",
          },
        }),
      );
    }
    const debugLog = code.match(/\berror_log\s+\S+\s+debug\s*;/i);
    if (debugLog && typeof debugLog.index === "number") {
      const s = ln.start + debugLog.index;
      const e = s + debugLog[0].length;
      findings.push(
        makeFinding({
          ruleId: "PRX008",
          filePath,
          lineIndex,
          startOffset: s,
          endOffset: e,
          message: "Nginx debug logging is enabled in production (error_log ... debug;).",
        }),
      );
    }

    // PRX014: Weak SSL/TLS protocol versions
    const sslProtoMatch = code.match(/\bssl_protocols\s+([^;]+);/i);
    if (sslProtoMatch && typeof sslProtoMatch.index === "number") {
      const protos = sslProtoMatch[1];
      if (/\b(?:SSLv2|SSLv3|TLSv1(?!\.[23])|TLSv1\.0|TLSv1\.1)\b/i.test(protos)) {
        const s = ln.start + sslProtoMatch.index;
        const e = s + sslProtoMatch[0].length;
        findings.push(
          makeFinding({
            ruleId: "PRX014",
            filePath,
            lineIndex,
            startOffset: s,
            endOffset: e,
            message: `Nginx allows deprecated TLS/SSL protocols (${protos.trim()}). Restrict to TLSv1.2 TLSv1.3.`,
            quickFix: {
              title: "Enforce ssl_protocols TLSv1.2 TLSv1.3;",
              startOffset: s,
              endOffset: e,
              replacement: "ssl_protocols TLSv1.2 TLSv1.3;",
            },
          }),
        );
      }
    }
  }

  // Server-block level checks
  const hasGlobalTokensOff = /\bserver_tokens\s+off\s*;/i.test(content);
  const hasGlobalTokensOn = /\bserver_tokens\s+on\s*;/i.test(content);
  const hasGlobalLimitReq = /\blimit_req\s+/i.test(content);

  for (const blk of serverBlocks) {
    const body = blk.bodyText;
    const listensPort80 = /\blisten\s+(?:0\.0\.0\.0:|\[::\]:)?80\b(?![0-9])/i.test(body);
    const listensTls = /\blisten\s+[^;]*\b(?:443|ssl)\b/i.test(body);
    const hasHttpsRedirect = /\breturn\s+30[18]\s+https:\/\//i.test(body);
    const hasProxyPass = /\bproxy_pass\b/i.test(body);

    // Pure HTTP->HTTPS redirect block is clean on its own
    const isRedirectOnlyBlock = listensPort80 && !listensTls && hasHttpsRedirect && !hasProxyPass;

    // PRX003: Cleartext HTTP port 80 serving traffic without HTTPS redirect
    if (listensPort80 && !hasHttpsRedirect) {
      findings.push(
        makeFinding({
          ruleId: "PRX003",
          filePath,
          lineIndex,
          startOffset: blk.headerStart,
          endOffset: blk.headerEnd,
          message: "Nginx server block listens on cleartext port 80 without redirecting to HTTPS (return 301 https://...).",
        }),
      );
    }

    // PRX001: Exposed stub_status or /admin location without allow 127.0.0.1 + deny all
    if (/\bstub_status\s+on\s*;/i.test(body) || /location\s+[^\n{]*\/(?:admin|metrics|status|internal)\b/i.test(body)) {
      const hasLoopbackAllow = /\ballow\s+(?:127\.0\.0\.1|::1)\s*;/i.test(body);
      const hasDenyAll = /\bdeny\s+all\s*;/i.test(body);
      if (!hasLoopbackAllow || !hasDenyAll) {
        findings.push(
          makeFinding({
            ruleId: "PRX001",
            filePath,
            lineIndex,
            startOffset: blk.headerStart,
            endOffset: blk.headerEnd,
            message: "Nginx exposes an admin/status endpoint without 'allow 127.0.0.1; deny all;' access controls.",
          }),
        );
      }
    }

    if (isRedirectOnlyBlock) continue;

    // PRX005: Missing HSTS header
    if (!/\bStrict-Transport-Security\b/i.test(body) && !/\bStrict-Transport-Security\b/i.test(content)) {
      findings.push(
        makeFinding({
          ruleId: "PRX005",
          filePath,
          lineIndex,
          startOffset: blk.headerStart,
          endOffset: blk.headerEnd,
          message: "Nginx server block is missing the Strict-Transport-Security (HSTS) response header.",
        }),
      );
    }

    // PRX006: Missing X-Content-Type-Options or X-Frame-Options
    const hasNoSniff = /\bX-Content-Type-Options\b/i.test(body) || /\bX-Content-Type-Options\b/i.test(content);
    const hasFrameOpts = /\bX-Frame-Options\b/i.test(body) || /\bX-Frame-Options\b/i.test(content);
    if (!hasNoSniff || !hasFrameOpts) {
      findings.push(
        makeFinding({
          ruleId: "PRX006",
          filePath,
          lineIndex,
          startOffset: blk.headerStart,
          endOffset: blk.headerEnd,
          message: "Nginx server block is missing X-Content-Type-Options ('nosniff') and/or X-Frame-Options ('DENY') headers.",
        }),
      );
    }

    // PRX008: Missing server_tokens off (if not already flagged via server_tokens on)
    if (!hasGlobalTokensOff && !hasGlobalTokensOn) {
      findings.push(
        makeFinding({
          ruleId: "PRX008",
          filePath,
          lineIndex,
          startOffset: blk.headerStart,
          endOffset: blk.headerEnd,
          message: "Nginx does not disable version disclosure (add 'server_tokens off;').",
        }),
      );
    }

    // PRX014: TLS block missing explicit ssl_protocols
    if (listensTls && !/\bssl_protocols\b/i.test(body) && !/\bssl_protocols\b/i.test(content)) {
      findings.push(
        makeFinding({
          ruleId: "PRX014",
          filePath,
          lineIndex,
          startOffset: blk.headerStart,
          endOffset: blk.headerEnd,
          message: "Nginx HTTPS server block does not explicitly restrict ssl_protocols to TLSv1.2 TLSv1.3.",
        }),
      );
    }

    // PRX016: Reverse proxy without limit_req rate limiting
    if (hasProxyPass && !/\blimit_req\s+/i.test(body) && !hasGlobalLimitReq) {
      findings.push(
        makeFinding({
          ruleId: "PRX016",
          filePath,
          lineIndex,
          startOffset: blk.headerStart,
          endOffset: blk.headerEnd,
          message: "Nginx reverse proxy server block does not configure rate limiting (limit_req).",
        }),
      );
    }
  }

  return findings;
}

// ============================================================================
// PUBLIC DISPATCHER
// ============================================================================

export function detectProxyFlavor(
  filePath: string,
  content: string,
): "caddy" | "traefik-yaml" | "traefik-toml" | "nginx" {
  const lower = filePath.toLowerCase();
  if (/caddyfile|\.caddy(?:file)?$/i.test(lower)) return "caddy";
  if (/nginx|default\.conf$|\.nginx\.conf$/i.test(lower)) return "nginx";
  if (/\.toml$/i.test(lower)) return "traefik-toml";
  if (/\.ya?ml$/i.test(lower)) return "traefik-yaml";

  // Content heuristics
  if (/^\s*\[(?:api|entryPoints|providers|serversTransport|tls|http)(?:\.[^\]]+)?\]/im.test(content)) {
    return "traefik-toml";
  }
  if (
    /^\s*(?:entryPoints|providers|serversTransport)\s*:/im.test(content) ||
    (/^\s*(?:api|http|tls)\s*:/im.test(content) &&
      /\b(?:exposedByDefault|insecureSkipVerify|redirections|minVersion|basicAuth|rateLimit|routers|middlewares|insecure)\b/i.test(content)) ||
    /--(?:api\.insecure|providers\.docker\.|serversTransport\.|entrypoints\.)/i.test(content)
  ) {
    return "traefik-yaml";
  }
  if (looksLikeNginxConf(content)) {
    return "nginx";
  }
  return "caddy";
}

export function auditProxyConfig(filePath: string, content: string): Finding[] {
  const flavor = detectProxyFlavor(filePath, content);
  if (flavor === "caddy") return auditCaddyfile(filePath, content);
  if (flavor === "nginx") return auditNginxConf(filePath, content);
  if (flavor === "traefik-toml") return auditTraefikToml(filePath, content);
  return auditTraefikYaml(filePath, content);
}
