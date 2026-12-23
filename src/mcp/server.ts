import * as fs from "node:fs";
import * as path from "node:path";
import { auditContent, auditWorkspaceDirectory } from "../engine/auditor";
import { AuditOptions, AuditResult, RuleCategory, Severity } from "../engine/types";
import { RULE_CATALOG } from "../rules/catalog";

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

export interface McpServerOptions {
  version: string;
  proEnabled?: boolean;
}

const VALID_CATEGORIES = new Set<RuleCategory>(["mcp", "n8n", "docker", "proxy"]);
const VALID_SEVERITIES = new Set<Severity>(["error", "warning", "info"]);

const MCP_TOOLS = [
  {
    name: "stackguard_audit_content",
    description:
      "Audit raw configuration content (mcp.json, n8n workflow JSON, docker-compose.yml, Caddyfile, or traefik.yml/toml) 100% locally with zero network egress. Returns a 0-100 health score and line-accurate security findings with CWE/SOC2/ISO27001/DORA references and remediations.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["filePath", "content"],
      properties: {
        filePath: {
          type: "string",
          description:
            "Virtual or real filename used to detect the config format (e.g. 'mcp.json', 'workflow.n8n.json', 'docker-compose.yml', 'Caddyfile', 'traefik.yml').",
        },
        content: {
          type: "string",
          description: "Raw text content of the configuration file to audit locally.",
        },
        minimumSeverity: {
          type: "string",
          enum: ["error", "warning", "info"],
          description: "Minimum finding severity to include (default: 'info').",
        },
        disabledRules: {
          type: "array",
          items: { type: "string" },
          description: "Optional list of rule IDs to suppress (e.g. ['DKR012', 'N8N015']).",
        },
      },
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "stackguard_audit_workspace",
    description:
      "Discover and audit all supported MCP, n8n, Docker Compose, Caddyfile, and Traefik configuration files inside a local workspace directory with zero egress.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["directory"],
      properties: {
        directory: {
          type: "string",
          description: "Path to the local directory to scan (defaults to current working directory if '.').",
        },
        minimumSeverity: {
          type: "string",
          enum: ["error", "warning", "info"],
          description: "Minimum finding severity to include (default: 'info').",
        },
        disabledRules: {
          type: "array",
          items: { type: "string" },
          description: "Optional list of rule IDs to suppress.",
        },
      },
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "stackguard_list_rules",
    description:
      "List StackGuard static security rules across MCP, n8n, Docker Compose, and Caddy/Traefik stacks, optionally filtered by category, severity, or tier.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        category: {
          type: "string",
          enum: ["mcp", "n8n", "docker", "proxy"],
          description: "Filter by stack category.",
        },
        severity: {
          type: "string",
          enum: ["error", "warning", "info"],
          description: "Filter by rule severity.",
        },
        tier: {
          type: "string",
          enum: ["free", "pro"],
          description: "Filter by rule tier.",
        },
      },
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "stackguard_explain_rule",
    description:
      "Get full documentation, remediation guidance, CWE, and SOC 2 / ISO 27001 / DORA compliance mappings for a specific StackGuard rule ID (e.g. MCP001, N8N002, DKR001, PRX001).",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["ruleId"],
      properties: {
        ruleId: {
          type: "string",
          description: "StackGuard rule ID (case-insensitive, e.g. 'MCP001', 'DKR001').",
        },
      },
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
] as const;

function parseAuditOptions(args: Record<string, unknown>, proEnabled: boolean): AuditOptions {
  const opts: AuditOptions = { proEnabled };
  if (typeof args.minimumSeverity === "string" && VALID_SEVERITIES.has(args.minimumSeverity as Severity)) {
    opts.minimumSeverity = args.minimumSeverity as Severity;
  }
  if (Array.isArray(args.disabledRules)) {
    opts.disabledRules = args.disabledRules.filter((x): x is string => typeof x === "string");
  }
  return opts;
}

function summarizeResults(results: AuditResult[], proEnabled: boolean) {
  let errors = 0;
  let warnings = 0;
  let infos = 0;
  let suppressedProCount = 0;
  const suppressedIdSet = new Set<string>();
  for (const r of results) {
    suppressedProCount += r.suppressedProCount;
    for (const id of r.suppressedProRuleIds ?? []) suppressedIdSet.add(id);
    for (const f of r.findings) {
      if (f.severity === "error") errors++;
      else if (f.severity === "warning") warnings++;
      else infos++;
    }
  }
  const suppressedProRuleIds = [...suppressedIdSet].sort();
  const avgScore =
    results.length > 0
      ? Math.round(results.reduce((sum, r) => sum + r.score, 0) / results.length)
      : 100;
  const sampleIds = suppressedProRuleIds.slice(0, 5);
  const remaining = suppressedProRuleIds.length - sampleIds.length;
  const idLabel =
    sampleIds.length > 0
      ? ` (${sampleIds.join(", ")}${remaining > 0 ? `, +${remaining} more` : ""})`
      : "";
  return {
    filesAudited: results.length,
    averageScore: avgScore,
    errors,
    warnings,
    infos,
    suppressedProCount,
    suppressedProRuleIds,
    mode: proEnabled ? "pro" : "free-offline",
    ...(suppressedProCount > 0 && !proEnabled
      ? {
          proHint: `${suppressedProCount} additional Pro finding(s) detected${idLabel}. Unlock all ${RULE_CATALOG.length} rules, CI SARIF & client PDF ($29 Solo / $39.20 Team FOUNDING -20%, one-time) at https://stackguard.oriancy.com/?s=mcp&discount_code=FOUNDING#pricing or set STACKGUARD_LICENSE_KEY.`,
        }
      : {}),
  };
}

function formatAuditResultText(results: AuditResult[], proEnabled: boolean): string {
  const summary = summarizeResults(results, proEnabled);
  if (results.length === 0) {
    return `StackGuard Local Audit (${summary.mode}) — 0 file(s) audited — nothing was checked, so no score. Pass an MCP config, n8n export, Docker Compose or Caddy/Traefik file.`;
  }
  const lines: string[] = [
    `StackGuard Local Audit (${summary.mode}) — ${summary.filesAudited} file(s), avg score ${summary.averageScore}/100, ${summary.errors} error(s), ${summary.warnings} warning(s), ${summary.infos} info(s).`,
  ];
  for (const r of results) {
    lines.push(`\n${r.filePath} [${r.targetType}] — ${r.score}/100 (${r.findings.length} finding(s))`);
    for (const f of r.findings) {
      const cwe = f.compliance?.cwe ? ` (${f.compliance.cwe})` : "";
      lines.push(`  L${f.line}:${f.column} [${f.severity.toUpperCase()}] ${f.ruleId}${cwe}: ${f.message}`);
      lines.push(`    Fix: ${f.remediation}`);
    }
  }
  if (summary.proHint) {
    lines.push(`\nNote: ${summary.proHint}`);
  }
  return lines.join("\n");
}

function executeToolCall(
  name: string,
  rawArgs: Record<string, unknown>,
  proEnabled: boolean,
): { content: Array<{ type: "text"; text: string }>; structuredContent?: unknown; isError?: boolean } {
  if (name === "stackguard_audit_content") {
    const filePath = typeof rawArgs.filePath === "string" ? rawArgs.filePath.trim() : "";
    const content = typeof rawArgs.content === "string" ? rawArgs.content : "";
    if (!filePath || content.length === 0) {
      return {
        isError: true,
        content: [{ type: "text", text: "Both 'filePath' and non-empty 'content' are required." }],
      };
    }
    const result = auditContent(filePath, content, parseAuditOptions(rawArgs, proEnabled));
    const summary = summarizeResults([result], proEnabled);
    return {
      content: [{ type: "text", text: formatAuditResultText([result], proEnabled) }],
      structuredContent: { summary, result },
    };
  }

  if (name === "stackguard_audit_workspace") {
    const dir = typeof rawArgs.directory === "string" && rawArgs.directory.trim() ? rawArgs.directory.trim() : ".";
    const absDir = path.resolve(dir);
    if (!fs.existsSync(absDir) || !fs.statSync(absDir).isDirectory()) {
      return {
        isError: true,
        content: [{ type: "text", text: `Directory not found: ${absDir}` }],
      };
    }
    const results = auditWorkspaceDirectory(absDir, parseAuditOptions(rawArgs, proEnabled));
    const summary = summarizeResults(results, proEnabled);
    return {
      content: [{ type: "text", text: formatAuditResultText(results, proEnabled) }],
      structuredContent: { summary, results },
    };
  }

  if (name === "stackguard_list_rules") {
    const category =
      typeof rawArgs.category === "string" && VALID_CATEGORIES.has(rawArgs.category as RuleCategory)
        ? (rawArgs.category as RuleCategory)
        : undefined;
    const severity =
      typeof rawArgs.severity === "string" && VALID_SEVERITIES.has(rawArgs.severity as Severity)
        ? (rawArgs.severity as Severity)
        : undefined;
    const tier = rawArgs.tier === "free" || rawArgs.tier === "pro" ? rawArgs.tier : undefined;

    const rules = RULE_CATALOG.filter(
      (r) =>
        (!category || r.category === category) &&
        (!severity || r.severity === severity) &&
        (!tier || r.tier === tier),
    );
    const text = rules
      .map((r) => `${r.id} [${r.category}] [${r.severity}] [${r.tier}] ${r.title}`)
      .join("\n");
    return {
      content: [{ type: "text", text: `${rules.length} rule(s):\n${text}` }],
      structuredContent: { count: rules.length, rules },
    };
  }

  if (name === "stackguard_explain_rule") {
    const id = typeof rawArgs.ruleId === "string" ? rawArgs.ruleId.trim().toUpperCase() : "";
    const rule = RULE_CATALOG.find((r) => r.id.toUpperCase() === id);
    if (!rule) {
      return {
        isError: true,
        content: [{ type: "text", text: `Unknown StackGuard rule ID: ${id || "(empty)"}` }],
      };
    }
    const text = [
      `${rule.id} — ${rule.title}`,
      `Category: ${rule.category} | Severity: ${rule.severity} | Tier: ${rule.tier}`,
      `Description: ${rule.description}`,
      `Remediation: ${rule.remediation}`,
      `Compliance: CWE=${rule.compliance.cwe ?? "N/A"} | SOC2=${(rule.compliance.soc2 ?? []).join(", ") || "N/A"} | ISO27001=${(rule.compliance.iso27001 ?? []).join(", ") || "N/A"} | DORA=${(rule.compliance.dora ?? []).join(", ") || "N/A"}`,
      `Docs: ${rule.helpUri}`,
    ].join("\n");
    return {
      content: [{ type: "text", text }],
      structuredContent: { rule },
    };
  }

  return {
    isError: true,
    content: [{ type: "text", text: `Unknown tool: ${name}` }],
  };
}

export function handleMcpMessage(
  msg: JsonRpcRequest,
  options: McpServerOptions,
): JsonRpcResponse | null {
  const id = msg.id ?? null;
  const method = msg.method;

  // Notifications carry no id and expect no JSON-RPC response
  if (method && method.startsWith("notifications/") && msg.id === undefined) {
    return null;
  }

  if (method === "initialize") {
    const clientProtocol =
      typeof msg.params?.protocolVersion === "string" && msg.params.protocolVersion.trim()
        ? msg.params.protocolVersion.trim()
        : "2025-03-26";
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: clientProtocol,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: {
          name: "stackguard",
          version: options.version,
        },
        instructions:
          "StackGuard runs 100% locally with zero egress. Use stackguard_audit_content or stackguard_audit_workspace to audit mcp.json, n8n workflows, Docker Compose, Caddyfile, and Traefik configurations.",
      },
    };
  }

  if (method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: { tools: MCP_TOOLS },
    };
  }

  if (method === "tools/call") {
    const toolName = typeof msg.params?.name === "string" ? msg.params.name : "";
    const toolArgs =
      msg.params?.arguments && typeof msg.params.arguments === "object" && !Array.isArray(msg.params.arguments)
        ? (msg.params.arguments as Record<string, unknown>)
        : {};
    if (!toolName) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: "Missing required params.name" },
      };
    }
    const callResult = executeToolCall(toolName, toolArgs, Boolean(options.proEnabled));
    return { jsonrpc: "2.0", id, result: callResult };
  }

  if (msg.id === undefined) {
    return null;
  }

  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${String(method ?? "")}` },
  };
}

export function runMcpStdioServer(options: McpServerOptions): Promise<void> {
  return new Promise((resolve) => {
    let buffer = "";
    const writeResponse = (resp: JsonRpcResponse) => {
      process.stdout.write(`${JSON.stringify(resp)}\n`);
    };

    const processJsonText = (raw: string) => {
      const trimmed = raw.trim();
      if (!trimmed) return;
      let parsed: JsonRpcRequest;
      try {
        parsed = JSON.parse(trimmed) as JsonRpcRequest;
      } catch {
        writeResponse({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error: invalid JSON" },
        });
        return;
      }
      const resp = handleMcpMessage(parsed, options);
      if (resp) writeResponse(resp);
    };

    const drainBuffer = () => {
      while (buffer.length > 0) {
        // Support optional Content-Length framing as well as standard newline-delimited JSON
        if (/^Content-Length:/i.test(buffer)) {
          const headerEnd = buffer.indexOf("\r\n\r\n");
          if (headerEnd === -1) return;
          const header = buffer.slice(0, headerEnd);
          const match = /Content-Length:\s*(\d+)/i.exec(header);
          if (!match) {
            buffer = buffer.slice(headerEnd + 4);
            continue;
          }
          const len = Number.parseInt(match[1], 10);
          const bodyStart = headerEnd + 4;
          if (Buffer.byteLength(buffer.slice(bodyStart), "utf8") < len) return;
          const bodyBuf = Buffer.from(buffer.slice(bodyStart), "utf8");
          const jsonText = bodyBuf.subarray(0, len).toString("utf8");
          buffer = bodyBuf.subarray(len).toString("utf8");
          processJsonText(jsonText);
          continue;
        }

        const nl = buffer.indexOf("\n");
        if (nl === -1) return;
        const line = buffer.slice(0, nl);
        buffer = buffer.slice(nl + 1);
        processJsonText(line);
      }
    };

    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (chunk: string) => {
      buffer += chunk;
      drainBuffer();
    });
    process.stdin.on("end", () => {
      if (buffer.trim()) {
        processJsonText(buffer);
        buffer = "";
      }
      resolve();
    });
    process.stdin.resume();
  });
}
