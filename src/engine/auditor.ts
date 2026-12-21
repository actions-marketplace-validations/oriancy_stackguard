import * as fs from "node:fs";
import * as path from "node:path";
import { computeHealthScore, detectTargetType, meetsMinimumSeverity } from "./textUtils";
import { AuditOptions, AuditResult, Finding, RuleCategory } from "./types";
import { getRulesByCategory } from "../rules/catalog";
import { auditMcp } from "../rules/mcpRules";
import { auditN8n } from "../rules/n8nRules";
import { auditDockerCompose } from "../rules/dockerRules";
import { auditProxyConfig } from "../rules/proxyRules";

const IGNORED_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  "out",
  ".next",
  ".nuxt",
  ".wrangler",
  "coverage",
  ".venv",
  "venv",
  "__pycache__",
  "vendor",
]);

export function auditContent(
  filePath: string,
  content: string,
  options: AuditOptions = {},
): AuditResult {
  const start = Date.now();
  const targetType = detectTargetType(filePath, content);
  if (targetType === "unknown") {
    return {
      filePath,
      targetType: "unknown",
      findings: [],
      suppressedProCount: 0,
      suppressedProRuleIds: [],
      score: 100,
      ruleCountEvaluated: 0,
      durationMs: Date.now() - start,
    };
  }

  let rawFindings: Finding[] = [];
  if (targetType === "mcp") {
    rawFindings = auditMcp(filePath, content);
  } else if (targetType === "n8n") {
    rawFindings = auditN8n(filePath, content);
  } else if (targetType === "docker") {
    rawFindings = auditDockerCompose(filePath, content);
  } else if (targetType === "proxy") {
    rawFindings = auditProxyConfig(filePath, content);
  }

  const proEnabled = options.proEnabled ?? false;
  const disabled = new Set((options.disabledRules ?? []).map((r) => r.toUpperCase()));
  const minSev = options.minimumSeverity ?? "info";

  let suppressedProCount = 0;
  const suppressedProRuleSet = new Set<string>();
  const filtered: Finding[] = [];

  for (const f of rawFindings) {
    if (disabled.has(f.ruleId.toUpperCase())) continue;
    if (f.tier === "pro" && !proEnabled) {
      suppressedProCount++;
      suppressedProRuleSet.add(f.ruleId);
      continue;
    }
    if (!meetsMinimumSeverity(f.severity, minSev)) continue;
    filtered.push(f);
  }

  // Deterministic ordering by line, column, ruleId
  filtered.sort((a, b) => a.line - b.line || a.column - b.column || a.ruleId.localeCompare(b.ruleId));

  const categoryRules = getRulesByCategory(targetType as RuleCategory);
  const evaluated = proEnabled
    ? categoryRules.length
    : categoryRules.filter((r) => r.tier === "free").length;

  return {
    filePath,
    targetType,
    findings: filtered,
    suppressedProCount,
    suppressedProRuleIds: [...suppressedProRuleSet].sort(),
    score: computeHealthScore(filtered),
    ruleCountEvaluated: evaluated,
    durationMs: Date.now() - start,
  };
}

const MAX_SNIFFED_JSON_BYTES = 5 * 1024 * 1024;

/** n8n names exports after the workflow ("Lead sync.json"), so the file name alone cannot identify them. */
function isN8nExport(filePath: string): boolean {
  if (!filePath.toLowerCase().endsWith(".json")) return false;
  try {
    if (fs.statSync(filePath).size > MAX_SNIFFED_JSON_BYTES) return false;
    return detectTargetType(filePath, fs.readFileSync(filePath, "utf8")) === "n8n";
  } catch {
    return false;
  }
}

export function discoverAuditableFiles(rootDir: string, maxDepth = 6): string[] {
  const results: string[] = [];

  function walk(dir: string, depth: number): void {
    if (depth > maxDepth) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        // Allow .cursor, .vscode, .windsurf, .claude but skip other hidden dirs
        if (
          entry.name.startsWith(".") &&
          ![".cursor", ".vscode", ".windsurf", ".claude"].includes(entry.name)
        ) {
          continue;
        }
        walk(fullPath, depth + 1);
      } else if (entry.isFile()) {
        if (detectTargetType(fullPath) !== "unknown" || isN8nExport(fullPath)) {
          results.push(fullPath);
        }
      }
    }
  }

  walk(rootDir, 0);
  results.sort();
  return results;
}

export function auditWorkspaceDirectory(
  rootDir: string,
  options: AuditOptions = {},
): AuditResult[] {
  const files = discoverAuditableFiles(rootDir);
  const results: AuditResult[] = [];
  for (const filePath of files) {
    try {
      const content = fs.readFileSync(filePath, "utf8");
      const res = auditContent(filePath, content, options);
      if (res.targetType !== "unknown") {
        results.push(res);
      }
    } catch {
      // Skip unreadable file safely
    }
  }
  return results;
}
