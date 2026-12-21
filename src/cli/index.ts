import * as fs from "node:fs";
import * as path from "node:path";
import { auditContent, auditWorkspaceDirectory } from "../engine/auditor";
import { AuditOptions, AuditResult, Severity } from "../engine/types";
import { buildComplianceMarkdownReport } from "../exporters/complianceReport";
import { buildHtmlAuditReport } from "../exporters/htmlReport";
import { buildSarifReport } from "../exporters/sarifExporter";
import { validatePolarLicense } from "../licensing/polarLicense";
import { runMcpStdioServer } from "../mcp/server";
import { RULE_CATALOG } from "../rules/catalog";
import { resolvePackageVersion } from "../version";

interface CliArgs {
  targets: string[];
  format: "text" | "json" | "sarif" | "markdown" | "html";
  outFile?: string;
  sarifOut?: string;
  markdownOut?: string;
  htmlOut?: string;
  jsonOut?: string;
  clientName?: string;
  agencyName?: string;
  configPath?: string;
  failOn: "none" | "warning" | "error";
  licenseKey?: string;
  offlineFree: boolean;
  mcpMode: boolean;
  listRules: boolean;
  version: boolean;
  help: boolean;
}

interface RulesetConfig {
  disabledRules?: string[];
  minimumSeverity?: Severity;
}

function parseArgs(argv: string[]): CliArgs {
  const args: CliArgs = {
    targets: [],
    format: "text",
    failOn: "error",
    licenseKey: process.env.STACKGUARD_LICENSE_KEY,
    offlineFree: false,
    mcpMode: false,
    listRules: false,
    version: false,
    help: false,
  };

  let consumedSubcommand = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "-h" || a === "--help") args.help = true;
    else if (a === "-v" || a === "--version") args.version = true;
    else if (a === "--list-rules") args.listRules = true;
    else if (a === "--free") args.offlineFree = true;
    else if (a === "--mcp" || (i === 0 && a === "mcp")) args.mcpMode = true;
    else if (a === "--format" && argv[i + 1]) {
      const f = argv[++i];
      if (f === "text" || f === "json" || f === "sarif" || f === "markdown" || f === "html") {
        args.format = f;
      }
    } else if (a === "--out" && argv[i + 1]) {
      args.outFile = argv[++i];
    } else if (a === "--sarif-out" && argv[i + 1]) {
      args.sarifOut = argv[++i];
    } else if (a === "--markdown-out" && argv[i + 1]) {
      args.markdownOut = argv[++i];
    } else if (a === "--html-out" && argv[i + 1]) {
      args.htmlOut = argv[++i];
    } else if (a === "--client" && argv[i + 1]) {
      args.clientName = argv[++i];
    } else if (a === "--agency" && argv[i + 1]) {
      args.agencyName = argv[++i];
    } else if (a === "--json-out" && argv[i + 1]) {
      args.jsonOut = argv[++i];
    } else if ((a === "--config" || a === "-c") && argv[i + 1]) {
      args.configPath = argv[++i];
    } else if (a === "--fail-on" && argv[i + 1]) {
      const s = argv[++i];
      if (s === "none" || s === "warning" || s === "error") args.failOn = s;
    } else if ((a === "--license" || a === "--license-key") && argv[i + 1]) {
      args.licenseKey = argv[++i];
    } else if (!a.startsWith("-")) {
      if (!consumedSubcommand && args.targets.length === 0 && a === "scan") {
        const hasLaterPositional = argv.slice(i + 1).some((tok, idx, rest) => {
          if (tok.startsWith("-")) return false;
          const prev = idx > 0 ? rest[idx - 1] : "";
          const takesVal = [
            "--format",
            "--out",
            "--sarif-out",
            "--markdown-out",
            "--html-out",
            "--client",
            "--agency",
            "--json-out",
            "--config",
            "-c",
            "--fail-on",
            "--license",
            "--license-key",
          ].includes(prev);
          return !takesVal;
        });
        if (hasLaterPositional || !fs.existsSync(path.resolve(a))) {
          consumedSubcommand = true;
          continue;
        }
      }
      args.targets.push(a);
    }
  }
  if (args.targets.length === 0) {
    args.targets.push(".");
  }
  return args;
}

function loadRulesetConfig(configPath: string): RulesetConfig {
  const absPath = path.resolve(configPath);
  if (!fs.existsSync(absPath)) {
    throw new Error(`StackGuard: Config file not found: ${absPath}`);
  }
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(fs.readFileSync(absPath, "utf8")) as Record<string, unknown>;
  } catch (err) {
    throw new Error(
      `StackGuard: Invalid JSON in config file ${absPath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`StackGuard: Config file must contain a JSON object: ${absPath}`);
  }

  const rawDisabled = parsed.disabledRules ?? parsed["stackguard.disabledRules"];
  let disabledRules: string[] | undefined;
  if (rawDisabled !== undefined) {
    if (!Array.isArray(rawDisabled) || !rawDisabled.every((x) => typeof x === "string")) {
      throw new Error(`StackGuard: disabledRules must be an array of rule ID strings in ${absPath}`);
    }
    disabledRules = rawDisabled as string[];
  }

  const rawMinSev = parsed.minimumSeverity ?? parsed["stackguard.minimumSeverity"];
  let minimumSeverity: Severity | undefined;
  if (rawMinSev !== undefined) {
    if (rawMinSev !== "info" && rawMinSev !== "warning" && rawMinSev !== "error") {
      throw new Error(
        `StackGuard: minimumSeverity must be "info", "warning", or "error" in ${absPath}`,
      );
    }
    minimumSeverity = rawMinSev;
  }

  return { disabledRules, minimumSeverity };
}

function printHelp(version: string): void {
  console.log(`StackGuard CLI v${version} — 100% Local MCP, n8n, Docker & Caddy/Traefik Security Auditor

Usage:
  stackguard [scan] [path ...] [options]
  stackguard --mcp [--license <key>]        Run as a local zero-egress stdio MCP server

Options:
  --mcp                                     Start local JSON-RPC 2.0 stdio MCP server (Cursor / Claude Code / Windsurf)
  --format <text|json|sarif|markdown|html>  Output format (default: text; sarif/markdown require Pro license)
  --out <file>                              Write primary output to file instead of stdout
  --html-out <file>                         Write client-ready executive HTML print-PDF audit report
  --client <name>                           Client / workspace name displayed on the HTML executive report
  --agency <name>                           Agency / auditor name displayed on the HTML executive report
  --sarif-out <file>                        Also write SARIF 2.1.0 report in the same pass (Pro)
  --markdown-out <file>                     Also write SOC 2/ISO/DORA Markdown dossier in the same pass (Pro)
  --json-out <file>                         Also write JSON findings report in the same pass
  -c, --config <ruleset.json>               Load ruleset JSON (supports disabledRules & minimumSeverity)
  --fail-on <error|warning|none>            Exit code 1 threshold (default: error)
  --license <key>                           Polar.sh Pro license key (or env STACKGUARD_LICENSE_KEY)
  --free                                    Run 25 free critical rules strictly offline
  --list-rules                              List all ${RULE_CATALOG.length} built-in rules
  -v, --version                             Print StackGuard CLI version
  -h, --help                                Show this help
`);
}

function buildStackGuardTip(hasFindings = true): string {
  const reportHint = hasFindings
    ? "Export a white-label client HTML/PDF report: `stackguard scan . --html-out audit.html` · "
    : "";
  return (
    `Tip: ${reportHint}0-upload browser checker → https://stackguard.oriancy.com/checker.html\n` +
    `Open source (MIT) — star or file rule requests: https://github.com/oriancy/stackguard`
  );
}

function formatText(results: AuditResult[], baseDir: string, proEnabled: boolean): string {
  const lines: string[] = [];
  let total = 0;
  let errorCount = 0;
  let warningCount = 0;
  let totalSuppressedPro = 0;
  const suppressedIds = new Set<string>();
  for (const r of results) {
    const rel = path.relative(baseDir, r.filePath) || r.filePath;
    totalSuppressedPro += r.suppressedProCount ?? 0;
    for (const id of r.suppressedProRuleIds ?? []) suppressedIds.add(id);
    const proTag =
      !proEnabled && (r.suppressedProCount ?? 0) > 0
        ? ` · +${r.suppressedProCount} Pro`
        : "";
    lines.push(`\n${rel} [${r.targetType.toUpperCase()}] — Score ${r.score}/100 (${r.findings.length} finding(s)${proTag})`);
    for (const f of r.findings) {
      total++;
      if (f.severity === "error") errorCount++;
      else if (f.severity === "warning") warningCount++;
      lines.push(`  ${f.line}:${f.column}  ${f.severity.toUpperCase().padEnd(7)}  ${f.ruleId}  ${f.message}`);
    }
  }
  if (results.length === 0) {
    lines.push(
      `\nSummary: 0 file(s) audited — nothing was checked, so no score. Pass an MCP config, n8n export, Docker Compose or Caddy/Traefik file.`,
    );
  } else {
    const avgScore = Math.round(results.reduce((sum, r) => sum + r.score, 0) / results.length);
    lines.push(
      `\nSummary: ${results.length} file(s) audited, ${total} finding(s) (${errorCount} error, ${warningCount} warning) · Avg score ${avgScore}/100.`,
    );
  }
  if (!proEnabled && totalSuppressedPro > 0) {
    const allIds = [...suppressedIds].sort();
    const sampleIds = allIds.slice(0, 5);
    const remaining = allIds.length - sampleIds.length;
    let idSuffix = "";
    if (sampleIds.length > 0) {
      const listText = `${sampleIds.join(", ")}${remaining > 0 ? `, +${remaining} more` : ""}`;
      idSuffix =
        totalSuppressedPro !== allIds.length
          ? ` (across ${allIds.length} rules: ${listText})`
          : ` (${listText})`;
    }
    lines.push(
      `+${totalSuppressedPro} Pro checks available${idSuffix} — unlock all ${RULE_CATALOG.length} rules: https://stackguard.oriancy.com/?s=cli&discount_code=FOUNDING#pricing`,
    );
  }
  lines.push(buildStackGuardTip(total > 0));
  return lines.join("\n");
}

function writeOutFile(targetPath: string, content: string): void {
  const abs = path.resolve(targetPath);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content, "utf8");
}

async function main(): Promise<void> {
  const version = resolvePackageVersion();
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    printHelp(version);
    return;
  }
  if (args.version) {
    console.log(version);
    return;
  }

  if (args.listRules) {
    for (const r of RULE_CATALOG) {
      console.log(`${r.id}  [${r.category.padEnd(6)}] [${r.severity.padEnd(7)}] [${r.tier.padEnd(4)}]  ${r.title}`);
    }
    return;
  }

  let ruleset: RulesetConfig = {};
  if (args.configPath) {
    ruleset = loadRulesetConfig(args.configPath);
  }

  let proEnabled = false;
  if (!args.offlineFree && args.licenseKey) {
    const validation = await validatePolarLicense(args.licenseKey);
    if (!validation.valid) {
      console.error(`StackGuard: License key validation failed (HTTP ${validation.statusCode}).`);
      process.exit(2);
    }
    proEnabled = true;
  }

  if (args.mcpMode) {
    await runMcpStdioServer({ version, proEnabled });
    return;
  }

  const requiresPro =
    args.format === "sarif" ||
    args.format === "markdown" ||
    Boolean(args.sarifOut) ||
    Boolean(args.markdownOut);

  if (requiresPro && !proEnabled) {
    console.error(
      `StackGuard: SARIF/Markdown exports require a valid StackGuard Pro license key (--license or STACKGUARD_LICENSE_KEY).`,
    );
    process.exit(2);
  }

  const auditOptions: AuditOptions = {
    proEnabled,
    disabledRules: ruleset.disabledRules,
    minimumSeverity: ruleset.minimumSeverity,
  };

  const results: AuditResult[] = [];
  let baseDir = process.cwd();

  for (let idx = 0; idx < args.targets.length; idx++) {
    const absTarget = path.resolve(args.targets[idx]);
    if (!fs.existsSync(absTarget)) {
      console.error(`StackGuard: Target not found: ${absTarget}`);
      process.exit(2);
    }
    const stat = fs.statSync(absTarget);
    if (idx === 0 && args.targets.length === 1) {
      baseDir = stat.isDirectory() ? absTarget : path.dirname(absTarget);
    }
    if (stat.isDirectory()) {
      results.push(...auditWorkspaceDirectory(absTarget, auditOptions));
    } else {
      const content = fs.readFileSync(absTarget, "utf8");
      const single = auditContent(absTarget, content, auditOptions);
      if (single.targetType !== "unknown") {
        results.push(single);
      }
    }
  }

  let output = "";
  if (args.format === "sarif") {
    output = JSON.stringify(buildSarifReport(results, { baseDir, toolVersion: version }), null, 2);
  } else if (args.format === "markdown") {
    output = buildComplianceMarkdownReport(results, {
      workspaceName: args.clientName || path.basename(baseDir),
      baseDir,
      toolVersion: version,
    }).markdown;
  } else if (args.format === "html") {
    output = buildHtmlAuditReport(results, {
      workspaceName: path.basename(baseDir),
      client: args.clientName,
      agency: args.agencyName,
      baseDir,
      toolVersion: version,
      proEnabled,
    }).html;
  } else if (args.format === "json") {
    output = JSON.stringify({ results }, null, 2);
  } else {
    output = formatText(results, baseDir, proEnabled);
  }

  if (args.outFile) {
    writeOutFile(args.outFile, output);
  } else {
    console.log(output);
  }

  if (args.sarifOut) {
    const sarif = JSON.stringify(buildSarifReport(results, { baseDir, toolVersion: version }), null, 2);
    writeOutFile(args.sarifOut, sarif);
  }
  if (args.markdownOut) {
    const md = buildComplianceMarkdownReport(results, {
      workspaceName: args.clientName || path.basename(baseDir),
      baseDir,
      toolVersion: version,
    }).markdown;
    writeOutFile(args.markdownOut, md);
  }
  if (args.htmlOut) {
    const htmlReport = buildHtmlAuditReport(results, {
      workspaceName: path.basename(baseDir),
      client: args.clientName,
      agency: args.agencyName,
      baseDir,
      toolVersion: version,
      proEnabled,
    });
    writeOutFile(args.htmlOut, htmlReport.html);
  }
  if (args.jsonOut) {
    writeOutFile(args.jsonOut, JSON.stringify({ results }, null, 2));
  }

  const severities = new Set<Severity>(results.flatMap((r) => r.findings.map((f) => f.severity)));
  if (args.failOn === "error" && severities.has("error")) process.exit(1);
  if (args.failOn === "warning" && (severities.has("error") || severities.has("warning"))) process.exit(1);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(2);
});
