#!/usr/bin/env node
/**
 * Reproducible Empirical Security Benchmark (2026) — StackGuard v0.3.4
 * Scans live public free n8n community templates (api.n8n.io), public GitHub mcp.json configs,
 * and public upstream OSS Docker Compose / Caddyfile stacks using StackGuard's local 74-rule AST engine.
 *
 * Zero raw secret values or PII are ever persisted.
 *
 * Usage:
 *   node scripts/scan-public-benchmark-2026.mjs [--n8n-count 120] [--mcp-count 30] [--out docs/benchmark-2026-real-scan.json]
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const sg = require(path.join(ROOT, "dist", "core.cjs"));

const RULE_TITLES = new Map((sg.RULE_CATALOG || []).map((r) => [r.id, r.title]));

const args = process.argv.slice(2);
function getArg(name, fallback) {
  const idx = args.indexOf(name);
  return idx >= 0 && args[idx + 1] ? args[idx + 1] : fallback;
}

const N8N_TARGET = Math.max(20, Number(getArg("--n8n-count", "120")));
const MCP_TARGET = Math.max(10, Number(getArg("--mcp-count", "30")));
const OUT_PATH = path.resolve(ROOT, getArg("--out", "docs/benchmark-2026-real-scan.json"));
const TIMEOUT_MS = 10_000;

const PUBLIC_INFRA_TARGETS = [
  { id: "gh-n8n-docker-caddy", file: "docker-compose.yml", url: "https://raw.githubusercontent.com/n8n-io/n8n-hosting/main/docker-compose/withPostgresAndWorker/docker-compose.yml" },
  { id: "gh-n8n-docker-basic", file: "docker-compose.yml", url: "https://raw.githubusercontent.com/n8n-io/n8n-hosting/main/docker-compose/withPostgres/docker-compose.yml" },
  { id: "gh-n8n-caddy", file: "Caddyfile", url: "https://raw.githubusercontent.com/n8n-io/n8n-hosting/main/docker-compose/caddy/caddy_config/Caddyfile" },
  { id: "gh-dify-compose", file: "docker-compose.yml", url: "https://raw.githubusercontent.com/langgenius/dify/main/docker/docker-compose.yaml" },
  { id: "gh-flowise-compose", file: "docker-compose.yml", url: "https://raw.githubusercontent.com/FlowiseAI/Flowise/main/docker/docker-compose.yml" },
  { id: "gh-activepieces-compose", file: "docker-compose.yml", url: "https://raw.githubusercontent.com/activepieces/activepieces/main/docker-compose.yml" },
  { id: "gh-openwebui-compose", file: "docker-compose.yml", url: "https://raw.githubusercontent.com/open-webui/open-webui/main/docker-compose.yaml" },
  { id: "gh-langfuse-compose", file: "docker-compose.yml", url: "https://raw.githubusercontent.com/langfuse/langfuse/main/docker-compose.yml" },
  { id: "gh-librechat-compose", file: "docker-compose.yml", url: "https://raw.githubusercontent.com/danny-avila/LibreChat/main/docker-compose.yml" },
  { id: "gh-supabase-compose", file: "docker-compose.yml", url: "https://raw.githubusercontent.com/supabase/supabase/master/docker/docker-compose.yml" },
  { id: "gh-nocodb-compose", file: "docker-compose.yml", url: "https://raw.githubusercontent.com/nocodb/nocodb/develop/docker-compose/2_pg/docker-compose.yml" },
  { id: "gh-metabase-compose", file: "docker-compose.yml", url: "https://raw.githubusercontent.com/metabase/metabase/master/docker-compose.yml" },
  { id: "gh-calcom-compose", file: "docker-compose.yml", url: "https://raw.githubusercontent.com/calcom/docker/main/docker-compose.yml" },
  { id: "gh-twenty-compose", file: "docker-compose.yml", url: "https://raw.githubusercontent.com/twentyhq/twenty/main/packages/twenty-docker/docker-compose.yml" },
  { id: "gh-plausible-compose", file: "docker-compose.yml", url: "https://raw.githubusercontent.com/plausible/community-edition/master/compose.yml" },
  { id: "gh-documenso-compose", file: "docker-compose.yml", url: "https://raw.githubusercontent.com/documenso/documenso/main/docker/production/compose.yml" },
  { id: "gh-formbricks-compose", file: "docker-compose.yml", url: "https://raw.githubusercontent.com/formbricks/formbricks/main/docker/docker-compose.yml" },
  { id: "gh-coolify-compose", file: "docker-compose.yml", url: "https://raw.githubusercontent.com/coollabsio/coolify/v4.x/docker/production/docker-compose.prod.yml" },
  { id: "gh-windmill-compose", file: "docker-compose.yml", url: "https://raw.githubusercontent.com/windmill-labs/windmill/main/docker-compose.yml" },
  { id: "gh-kestra-compose", file: "docker-compose.yml", url: "https://raw.githubusercontent.com/kestra-io/kestra/develop/docker-compose.yml" },
  { id: "gh-plane-compose", file: "docker-compose.yml", url: "https://raw.githubusercontent.com/makeplane/plane/preview/deploy/selfhost/docker-compose.yml" },
  { id: "gh-directus-compose", file: "docker-compose.yml", url: "https://raw.githubusercontent.com/directus/directus/main/docker-compose.yml" },
];

async function fetchText(url) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(url, {
      signal: ctrl.signal,
      headers: { "User-Agent": "StackGuard-Benchmark-2026/0.3.4 (+https://stackguard.oriancy.com)" },
    });
    if (!res.ok) return null;
    return await res.text();
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function fetchJson(url) {
  const txt = await fetchText(url);
  if (!txt) return null;
  try {
    return JSON.parse(txt);
  } catch {
    return null;
  }
}

function summarizeGroup(records) {
  const scanned = records.length;
  const withAnyFinding = records.filter((r) => r.findingsCount > 0).length;
  const withError = records.filter((r) => r.errorCount > 0).length;
  const withWarning = records.filter((r) => r.warningCount > 0).length;
  const totalFindings = records.reduce((a, r) => a + r.findingsCount, 0);
  const totalErrors = records.reduce((a, r) => a + r.errorCount, 0);
  const totalWarnings = records.reduce((a, r) => a + r.warningCount, 0);
  const scores = records.map((r) => r.score).sort((a, b) => a - b);
  const avgScore = scanned ? Math.round((scores.reduce((a, b) => a + b, 0) / scanned) * 10) / 10 : 0;
  const medianScore = scanned ? scores[Math.floor(scanned / 2)] : 0;

  const byRule = new Map();
  for (const r of records) {
    const seenInFile = new Set();
    for (const f of r.rules) {
      const entry = byRule.get(f.ruleId) || {
        ruleId: f.ruleId,
        severity: f.severity,
        title: RULE_TITLES.get(f.ruleId) || f.ruleId,
        occurrences: 0,
        affectedArtifacts: 0,
      };
      entry.occurrences += f.count;
      if (!seenInFile.has(f.ruleId)) {
        entry.affectedArtifacts += 1;
        seenInFile.add(f.ruleId);
      }
      byRule.set(f.ruleId, entry);
    }
  }

  const topRules = [...byRule.values()]
    .map((x) => ({
      ...x,
      affectedPct: scanned ? Math.round((x.affectedArtifacts / scanned) * 1000) / 10 : 0,
    }))
    .sort((a, b) => b.affectedArtifacts - a.affectedArtifacts || b.occurrences - a.occurrences)
    .slice(0, 12);

  return {
    scanned,
    withAnyFinding,
    withAnyFindingPct: scanned ? Math.round((withAnyFinding / scanned) * 1000) / 10 : 0,
    withError,
    withErrorPct: scanned ? Math.round((withError / scanned) * 1000) / 10 : 0,
    withWarning,
    withWarningPct: scanned ? Math.round((withWarning / scanned) * 1000) / 10 : 0,
    totalFindings,
    totalErrors,
    totalWarnings,
    avgScore,
    medianScore,
    topRules,
  };
}

function toRecord(id, sourceType, auditRes) {
  const ruleMap = new Map();
  let errorCount = 0;
  let warningCount = 0;
  let infoCount = 0;
  for (const f of auditRes.findings || []) {
    if (f.severity === "error") errorCount++;
    else if (f.severity === "warning") warningCount++;
    else infoCount++;
    const cur = ruleMap.get(f.ruleId) || {
      ruleId: f.ruleId,
      severity: f.severity,
      title: RULE_TITLES.get(f.ruleId) || f.ruleId,
      count: 0,
    };
    cur.count += 1;
    ruleMap.set(f.ruleId, cur);
  }
  return {
    id,
    sourceType,
    targetType: auditRes.targetType,
    score: auditRes.score,
    findingsCount: (auditRes.findings || []).length,
    errorCount,
    warningCount,
    infoCount,
    rules: [...ruleMap.values()],
  };
}

async function mapWithConcurrency(items, limit, fn) {
  const results = [];
  let idx = 0;
  async function worker() {
    while (idx < items.length) {
      const i = idx++;
      const res = await fn(items[i], i);
      if (res) results.push(res);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, () => worker()));
  return results;
}

function collectPublicMcpUrls(limit) {
  const urls = [];
  const seenRepo = new Set();
  const queries = [
    "filename:mcp.json+mcpServers+npx",
    "filename:.mcp.json+mcpServers+command",
  ];
  for (const q of queries) {
    try {
      const raw = execFileSync(
        "gh",
        ["api", `search/code?q=${q}&per_page=40`, "--jq", ".items[] | [.repository.full_name, .html_url] | @tsv"],
        { encoding: "utf8", timeout: 15_000, stdio: ["ignore", "pipe", "ignore"] },
      );
      for (const line of raw.split("\n").filter(Boolean)) {
        const [repo, htmlUrl] = line.split("\t");
        if (!htmlUrl || !htmlUrl.endsWith(".json")) continue;
        if (seenRepo.has(repo)) continue;
        seenRepo.add(repo);
        const rawUrl = htmlUrl
          .replace("https://github.com/", "https://raw.githubusercontent.com/")
          .replace("/blob/", "/");
        urls.push({ id: `mcp-${urls.length + 1}`, rawUrl });
        if (urls.length >= limit * 2) break;
      }
    } catch {
      // Skip if gh API rate-limited
    }
  }
  return urls;
}

async function main() {
  const startedAt = new Date().toISOString();
  const n8nIds = [];
  const seen = new Set();

  for (let page = 1; page <= 8 && n8nIds.length < N8N_TARGET + 30; page++) {
    const data = await fetchJson(`https://api.n8n.io/api/templates/search?rows=60&page=${page}`);
    if (!data?.workflows?.length) break;
    for (const wf of data.workflows) {
      if (wf.price && Number(wf.price) > 0) continue;
      if (seen.has(wf.id)) continue;
      seen.add(wf.id);
      n8nIds.push({ id: wf.id });
      if (n8nIds.length >= N8N_TARGET + 30) break;
    }
  }

  const n8nRecords = [];
  await mapWithConcurrency(n8nIds, 8, async (item) => {
    if (n8nRecords.length >= N8N_TARGET) return null;
    const payload = await fetchJson(`https://api.n8n.io/api/workflows/templates/${item.id}`);
    if (!payload?.workflow?.nodes) return null;
    const jsonText = JSON.stringify(payload.workflow, null, 2);
    const res = sg.auditContent(`n8n-template-${item.id}.n8n.json`, jsonText, { proEnabled: true });
    if (res.targetType !== "n8n") return null;
    if (n8nRecords.length < N8N_TARGET) {
      n8nRecords.push(toRecord(`n8n-${item.id}`, "n8n_public_template", res));
    }
    return true;
  });

  const mcpTargets = collectPublicMcpUrls(MCP_TARGET);
  const mcpRecords = [];
  await mapWithConcurrency(mcpTargets, 6, async (t) => {
    if (mcpRecords.length >= MCP_TARGET) return null;
    const content = await fetchText(t.rawUrl);
    if (!content) return null;
    let parsed;
    try {
      parsed = JSON.parse(content);
    } catch {
      return null;
    }
    if (!parsed || typeof parsed !== "object" || !parsed.mcpServers) return null;
    const res = sg.auditContent("mcp.json", content, { proEnabled: true });
    if (res.targetType !== "mcp") return null;
    if (mcpRecords.length < MCP_TARGET) {
      mcpRecords.push(toRecord(`mcp-pub-${mcpRecords.length + 1}`, "github_public_mcp", res));
    }
    return true;
  });

  const infraRecords = await mapWithConcurrency(PUBLIC_INFRA_TARGETS, 6, async (t) => {
    const content = await fetchText(t.url);
    if (!content) return null;
    const res = sg.auditContent(t.file, content, { proEnabled: true });
    if (res.targetType === "unknown") return null;
    return toRecord(t.id, "github_public_infra", res);
  });

  const allRecords = [...n8nRecords, ...mcpRecords, ...infraRecords];
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));

  const report = {
    schemaVersion: "stackguard-benchmark-scan.v1",
    generatedAt: startedAt,
    completedAt: new Date().toISOString(),
    engineVersion: pkg.version,
    rulesEvaluated: (sg.RULE_CATALOG || []).length,
    methodology: {
      command: "node scripts/scan-public-benchmark-2026.mjs --n8n-count 120 --mcp-count 30",
      n8nSource: "https://api.n8n.io/api/templates/search (free public community templates, price=0)",
      mcpSource: "Public GitHub mcp.json / .mcp.json repositories with valid mcpServers JSON (anonymized)",
      infraSource: "Public upstream docker-compose.yml / Caddyfile from popular self-hosted OSS repositories on GitHub",
      redactionPolicy: "Zero raw secret values, repo tokens, or PII stored; aggregated rule counts and anonymized artifact IDs only.",
    },
    overall: summarizeGroup(allRecords),
    n8nPublicTemplates: summarizeGroup(n8nRecords),
    publicMcpConfigs: summarizeGroup(mcpRecords),
    ossSelfHostedInfra: summarizeGroup(infraRecords),
    infraBreakdown: infraRecords.map((r) => ({
      id: r.id,
      targetType: r.targetType,
      score: r.score,
      findingsCount: r.findingsCount,
      errorCount: r.errorCount,
      warningCount: r.warningCount,
      topRuleIds: r.rules.map((x) => x.ruleId),
    })),
  };

  fs.mkdirSync(path.dirname(OUT_PATH), { recursive: true });
  fs.writeFileSync(OUT_PATH, `${JSON.stringify(report, null, 2)}\n`, "utf8");
  console.log(
    JSON.stringify(
      {
        out: OUT_PATH,
        overall: {
          scanned: report.overall.scanned,
          withAnyFindingPct: report.overall.withAnyFindingPct,
          withErrorPct: report.overall.withErrorPct,
          totalFindings: report.overall.totalFindings,
          totalErrors: report.overall.totalErrors,
          avgScore: report.overall.avgScore,
        },
        n8n: {
          scanned: report.n8nPublicTemplates.scanned,
          withErrorPct: report.n8nPublicTemplates.withErrorPct,
          avgScore: report.n8nPublicTemplates.avgScore,
          top5: report.n8nPublicTemplates.topRules.slice(0, 5).map((r) => `${r.ruleId}(${r.severity}):${r.affectedPct}%`),
        },
        mcp: {
          scanned: report.publicMcpConfigs.scanned,
          withErrorPct: report.publicMcpConfigs.withErrorPct,
          avgScore: report.publicMcpConfigs.avgScore,
          top5: report.publicMcpConfigs.topRules.slice(0, 5).map((r) => `${r.ruleId}(${r.severity}):${r.affectedPct}%`),
        },
        infra: {
          scanned: report.ossSelfHostedInfra.scanned,
          withErrorPct: report.ossSelfHostedInfra.withErrorPct,
          avgScore: report.ossSelfHostedInfra.avgScore,
          top5: report.ossSelfHostedInfra.topRules.slice(0, 5).map((r) => `${r.ruleId}(${r.severity}):${r.affectedPct}%`),
        },
      },
      null,
      2,
    ),
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
