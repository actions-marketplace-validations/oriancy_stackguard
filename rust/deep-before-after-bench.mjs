#!/usr/bin/env node
/**
 * Deep Before/After Benchmark Suite:
 * StackGuard TypeScript/Node (dist/cli.js) vs StackGuard Native Rust (target/release/stackguard)
 *
 * Measures:
 * - Cold start, --list-rules, single-file scan, 5-stack workspace scan,
 *   50-file monorepo stress scan, HTML+JSON export, and MCP JSON-RPC stdio round-trip
 * - Median (p50), p95, min, max over N iterations (after warmup)
 * - Peak RSS memory (MB) & User/Sys CPU time via /usr/bin/time -l
 * - Throughput (files/sec) on 50-file monorepo
 * - Binary & runtime footprint (MB)
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";

const ROOT = "/Users/hermes/StackGuard";
const NODE_CLI = path.join(ROOT, "dist/cli.js");
const RUST_BIN =
  process.argv[2] || path.join(ROOT, "rust/stackguard-rs/target/release/stackguard");

if (!fs.existsSync(RUST_BIN)) {
  console.error("Rust release binary not found:", RUST_BIN);
  process.exit(2);
}

const FAKE_OPENAI = ["sk", "proj", "1234567890abcdef1234567890abcdef"].join("-");
const FAKE_OPENAI_LIVE = ["sk", "live", "1234567890abcdefghijklmnop"].join("-");
const FAKE_GH = ["ghp", "1234567890abcdefghijklmnopqrstuvwxyz"].join("_");

const dockerSample = `x-common: &common
  image: n8nio/n8n:latest
  privileged: true

services:
  app:
    <<: *common
    network_mode: host
    ports:
      - "0.0.0.0:5678:5678"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    environment:
      OPENAI_API_KEY: "${FAKE_OPENAI}"
      DB_PASSWORD: "supersecretpassword123"
`;

const mcpSample = JSON.stringify(
  {
    mcpServers: {
      shell: {
        command: "npx",
        args: ["-y", "@modelcontextprotocol/server-filesystem", "/"],
        env: {
          GITHUB_TOKEN: FAKE_GH,
          OPENAI_API_KEY: FAKE_OPENAI_LIVE,
        },
      },
      remote: { url: "http://0.0.0.0:8080/sse" },
    },
  },
  null,
  2,
);

const n8nSample = JSON.stringify(
  {
    name: "Agent Flow",
    nodes: [
      { id: "1", name: "Webhook", type: "n8n-nodes-base.webhook", parameters: { path: "run", authentication: "none" } },
      { id: "2", name: "Exec", type: "n8n-nodes-base.executeCommand", parameters: { command: "rm -rf {{ $json.target }}" } },
      { id: "3", name: "HTTP", type: "n8n-nodes-base.httpRequest", parameters: { url: "http://169.254.169.254/latest/meta-data/", allowUnauthorizedCerts: true } },
    ],
    connections: {},
  },
  null,
  2,
);

const caddySample = `{
  admin 0.0.0.0:2019
  auto_https off
}
:80 {
  reverse_proxy 0.0.0.0:5678 {
    transport http {
      tls_insecure_skip_verify
    }
  }
  file_server browse
}
{$DOMAIN:app.example.com} {
  reverse_proxy /api/* http://backend:3000 {
    header_up Host {host}
  }
}
`;

const traefikSample = `api:
  insecure: true
  dashboard: true
entryPoints:
  web:
    address: ":80"
providers:
  docker:
    exposedByDefault: true
serversTransport:
  insecureSkipVerify: true
tls:
  options:
    default:
      minVersion: VersionTLS10
`;

const mcpStdin = [
  JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "bench", version: "1.0" } } }),
  JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
  JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "stackguard_audit_content", arguments: { filePath: "docker-compose.yml", content: dockerSample } } }),
  JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "stackguard_list_rules", arguments: { category: "docker" } } }),
  JSON.stringify({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "stackguard_explain_rule", arguments: { ruleId: "DKR001" } } }),
].join("\n") + "\n";

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "sg-deep-bench-"));
const smallWs = path.join(tmpRoot, "small-5");
const monoWs = path.join(tmpRoot, "mono-50");
const outDir = path.join(tmpRoot, "out");
fs.mkdirSync(smallWs, { recursive: true });
fs.mkdirSync(monoWs, { recursive: true });
fs.mkdirSync(outDir, { recursive: true });

fs.writeFileSync(path.join(smallWs, "docker-compose.yml"), dockerSample);
fs.writeFileSync(path.join(smallWs, "mcp.json"), mcpSample);
fs.writeFileSync(path.join(smallWs, "workflow.n8n.json"), n8nSample);
fs.writeFileSync(path.join(smallWs, "Caddyfile"), caddySample);
fs.writeFileSync(path.join(smallWs, "traefik.yml"), traefikSample);

for (let i = 1; i <= 10; i++) {
  const svc = path.join(monoWs, `service-${String(i).padStart(2, "0")}`);
  fs.mkdirSync(svc, { recursive: true });
  fs.writeFileSync(path.join(svc, "docker-compose.yml"), dockerSample);
  fs.writeFileSync(path.join(svc, "mcp.json"), mcpSample);
  fs.writeFileSync(path.join(svc, "workflow.n8n.json"), n8nSample);
  fs.writeFileSync(path.join(svc, "Caddyfile"), caddySample);
  fs.writeFileSync(path.join(svc, "traefik.yml"), traefikSample);
}

function stats(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const p = (q) => sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * q))];
  return {
    minMs: Number(sorted[0].toFixed(2)),
    p50Ms: Number(p(0.5).toFixed(2)),
    p95Ms: Number(p(0.95).toFixed(2)),
    maxMs: Number(sorted[sorted.length - 1].toFixed(2)),
  };
}

function measureLatency(cmd, args, { runs = 20, input } = {}) {
  for (let w = 0; w < 2; w++) {
    spawnSync(cmd, args, { input, stdio: ["pipe", "ignore", "ignore"] });
  }
  const times = [];
  for (let i = 0; i < runs; i++) {
    const t0 = process.hrtime.bigint();
    spawnSync(cmd, args, { input, stdio: ["pipe", "ignore", "ignore"] });
    times.push(Number(process.hrtime.bigint() - t0) / 1e6);
  }
  return stats(times);
}

function measureResources(cmd, args, { input } = {}) {
  const res = spawnSync("/usr/bin/time", ["-l", cmd, ...args], {
    input,
    encoding: "utf8",
  });
  const stderr = res.stderr || "";
  const rssMatch = /([0-9]+)\s+maximum resident set size/i.exec(stderr);
  const footMatch = /([0-9]+)\s+peak memory footprint/i.exec(stderr);
  const timeMatch = /([0-9.]+)\s+real\s+([0-9.]+)\s+user\s+([0-9.]+)\s+sys/i.exec(stderr);
  return {
    peakRssMb: rssMatch ? Number((Number(rssMatch[1]) / (1024 * 1024)).toFixed(2)) : null,
    peakFootprintMb: footMatch ? Number((Number(footMatch[1]) / (1024 * 1024)).toFixed(2)) : null,
    userSec: timeMatch ? Number(timeMatch[2]) : null,
    sysSec: timeMatch ? Number(timeMatch[3]) : null,
  };
}

const scenarios = [
  { id: "cold_version", label: "Cold start (--version)", args: ["--version"], runs: 25 },
  { id: "list_rules", label: "Catalogue 74 règles (--list-rules)", args: ["--list-rules"], runs: 25 },
  { id: "single_docker", label: "Scan 1 fichier Docker (JSON)", args: [path.join(smallWs, "docker-compose.yml"), "--format", "json", "--free", "--fail-on", "none"], runs: 25 },
  { id: "workspace_5", label: "Scan workspace 5 stacks (JSON)", args: [smallWs, "--format", "json", "--free", "--fail-on", "none"], runs: 20 },
  { id: "monorepo_50", label: "Stress monorepo 50 fichiers (JSON)", args: [monoWs, "--format", "json", "--free", "--fail-on", "none"], runs: 15 },
  { id: "export_html_json", label: "Export HTML Exécutif + JSON (5 stacks)", args: [smallWs, "--format", "text", "--html-out", path.join(outDir, "r.html"), "--json-out", path.join(outDir, "r.json"), "--client", "Acme", "--agency", "Oriancy", "--free", "--fail-on", "none"], runs: 15 },
  { id: "mcp_stdio", label: "Session MCP JSON-RPC (5 requêtes stdio)", args: ["--mcp", "--free"], input: mcpStdin, runs: 20 },
];

const results = [];
for (const sc of scenarios) {
  const nodeLat = measureLatency(process.execPath, [NODE_CLI, ...sc.args], { runs: sc.runs, input: sc.input });
  const rustLat = measureLatency(RUST_BIN, sc.args, { runs: sc.runs, input: sc.input });
  const nodeRes = measureResources(process.execPath, [NODE_CLI, ...sc.args], { input: sc.input });
  const rustRes = measureResources(RUST_BIN, sc.args, { input: sc.input });
  const speedupP50 = Number((nodeLat.p50Ms / rustLat.p50Ms).toFixed(1));
  const speedupP95 = Number((nodeLat.p95Ms / rustLat.p95Ms).toFixed(1));
  const rssReductionX = nodeRes.peakRssMb && rustRes.peakRssMb ? Number((nodeRes.peakRssMb / rustRes.peakRssMb).toFixed(1)) : null;

  results.push({
    id: sc.id,
    label: sc.label,
    node: { ...nodeLat, ...nodeRes },
    rust: { ...rustLat, ...rustRes },
    speedupP50,
    speedupP95,
    rssReductionX,
  });
}

const mono = results.find((r) => r.id === "monorepo_50");
const throughputFilesPerSec = {
  node: Number((50 / (mono.node.p50Ms / 1000)).toFixed(0)),
  rust: Number((50 / (mono.rust.p50Ms / 1000)).toFixed(0)),
};

const sizes = {
  nodeCliBundleKb: Number((fs.statSync(NODE_CLI).size / 1024).toFixed(1)),
  nodeRuntimeBinaryMb: Number((fs.statSync(process.execPath).size / (1024 * 1024)).toFixed(2)),
  rustStandaloneBinaryMb: Number((fs.statSync(RUST_BIN).size / (1024 * 1024)).toFixed(2)),
};

const outPayload = {
  measuredAt: new Date().toISOString(),
  machine: `${os.platform()}/${os.arch()} (${os.cpus().length} cores, ${(os.totalmem() / 1073741824).toFixed(0)} GB RAM)`,
  nodeVersion: process.version,
  scenarios: results,
  throughputFilesPerSec,
  sizes,
};

fs.writeFileSync("/Users/hermes/StackGuard/rust/benchmark-before-after.json", JSON.stringify(outPayload, null, 2));
console.log(JSON.stringify(outPayload, null, 2));
fs.rmSync(tmpRoot, { recursive: true, force: true });
