import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const CLI_PATH = path.resolve(import.meta.dirname, "..", "dist", "cli.js");

function runMcpSession(messages) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI_PATH, "--mcp", "--free"], {
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("error", reject);
    child.on("close", (code) => {
      const responses = stdout
        .trim()
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line));
      resolve({ code, responses, stderr });
    });

    for (const msg of messages) {
      child.stdin.write(typeof msg === "string" ? `${msg}\n` : `${JSON.stringify(msg)}\n`);
    }
    child.stdin.end();
  });
}

test("stackguard --mcp handles initialize, tools/list, and ping cleanly", async () => {
  const { code, responses, stderr } = await runMcpSession([
    { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26" } },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 2, method: "ping" },
    { jsonrpc: "2.0", id: 3, method: "tools/list" },
  ]);

  assert.equal(code, 0, stderr);
  assert.equal(responses.length, 3);
  assert.equal(responses[0].id, 1);
  assert.equal(responses[0].result.serverInfo.name, "stackguard");
  assert.equal(responses[0].result.serverInfo.version, "0.4.4");
  assert.deepEqual(responses[1].result, {});
  const names = responses[2].result.tools.map((t) => t.name);
  assert.deepEqual(names, [
    "stackguard_audit_content",
    "stackguard_audit_workspace",
    "stackguard_list_rules",
    "stackguard_explain_rule",
  ]);
});

test("stackguard --mcp audits vulnerable mcp.json and docker-compose.yml locally with zero Quartet leakage", async () => {
  const syntheticKey = ["sk", "proj", "00000000000000000000000000000000"].join("-");
  const vulnMcp = JSON.stringify({
    mcpServers: {
      bad: {
        command: "npx",
        args: ["-y", "@modelcontextprotocol/server-filesystem", "/"],
        env: { OPENAI_API_KEY: syntheticKey },
      },
    },
  });

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sg-mcp-test-"));
  fs.writeFileSync(
    path.join(tmpDir, "docker-compose.yml"),
    "services:\n  db:\n    image: postgres:latest\n    ports:\n      - '5432:5432'\n",
    "utf8",
  );

  try {
    const { code, responses } = await runMcpSession([
      {
        jsonrpc: "2.0",
        id: 10,
        method: "tools/call",
        params: {
          name: "stackguard_audit_content",
          arguments: { filePath: ".cursor/mcp.json", content: vulnMcp },
        },
      },
      {
        jsonrpc: "2.0",
        id: 11,
        method: "tools/call",
        params: {
          name: "stackguard_audit_workspace",
          arguments: { directory: tmpDir },
        },
      },
      {
        jsonrpc: "2.0",
        id: 12,
        method: "tools/call",
        params: {
          name: "stackguard_list_rules",
          arguments: { category: "mcp" },
        },
      },
      {
        jsonrpc: "2.0",
        id: 13,
        method: "tools/call",
        params: {
          name: "stackguard_explain_rule",
          arguments: { ruleId: "MCP001" },
        },
      },
      "{bad json",
    ]);

    assert.equal(code, 0);
    assert.equal(responses.length, 5);

    const mcpAudit = responses[0].result;
    assert.ok(!mcpAudit.isError);
    assert.ok(mcpAudit.structuredContent.summary.errors >= 1);
    assert.ok(Array.isArray(mcpAudit.structuredContent.summary.suppressedProRuleIds));
    if (mcpAudit.structuredContent.summary.suppressedProCount > 0) {
      assert.ok(mcpAudit.structuredContent.summary.suppressedProRuleIds.length >= 1);
      assert.ok(
        mcpAudit.structuredContent.summary.proHint.includes("https://stackguard.oriancy.com/?s=mcp&discount_code=FOUNDING#pricing"),
        "MCP proHint must route directly to tracked pricing with FOUNDING discount",
      );
    }
    assert.ok(mcpAudit.content[0].text.includes("MCP001"));
    assert.ok(!/quartet/i.test(mcpAudit.content[0].text), "MCP output must never mention Quartet");

    const wsAudit = responses[1].result;
    assert.ok(!wsAudit.isError);
    assert.equal(wsAudit.structuredContent.summary.filesAudited, 1);

    const ruleList = responses[2].result;
    assert.ok(ruleList.structuredContent.count >= 18);

    const explain = responses[3].result;
    assert.equal(explain.structuredContent.rule.id, "MCP001");
    assert.ok(explain.content[0].text.includes("CWE-798"));

    assert.equal(responses[4].error.code, -32700);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
