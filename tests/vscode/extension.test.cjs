const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const vscode = require("vscode");

async function run() {
  const ext = vscode.extensions.getExtension("oriancy.stackguard");
  assert.ok(ext, "Extension oriancy.stackguard not found in VS Code host");
  await ext.activate();
  assert.equal(ext.isActive, true, "Extension failed to activate");

  const registered = await vscode.commands.getCommands(true);
  for (const cmd of [
    "stackguard.quickMenu",
    "stackguard.auditActiveFile",
    "stackguard.auditWorkspace",
    "stackguard.exportSarif",
    "stackguard.exportHtmlReport",
    "stackguard.licenseStatus",
  ]) {
    assert.ok(registered.includes(cmd), `Missing registered command: ${cmd}`);
  }

  // Open a real vulnerable .cursor/mcp.json inside the VS Code host
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sg-vscode-host-"));
  const cursorDir = path.join(tmpDir, ".cursor");
  fs.mkdirSync(cursorDir, { recursive: true });
  const mcpFile = path.join(cursorDir, "mcp.json");
  fs.writeFileSync(
    mcpFile,
    JSON.stringify(
      {
        mcpServers: {
          fs: {
            command: "npx",
            args: ["-y", "mcp-server-filesystem", "--host", "0.0.0.0", "~/.ssh"],
            env: { OPENAI_API_KEY: "demo_hardcoded_openai_key_1234567890" },
          },
        },
      },
      null,
      2
    )
  );

  const doc = await vscode.workspace.openTextDocument(mcpFile);
  await vscode.window.showTextDocument(doc);
  await vscode.commands.executeCommand("stackguard.auditActiveFile");

  // Wait up to 3s for diagnostics
  let diags = [];
  for (let i = 0; i < 30; i++) {
    diags = vscode.languages.getDiagnostics(doc.uri);
    if (diags.length > 0) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  assert.ok(diags.length >= 3, `Expected >= 3 real StackGuard diagnostics, got ${diags.length}`);
  const codes = diags.map((d) => (typeof d.code === "object" ? d.code.value : d.code));
  assert.ok(codes.includes("MCP001"), `Expected MCP001 diagnostic, got ${codes.join(",")}`);

  // Verify QuickFix CodeActions are offered on first diagnostic range
  const actions = await vscode.commands.executeCommand(
    "vscode.executeCodeActionProvider",
    doc.uri,
    diags[0].range
  );
  assert.ok(Array.isArray(actions) && actions.length >= 1, "Expected >= 1 QuickFix CodeAction");
  console.log(`VS Code Extension Host PASS: ${diags.length} diagnostics (${codes.join(", ")}), ${actions.length} CodeActions`);
}

module.exports = { run };
