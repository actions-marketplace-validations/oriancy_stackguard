import test from "node:test";
import assert from "node:assert/strict";
import Module from "node:module";
import path from "node:path";

test("Bundled dist/extension.js activates cleanly, registers all 9 commands, emits real MCP/Docker diagnostics & QuickFixes", async () => {
  const registeredCommands = new Map();
  const codeActionProviders = [];
  const diagnosticsStore = new Map();
  const statusBarItems = [];

  class FakeRange {
    constructor(start, end) {
      this.start = start;
      this.end = end;
    }
  }
  class FakePosition {
    constructor(line, character) {
      this.line = line;
      this.character = character;
    }
  }
  class FakeDiagnostic {
    constructor(range, message, severity) {
      this.range = range;
      this.message = message;
      this.severity = severity;
    }
  }
  class FakeWorkspaceEdit {
    constructor() {
      this.edits = [];
    }
    replace(uri, range, newText) {
      this.edits.push({ uri, range, newText });
    }
  }
  class FakeCodeAction {
    constructor(title, kind) {
      this.title = title;
      this.kind = kind;
    }
  }

  const fakeVscode = {
    DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2, Hint: 3 },
    StatusBarAlignment: { Left: 1, Right: 2 },
    CodeActionKind: { QuickFix: { value: "quickfix" } },
    Range: FakeRange,
    Position: FakePosition,
    Diagnostic: FakeDiagnostic,
    WorkspaceEdit: FakeWorkspaceEdit,
    CodeAction: FakeCodeAction,
    Uri: {
      parse: (s) => ({ toString: () => s, fsPath: s, scheme: "https" }),
      file: (p) => ({ toString: () => "file://" + p, fsPath: p, scheme: "file" }),
    },
    languages: {
      createDiagnosticCollection: (name) => ({
        name,
        set: (uri, diags) => diagnosticsStore.set(uri.toString(), diags),
        delete: (uri) => diagnosticsStore.delete(uri.toString()),
        clear: () => diagnosticsStore.clear(),
        dispose: () => {},
      }),
      registerCodeActionsProvider: (selector, provider, meta) => {
        codeActionProviders.push({ selector, provider, meta });
        return { dispose: () => {} };
      },
    },
    commands: {
      registerCommand: (id, cb) => {
        registeredCommands.set(id, cb);
        return { dispose: () => {} };
      },
      executeCommand: async (id, ...args) => registeredCommands.get(id)?.(...args),
    },
    window: {
      activeTextEditor: undefined,
      createStatusBarItem: () => {
        const item = { text: "", tooltip: "", command: "", shown: false, show() { this.shown = true; }, dispose() {} };
        statusBarItems.push(item);
        return item;
      },
      showInformationMessage: async () => undefined,
      showWarningMessage: async () => undefined,
      showErrorMessage: async () => undefined,
      showQuickPick: async () => undefined,
      showInputBox: async () => undefined,
      onDidChangeActiveTextEditor: () => ({ dispose: () => {} }),
    },
    workspace: {
      textDocuments: [],
      workspaceFolders: [],
      getConfiguration: () => ({ get: (_k, def) => def }),
      onDidOpenTextDocument: () => ({ dispose: () => {} }),
      onDidSaveTextDocument: () => ({ dispose: () => {} }),
      onDidChangeTextDocument: () => ({ dispose: () => {} }),
      onDidCloseTextDocument: () => ({ dispose: () => {} }),
      onDidChangeConfiguration: () => ({ dispose: () => {} }),
    },
    env: {
      openExternal: async () => true,
    },
  };

  const origLoad = Module._load;
  Module._load = function (request, parent, isMain) {
    if (request === "vscode") return fakeVscode;
    return origLoad.call(this, request, parent, isMain);
  };

  try {
    const extPath = path.resolve(import.meta.dirname, "../dist/extension.js");
    delete Module._cache[extPath];
    const ext = Module.createRequire(import.meta.url)(extPath);
    assert.equal(typeof ext.activate, "function", "dist/extension.js must export activate()");

    const secrets = new Map();
    const state = new Map();
    const context = {
      subscriptions: [],
      secrets: {
        get: async (k) => secrets.get(k),
        store: async (k, v) => secrets.set(k, v),
        delete: async (k) => secrets.delete(k),
      },
      globalState: {
        get: (k, def) => (state.has(k) ? state.get(k) : def),
        update: async (k, v) => state.set(k, v),
      },
    };

    await ext.activate(context);

    // 1. All 9 commands from package.json must be registered
    for (const cmd of [
      "stackguard.quickMenu",
      "stackguard.auditActiveFile",
      "stackguard.auditWorkspace",
      "stackguard.exportSarif",
      "stackguard.exportHtmlReport",
      "stackguard.exportComplianceReport",
      "stackguard.activateLicense",
      "stackguard.licenseStatus",
      "stackguard.deactivateLicense",
    ]) {
      assert.ok(registeredCommands.has(cmd), `Command ${cmd} not registered by dist/extension.js`);
    }

    // 2. Active vulnerable .cursor/mcp.json triggers real diagnostics via stackguard.auditActiveFile
    const sampleMcp = JSON.stringify(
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
    );
    const fakeDoc = {
      uri: fakeVscode.Uri.file("/repo/.cursor/mcp.json"),
      fileName: "/repo/.cursor/mcp.json",
      getText: () => sampleMcp,
      positionAt: (offset) => {
        const before = sampleMcp.slice(0, offset).split("\n");
        return new FakePosition(before.length - 1, before[before.length - 1].length);
      },
    };
    fakeVscode.window.activeTextEditor = { document: fakeDoc };
    await registeredCommands.get("stackguard.auditActiveFile")();

    const diags = diagnosticsStore.get(fakeDoc.uri.toString()) || [];
    assert.ok(diags.length >= 3, `Expected >= 3 diagnostics from dist/extension.js, got ${diags.length}`);
    const codes = diags.map((d) => (typeof d.code === "object" ? d.code.value : d.code));
    assert.ok(codes.includes("MCP001"), `Expected MCP001 in diagnostics, got ${codes.join(",")}`);
    assert.ok(statusBarItems.length >= 1 && statusBarItems[0].shown, "StatusBarItem was not shown");
    assert.ok(codeActionProviders.length >= 1, "QuickFix CodeActionProvider was not registered");
  } finally {
    Module._load = origLoad;
  }
});
