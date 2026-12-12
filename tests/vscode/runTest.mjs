import path from "node:path";
import { runTests } from "@vscode/test-electron";

async function main() {
  const extensionDevelopmentPath = path.resolve(import.meta.dirname, "../..");
  const extensionTestsPath = path.resolve(import.meta.dirname, "extension.test.cjs");
  await runTests({
    extensionDevelopmentPath,
    extensionTestsPath,
    launchArgs: ["--disable-extensions", "--disable-gpu"],
  });
}

main().catch((err) => {
  console.error("VS Code Extension Host test failed:", err);
  process.exit(1);
});
