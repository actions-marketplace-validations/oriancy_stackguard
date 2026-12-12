import { defineConfig } from "@playwright/test";
import path from "node:path";

const PORT = Number(process.env.E2E_PORT || 4173);
const OUT_DIR = process.env.E2E_OUT_DIR || path.resolve(import.meta.dirname, "test-results/e2e");

export default defineConfig({
  testDir: "./tests/e2e",
  testMatch: "*.spec.mjs",
  outputDir: path.join(OUT_DIR, "artifacts"),
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: 0,
  workers: 2,
  timeout: 30_000,
  reporter: [
    ["list"],
    ["json", { outputFile: path.join(OUT_DIR, "playwright-report.json") }],
    ["junit", { outputFile: path.join(OUT_DIR, "junit.xml") }],
  ],
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    video: "retain-on-failure",
    launchOptions: process.env.PW_CHROMIUM_PATH
      ? { executablePath: process.env.PW_CHROMIUM_PATH }
      : {},
  },
  webServer: {
    command: `node tests/e2e/static-csp-server.mjs`,
    url: `http://127.0.0.1:${PORT}/index.html`,
    reuseExistingServer: !process.env.CI,
    timeout: 15_000,
    env: { E2E_PORT: String(PORT) },
  },
});
