export default {
  packageManager: "npm",
  testRunner: "command",
  commandRunner: {
    command: "npm run build:test && node --test tests/stackguard.test.mjs tests/rules-matrix.test.mjs tests/autofix-and-sarif.test.mjs tests/mutation-killers.test.mjs",
  },
  mutate: [
    "src/engine/auditor.ts",
    "src/fixes/quickFixEngine.ts",
  ],
  coverageAnalysis: "off",
  concurrency: 4,
  timeoutMS: 20000,
  reporters: ["clear-text", "json"],
  jsonReporter: {
    fileName: "test-results/stryker-report.json",
  },
  thresholds: {
    high: 80,
    low: 65,
    break: null,
  },
};
