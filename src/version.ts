import * as fs from "node:fs";
import * as path from "node:path";

export const STACKGUARD_VERSION = "0.4.3";

export function resolvePackageVersion(): string {
  try {
    const pkgPath = path.resolve(__dirname, "..", "package.json");
    if (fs.existsSync(pkgPath)) {
      const parsed = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as { version?: unknown };
      if (typeof parsed.version === "string" && parsed.version.trim().length > 0) {
        return parsed.version.trim();
      }
    }
  } catch {
    // Fallback to bundled constant
  }
  return STACKGUARD_VERSION;
}
