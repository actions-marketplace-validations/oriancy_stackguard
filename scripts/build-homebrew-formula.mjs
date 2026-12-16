#!/usr/bin/env node
/**
 * Generates a zero-Node, multi-arch native Rust Homebrew Formula for oriancy/homebrew-tap.
 * Usage:
 *   node scripts/render-homebrew-formula.mjs --tag v0.4.0 --sums SHA256SUMS --out Formula/stackguard.rb
 */
import fs from "node:fs";
import path from "node:path";

function arg(name, fallback = "") {
  const idx = process.argv.indexOf(name);
  return idx !== -1 && process.argv[idx + 1] ? process.argv[idx + 1] : fallback;
}

const tag = arg("--tag", "v0.4.0");
const version = tag.replace(/^v/, "");
const sumsPath = arg("--sums");
const outPath = arg("--out");

const targets = {
  darwinArm64: `stackguard-${tag}-aarch64-apple-darwin.tar.gz`,
  darwinX64: `stackguard-${tag}-x86_64-apple-darwin.tar.gz`,
  linuxArm64: `stackguard-${tag}-aarch64-unknown-linux-musl.tar.gz`,
  linuxX64: `stackguard-${tag}-x86_64-unknown-linux-musl.tar.gz`,
};

const sha = {
  darwinArm64: "REPLACE_WITH_SHA256_AARCH64_APPLE_DARWIN",
  darwinX64: "REPLACE_WITH_SHA256_X86_64_APPLE_DARWIN",
  linuxArm64: "REPLACE_WITH_SHA256_AARCH64_UNKNOWN_LINUX_MUSL",
  linuxX64: "REPLACE_WITH_SHA256_X86_64_UNKNOWN_LINUX_MUSL",
};

if (sumsPath && fs.existsSync(sumsPath)) {
  const lines = fs.readFileSync(sumsPath, "utf8").split(/\r?\n/);
  for (const line of lines) {
    const m = /^([a-f0-9]{64})\s+\*?(.+)$/i.exec(line.trim());
    if (!m) continue;
    const [, hash, file] = m;
    const base = path.basename(file);
    for (const [k, expected] of Object.entries(targets)) {
      if (base === expected) sha[k] = hash;
    }
  }
}

const baseUrl = `https://github.com/oriancy/stackguard/releases/download/${tag}`;

const formula = `class Stackguard < Formula
  desc "Local zero-telemetry security linter for MCP, n8n, Docker & Caddy/Traefik (native Rust binary)"
  homepage "https://stackguard.oriancy.com"
  version "${version}"
  license "MIT"

  on_macos do
    on_arm do
      url "${baseUrl}/${targets.darwinArm64}"
      sha256 "${sha.darwinArm64}"
    end
    on_intel do
      url "${baseUrl}/${targets.darwinX64}"
      sha256 "${sha.darwinX64}"
    end
  end

  on_linux do
    on_arm do
      url "${baseUrl}/${targets.linuxArm64}"
      sha256 "${sha.linuxArm64}"
    end
    on_intel do
      url "${baseUrl}/${targets.linuxX64}"
      sha256 "${sha.linuxX64}"
    end
  end

  def install
    bin.install "stackguard"
    bin.install_symlink bin/"stackguard" => "stackguard-cli"
  end

  test do
    assert_match "StackGuard CLI v\#{version}", shell_output("\#{bin}/stackguard --help")
    assert_match version.to_s, shell_output("\#{bin}/stackguard --version")
  end
end
`;

if (outPath) {
  fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
  fs.writeFileSync(outPath, formula, "utf8");
  console.log("Wrote native Homebrew formula to", outPath);
} else {
  process.stdout.write(formula);
}
