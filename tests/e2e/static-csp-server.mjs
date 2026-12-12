import http from "node:http";
import fs from "node:fs";
import path from "node:path";

const SITE_DIR = path.resolve(import.meta.dirname, "../../site");
const PORT = Number(process.env.E2E_PORT || 4173);

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8",
  ".xml": "application/xml; charset=utf-8",
  ".woff2": "font/woff2",
  ".woff": "font/woff",
  ".sarif": "application/sarif+json; charset=utf-8",
};

function parseGlobalHeaders() {
  const headersPath = path.join(SITE_DIR, "_headers");
  const out = {};
  if (!fs.existsSync(headersPath)) return out;
  const lines = fs.readFileSync(headersPath, "utf8").split(/\r?\n/);
  let inGlobal = false;
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    if (!raw.startsWith(" ") && !raw.startsWith("\t")) {
      inGlobal = line === "/*";
      continue;
    }
    if (!inGlobal) continue;
    const idx = line.indexOf(":");
    if (idx > 0) {
      const key = line.slice(0, idx).trim();
      const val = line.slice(idx + 1).trim();
      if (key.toLowerCase() !== "strict-transport-security") {
        out[key] = val;
      }
    }
  }
  return out;
}

const GLOBAL_HEADERS = parseGlobalHeaders();

const server = http.createServer((req, res) => {
  const reqUrl = new URL(req.url || "/", `http://127.0.0.1:${PORT}`);
  let relPath = decodeURIComponent(reqUrl.pathname);
  if (relPath === "/" || relPath === "") relPath = "/index.html";
  if (relPath.endsWith("/")) relPath += "index.html";

  const candidate = path.resolve(SITE_DIR, "." + relPath);
  if (!candidate.startsWith(SITE_DIR)) {
    res.writeHead(403, { "Content-Type": "text/plain" });
    res.end("Forbidden");
    return;
  }

  let target = candidate;
  if (!fs.existsSync(target) && fs.existsSync(target + ".html")) {
    target = target + ".html";
  }
  if (!fs.existsSync(target) || fs.statSync(target).isDirectory()) {
    // ITF-licensed Satoshi font is intentionally gitignored in the public MIT repo (CI checkout)
    if (relPath === "/fonts/Satoshi-Variable.woff2" && process.env.CI) {
      res.writeHead(200, { ...GLOBAL_HEADERS, "Content-Type": "font/woff2", "Cache-Control": "no-store" });
      res.end();
      return;
    }
    res.writeHead(404, { "Content-Type": "text/plain" });
    res.end("Not Found: " + relPath);
    return;
  }

  const ext = path.extname(target).toLowerCase();
  const headers = {
    ...GLOBAL_HEADERS,
    "Content-Type": MIME[ext] || "application/octet-stream",
    "Cache-Control": "no-store",
  };
  res.writeHead(200, headers);
  if (req.method === "HEAD") {
    res.end();
    return;
  }
  fs.createReadStream(target).pipe(res);
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`StackGuard E2E CSP server listening on http://127.0.0.1:${PORT}`);
});
