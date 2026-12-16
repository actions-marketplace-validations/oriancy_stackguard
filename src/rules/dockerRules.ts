import { parseDocument, isMap, isSeq, isScalar, isPair, isAlias, YAMLMap, Pair, Scalar, Document } from "yaml";
import { detectHardcodedSecret, LineIndex } from "../engine/textUtils";
import { Finding } from "../engine/types";
import { makeFinding } from "./findingBuilder";

const SENSITIVE_PORTS = new Set([
  5432, // PostgreSQL
  3306, // MySQL / MariaDB
  27017, // MongoDB
  6379, // Redis
  6380, // Redis TLS
  9200, // Elasticsearch
  9300, // Elasticsearch transport
  5678, // n8n
  5672, // RabbitMQ AMQP
  15672, // RabbitMQ Admin
  2375, // Docker daemon HTTP
  2376, // Docker daemon TLS
  8080, // Admin / internal HTTP
  9000, // Portainer / MinIO / Sonar
  9090, // Prometheus
  5984, // CouchDB
  11211, // Memcached
  9042, // Cassandra
]);

const DANGEROUS_CAPS = new Set([
  "ALL",
  "SYS_ADMIN",
  "NET_ADMIN",
  "SYS_PTRACE",
  "DAC_OVERRIDE",
  "SYS_MODULE",
  "SYS_RAWIO",
  "NET_RAW",
]);

const SENSITIVE_HOST_MOUNTS = new Set([
  "/",
  "/etc",
  "/root",
  "/proc",
  "/sys",
  "/dev",
  "/boot",
  "/var/run",
]);

function getRange(node: unknown): [number, number] {
  if (node && typeof node === "object" && "range" in node) {
    const r = (node as { range?: [number, number, number] }).range;
    if (Array.isArray(r) && typeof r[0] === "number" && typeof r[1] === "number") {
      return [r[0], r[1]];
    }
  }
  return [0, 0];
}

function getMapPair(map: YAMLMap, key: string): Pair | undefined {
  for (const item of map.items) {
    if (isPair(item) && isScalar(item.key) && String(item.key.value) === key) {
      return item;
    }
  }
  return undefined;
}

function getMergedMapSources(doc: Document, map: YAMLMap, visited = new Set<unknown>()): YAMLMap[] {
  if (visited.has(map)) return [];
  visited.add(map);
  const sources: YAMLMap[] = [map];
  for (const item of map.items) {
    if (!isPair(item) || !isScalar(item.key) || String(item.key.value) !== "<<") continue;
    const rawTargets = isSeq(item.value) ? item.value.items : [item.value];
    for (const target of rawTargets) {
      const resolved = isAlias(target) ? target.resolve(doc) : target;
      if (resolved && isMap(resolved)) {
        sources.push(...getMergedMapSources(doc, resolved, visited));
      }
    }
  }
  return sources;
}

function getResolvedMapPair(doc: Document, map: YAMLMap, key: string): Pair | undefined {
  for (const src of getMergedMapSources(doc, map)) {
    const pair = getMapPair(src, key);
    if (pair) return pair;
  }
  return undefined;
}

function mapHasEnvKey(doc: Document, envValue: unknown, targetKey: string): boolean {
  if (isMap(envValue)) {
    for (const src of getMergedMapSources(doc, envValue)) {
      for (const eItem of src.items) {
        if (!isPair(eItem) || !isScalar(eItem.key) || String(eItem.key.value) !== targetKey) continue;
        if (eItem.value === null || eItem.value === undefined) return true;
        if (isScalar(eItem.value)) {
          const val = eItem.value.value;
          return val === null || val === undefined || String(val).trim().length > 0;
        }
        return true;
      }
    }
  } else if (isSeq(envValue)) {
    for (const eItem of envValue.items) {
      if (!isScalar(eItem) || typeof eItem.value !== "string") continue;
      const raw = eItem.value.trim();
      if (raw === targetKey || raw.startsWith(`${targetKey}=`)) {
        const eq = raw.indexOf("=");
        if (eq === -1 || raw.slice(eq + 1).trim().length > 0) return true;
      }
    }
  }
  return false;
}

function parsePortMapping(raw: string): { hostIp: string | null; hostPort: number | null; containerPort: number | null } {
  const cleaned = raw.replace(/\/(?:tcp|udp)$/i, "").trim();
  const parts = cleaned.split(":");
  if (parts.length === 1) {
    const p = Number(parts[0]);
    return { hostIp: null, hostPort: Number.isFinite(p) ? p : null, containerPort: Number.isFinite(p) ? p : null };
  }
  if (parts.length === 2) {
    const hp = Number(parts[0]);
    const cp = Number(parts[1]);
    return { hostIp: null, hostPort: Number.isFinite(hp) ? hp : null, containerPort: Number.isFinite(cp) ? cp : null };
  }
  if (parts.length >= 3) {
    const cp = Number(parts[parts.length - 1]);
    const hp = Number(parts[parts.length - 2]);
    const ip = parts.slice(0, parts.length - 2).join(":");
    return { hostIp: ip, hostPort: Number.isFinite(hp) ? hp : null, containerPort: Number.isFinite(cp) ? cp : null };
  }
  return { hostIp: null, hostPort: null, containerPort: null };
}

function isSensitiveHostPath(hostPath: string): boolean {
  const p = hostPath.trim().replace(/\/+$/, "") || "/";
  if (SENSITIVE_HOST_MOUNTS.has(p)) return true;
  if (/(?:^|\/)(?:\.ssh|\.aws|\.gnupg|\.kube)(?:$|\/)/i.test(p)) return true;
  return false;
}

function detectServiceIndent(content: string, serviceKeyStart: number): string {
  const lineStart = content.lastIndexOf("\n", serviceKeyStart) + 1;
  const prefix = content.slice(lineStart, serviceKeyStart);
  const baseIndent = prefix.match(/^\s*/)?.[0] ?? "  ";
  return `${baseIndent}  `;
}

function lineInsertPointAfter(content: string, offset: number): number {
  const nl = content.indexOf("\n", offset);
  return nl === -1 ? content.length : nl;
}

function fullLineSpan(content: string, offset: number): [number, number] {
  const start = content.lastIndexOf("\n", offset) + 1;
  const nl = content.indexOf("\n", offset);
  const end = nl === -1 ? content.length : nl + 1;
  return [start, end];
}

export function auditDockerCompose(filePath: string, content: string): Finding[] {
  const findings: Finding[] = [];
  const lineIndex = new LineIndex(content);
  const doc = parseDocument(content, { keepSourceTokens: true });
  if (!doc.contents || !isMap(doc.contents)) return findings;

  const servicesPair = getMapPair(doc.contents, "services");
  if (!servicesPair || !isMap(servicesPair.value)) return findings;

  for (const svcItem of servicesPair.value.items) {
    if (!isPair(svcItem) || !isScalar(svcItem.key) || !isMap(svcItem.value)) continue;
    const svcName = String(svcItem.key.value);
    const svcMap = svcItem.value;
    const [svcStart, svcEnd] = getRange(svcItem.key);
    const svcIndent = detectServiceIndent(content, svcStart);
    const svcInsertAt = lineInsertPointAfter(content, svcEnd);

    // DKR004: image tag check + detect n8n service (resolving YAML <<: *anchor merges)
    const imagePair = getMapPair(svcMap, "image");
    const resolvedImagePair = imagePair ?? getResolvedMapPair(doc, svcMap, "image");
    const imageStr = imagePair && isScalar(imagePair.value) ? String(imagePair.value.value ?? "").trim() : "";
    const resolvedImageStr =
      resolvedImagePair && isScalar(resolvedImagePair.value) ? String(resolvedImagePair.value.value ?? "").trim() : "";
    const isN8nService = resolvedImageStr.length > 0
      ? /(?:^|\/)n8n(?::|$|@)/i.test(resolvedImageStr)
      : /^n8n(?:[-_](?!mcp$|db$|postgres$|redis$|valkey$|runner|proxy$|caddy$|nginx$).*)?$/i.test(svcName);

    if (imagePair && isScalar(imagePair.value) && imageStr.length > 0 && !/^\$\{[^}]+\}$/.test(imageStr)) {
      const [s, e] = getRange(imagePair.value);
      const hasDigest = imageStr.includes("@sha256:");
      // Strip registry port (e.g., localhost:5000/myimg) before checking tag colon
      const lastSlash = imageStr.lastIndexOf("/");
      const tagPart = imageStr.slice(lastSlash + 1);
      const hasTag = tagPart.includes(":");
      const isLatest = /:latest$/i.test(tagPart);

      if (!hasDigest && (!hasTag || isLatest)) {
        findings.push(
          makeFinding({
            ruleId: "DKR004",
            filePath,
            lineIndex,
            startOffset: s,
            endOffset: e,
            message: `Service '${svcName}' uses unpinned image '${imageStr}'. Pin an explicit version tag or @sha256 digest.`,
          }),
        );
      }
    }

    // DKR001: exposed DB / Redis / admin ports on 0.0.0.0
    const portsPair = getMapPair(svcMap, "ports");
    if (portsPair && isSeq(portsPair.value)) {
      for (const portItem of portsPair.value.items) {
        if (isScalar(portItem) && (typeof portItem.value === "string" || typeof portItem.value === "number")) {
          const rawPort = String(portItem.value).trim();
          const [s, e] = getRange(portItem);
          const parsed = parsePortMapping(rawPort);
          const exposedAll = parsed.hostIp === null || parsed.hostIp === "0.0.0.0" || parsed.hostIp === "::";
          const isSens =
            (parsed.containerPort !== null && SENSITIVE_PORTS.has(parsed.containerPort)) ||
            (parsed.hostPort !== null && SENSITIVE_PORTS.has(parsed.hostPort));

          if (exposedAll && isSens) {
            const fixedPort =
              parsed.hostIp === "0.0.0.0"
                ? rawPort.replace(/^0\.0\.0\.0:/, "127.0.0.1:")
                : rawPort.includes(":")
                  ? `127.0.0.1:${rawPort}`
                  : `127.0.0.1:${rawPort}:${rawPort}`;
            const rawSlice = content.slice(s, e);
            const quoted = rawSlice.startsWith('"') || rawSlice.startsWith("'");
            const replacement = quoted ? `"${fixedPort}"` : `"${fixedPort}"`;
            findings.push(
              makeFinding({
                ruleId: "DKR001",
                filePath,
                lineIndex,
                startOffset: s,
                endOffset: e,
                message: `Service '${svcName}' exposes sensitive port '${rawPort}' on 0.0.0.0. Bind to 127.0.0.1.`,
                quickFix: {
                  title: `Bind port to 127.0.0.1 (${fixedPort})`,
                  startOffset: s,
                  endOffset: e,
                  replacement,
                },
              }),
            );
          }
        } else if (isMap(portItem)) {
          // Long-form port syntax: { target: 5432, published: 5432, host_ip: 0.0.0.0 }
          const targetP = getMapPair(portItem, "target");
          const hostIpP = getMapPair(portItem, "host_ip");
          const targetNum = targetP && isScalar(targetP.value) ? Number(targetP.value.value) : null;
          const hostIpVal = hostIpP && isScalar(hostIpP.value) ? String(hostIpP.value.value) : null;
          if (targetNum !== null && SENSITIVE_PORTS.has(targetNum) && (!hostIpVal || hostIpVal === "0.0.0.0")) {
            const [s, e] = getRange(portItem);
            findings.push(
              makeFinding({
                ruleId: "DKR001",
                filePath,
                lineIndex,
                startOffset: s,
                endOffset: e,
                message: `Service '${svcName}' publishes sensitive port ${targetNum} without host_ip: 127.0.0.1.`,
              }),
            );
          }
        }
      }
    }

    // DKR002: privileged: true
    const privPair = getMapPair(svcMap, "privileged");
    if (privPair && isScalar(privPair.value) && privPair.value.value === true) {
      const [s, e] = getRange(privPair.value);
      findings.push(
        makeFinding({
          ruleId: "DKR002",
          filePath,
          lineIndex,
          startOffset: s,
          endOffset: e,
          message: `Service '${svcName}' runs with privileged: true (host root breakout risk).`,
          quickFix: {
            title: "Set privileged: false",
            startOffset: s,
            endOffset: e,
            replacement: "false",
          },
        }),
      );
    }

    // DKR003 (docker.sock) & DKR012 (sensitive host bind mounts)
    const volumesPair = getMapPair(svcMap, "volumes");
    if (volumesPair && isSeq(volumesPair.value)) {
      for (const volItem of volumesPair.value.items) {
        let sourcePath = "";
        let range: [number, number] = [svcStart, svcEnd];
        if (isScalar(volItem) && typeof volItem.value === "string") {
          sourcePath = volItem.value.split(":")[0].trim();
          range = getRange(volItem);
        } else if (isMap(volItem)) {
          const srcP = getMapPair(volItem, "source");
          if (srcP && isScalar(srcP.value) && typeof srcP.value.value === "string") {
            sourcePath = srcP.value.value.trim();
            range = getRange(srcP.value);
          }
        }
        if (!sourcePath) continue;

        if (/docker\.sock/i.test(sourcePath)) {
          findings.push(
            makeFinding({
              ruleId: "DKR003",
              filePath,
              lineIndex,
              startOffset: range[0],
              endOffset: range[1],
              message: `Service '${svcName}' mounts the Docker socket (${sourcePath}), granting host root control.`,
            }),
          );
        } else if (isSensitiveHostPath(sourcePath)) {
          findings.push(
            makeFinding({
              ruleId: "DKR012",
              filePath,
              lineIndex,
              startOffset: range[0],
              endOffset: range[1],
              message: `Service '${svcName}' bind-mounts sensitive host path '${sourcePath}'.`,
            }),
          );
        }
      }
    }

    // DKR005: network_mode: host
    const netPair = getMapPair(svcMap, "network_mode");
    if (netPair && isScalar(netPair.value) && String(netPair.value.value).trim() === "host") {
      const [s, e] = getRange(netPair.value);
      findings.push(
        makeFinding({
          ruleId: "DKR005",
          filePath,
          lineIndex,
          startOffset: s,
          endOffset: e,
          message: `Service '${svcName}' uses network_mode: host, bypassing container network isolation.`,
          quickFix: {
            title: "Switch network_mode from host to bridge",
            startOffset: s,
            endOffset: e,
            replacement: "bridge",
          },
        }),
      );
    }

    // DKR006: dangerous cap_add
    const capPair = getMapPair(svcMap, "cap_add");
    if (capPair && isSeq(capPair.value)) {
      for (const capItem of capPair.value.items) {
        if (isScalar(capItem) && typeof capItem.value === "string") {
          const cap = capItem.value.trim().toUpperCase().replace(/^CAP_/, "");
          if (DANGEROUS_CAPS.has(cap)) {
            const [s, e] = getRange(capItem);
            findings.push(
              makeFinding({
                ruleId: "DKR006",
                filePath,
                lineIndex,
                startOffset: s,
                endOffset: e,
                message: `Service '${svcName}' adds dangerous Linux capability '${capItem.value}'.`,
              }),
            );
          }
        }
      }
    }

    // DKR007: missing healthcheck
    const hcPair = getMapPair(svcMap, "healthcheck");
    if (!hcPair) {
      findings.push(
        makeFinding({
          ruleId: "DKR007",
          filePath,
          lineIndex,
          startOffset: svcStart,
          endOffset: svcEnd,
          message: `Service '${svcName}' is missing a healthcheck definition.`,
        }),
      );
    }

    // DKR008: missing restart policy
    const restartPair = getMapPair(svcMap, "restart");
    const deployPair = getMapPair(svcMap, "deploy");
    const deployRestart =
      deployPair && isMap(deployPair.value) ? getMapPair(deployPair.value, "restart_policy") : undefined;
    const restartVal = restartPair && isScalar(restartPair.value) ? String(restartPair.value.value) : null;
    if ((!restartPair && !deployRestart) || restartVal === "no") {
      const lineEndIdx = content.indexOf("\n", svcEnd);
      const insertAt = lineEndIdx === -1 ? content.length : lineEndIdx;
      const quickFix =
        restartPair && isScalar(restartPair.value)
          ? {
              title: "Set restart: unless-stopped",
              startOffset: getRange(restartPair.value)[0],
              endOffset: getRange(restartPair.value)[1],
              replacement: "unless-stopped",
            }
          : {
              title: "Add restart: unless-stopped",
              startOffset: insertAt,
              endOffset: insertAt,
              replacement: `\n${svcIndent}restart: unless-stopped`,
            };
      findings.push(
        makeFinding({
          ruleId: "DKR008",
          filePath,
          lineIndex,
          startOffset: restartPair ? getRange(restartPair.key)[0] : svcStart,
          endOffset: restartPair ? getRange(restartPair.value)[1] : svcEnd,
          message: `Service '${svcName}' has no production restart policy.`,
          quickFix,
        }),
      );
    }

    // DKR009 (plaintext secrets), DKR015 (n8n N8N_ENCRYPTION_KEY), DKR016 (insecure cookie/TLS)
    const envPair = getMapPair(svcMap, "environment");
    const effectiveEnvPair = envPair ?? getResolvedMapPair(doc, svcMap, "environment");
    let hasN8nEncryptionKey = Boolean(effectiveEnvPair && mapHasEnvKey(doc, effectiveEnvPair.value, "N8N_ENCRYPTION_KEY"));
    const checkEnvEntry = (k: string, v: string, valRange: [number, number]) => {
      if (k === "N8N_ENCRYPTION_KEY" && v.trim().length > 0) {
        hasN8nEncryptionKey = true;
      }

      if (
        (k === "N8N_SECURE_COOKIE" && v.trim().toLowerCase() === "false") ||
        (k === "NODE_TLS_REJECT_UNAUTHORIZED" && v.trim() === "0")
      ) {
        const isCookie = k === "N8N_SECURE_COOKIE";
        const rawSlice = content.slice(valRange[0], valRange[1]);
        const replacement = rawSlice.includes("=")
          ? `${k}=${isCookie ? "true" : "1"}`
          : isCookie
            ? "true"
            : '"1"';
        findings.push(
          makeFinding({
            ruleId: "DKR016",
            filePath,
            lineIndex,
            startOffset: valRange[0],
            endOffset: valRange[1],
            message: `Service '${svcName}' weakens transport/session security with ${k}=${v}.`,
            quickFix: {
              title: isCookie ? "Set N8N_SECURE_COOKIE=true" : "Set NODE_TLS_REJECT_UNAUTHORIZED=1",
              startOffset: valRange[0],
              endOffset: valRange[1],
              replacement,
            },
          }),
        );
        return;
      }

      const secretKind = detectHardcodedSecret(v, k);
      if (secretKind) {
        const safeVar = k.toUpperCase().replace(/[^A-Z0-9_]/g, "_") || "SECRET";
        const rawSlice = content.slice(valRange[0], valRange[1]);
        const replacement = rawSlice.includes("=") ? `${k}=\${${safeVar}:?required}` : `"\${${safeVar}:?required}"`;
        findings.push(
          makeFinding({
            ruleId: "DKR009",
            filePath,
            lineIndex,
            startOffset: valRange[0],
            endOffset: valRange[1],
            message: `Service '${svcName}' hardcodes ${secretKind} in environment variable '${k}'.`,
            quickFix: {
              title: `Replace plaintext secret with \${${safeVar}:?required}`,
              startOffset: valRange[0],
              endOffset: valRange[1],
              replacement,
            },
          }),
        );
      }
    };

    if (envPair && isMap(envPair.value)) {
      for (const eItem of envPair.value.items) {
        if (!isPair(eItem) || !isScalar(eItem.key)) continue;
        const k = String(eItem.key.value);
        const v = isScalar(eItem.value) && eItem.value.value !== null && eItem.value.value !== undefined
          ? String(eItem.value.value)
          : "";
        if (v) checkEnvEntry(k, v, getRange(eItem.value));
      }
    } else if (envPair && isSeq(envPair.value)) {
      for (const eItem of envPair.value.items) {
        if (!isScalar(eItem) || typeof eItem.value !== "string") continue;
        const raw = eItem.value;
        const eq = raw.indexOf("=");
        if (eq === -1) {
          if (raw.trim() === "N8N_ENCRYPTION_KEY") hasN8nEncryptionKey = true;
          continue;
        }
        const k = raw.slice(0, eq).trim();
        const v = raw.slice(eq + 1).trim();
        checkEnvEntry(k, v, getRange(eItem));
      }
    }

    // DKR015: n8n container missing N8N_ENCRYPTION_KEY
    if (isN8nService && !hasN8nEncryptionKey) {
      let quickFix;
      if (envPair && isMap(envPair.value)) {
        const envInsert = lineInsertPointAfter(content, getRange(envPair.key)[1]);
        quickFix = {
          title: 'Add N8N_ENCRYPTION_KEY: "${N8N_ENCRYPTION_KEY:?required}"',
          startOffset: envInsert,
          endOffset: envInsert,
          replacement: `\n${svcIndent}  N8N_ENCRYPTION_KEY: "\${N8N_ENCRYPTION_KEY:?required}"`,
        };
      } else if (envPair && isSeq(envPair.value)) {
        const envInsert = lineInsertPointAfter(content, getRange(envPair.key)[1]);
        quickFix = {
          title: "Add - N8N_ENCRYPTION_KEY=${N8N_ENCRYPTION_KEY:?required}",
          startOffset: envInsert,
          endOffset: envInsert,
          replacement: `\n${svcIndent}  - N8N_ENCRYPTION_KEY=\${N8N_ENCRYPTION_KEY:?required}`,
        };
      } else {
        quickFix = {
          title: "Add environment block with N8N_ENCRYPTION_KEY",
          startOffset: svcInsertAt,
          endOffset: svcInsertAt,
          replacement: `\n${svcIndent}environment:\n${svcIndent}  N8N_ENCRYPTION_KEY: "\${N8N_ENCRYPTION_KEY:?required}"`,
        };
      }
      findings.push(
        makeFinding({
          ruleId: "DKR015",
          filePath,
          lineIndex,
          startOffset: svcStart,
          endOffset: svcEnd,
          message: `n8n service '${svcName}' does not define N8N_ENCRYPTION_KEY in environment.`,
          quickFix,
        }),
      );
    }

    // DKR010: root user or missing non-root user
    const userPair = getMapPair(svcMap, "user");
    const userVal = userPair && isScalar(userPair.value) ? String(userPair.value.value).trim() : null;
    if (!userPair || userVal === "root" || userVal === "0" || userVal === "0:0") {
      const range = userPair ? getRange(userPair.value) : [svcStart, svcEnd];
      const quickFix =
        userPair && isScalar(userPair.value)
          ? {
              title: 'Set non-root user: "1000:1000"',
              startOffset: range[0],
              endOffset: range[1],
              replacement: '"1000:1000"',
            }
          : {
              title: 'Add non-root user: "1000:1000"',
              startOffset: svcInsertAt,
              endOffset: svcInsertAt,
              replacement: `\n${svcIndent}user: "1000:1000"`,
            };
      findings.push(
        makeFinding({
          ruleId: "DKR010",
          filePath,
          lineIndex,
          startOffset: range[0],
          endOffset: range[1],
          message: userPair
            ? `Service '${svcName}' explicitly runs as root (user: ${userVal}).`
            : `Service '${svcName}' does not specify a non-root 'user:' directive.`,
          quickFix,
        }),
      );
    }

    // DKR011: missing memory limit
    const memLimitPair = getMapPair(svcMap, "mem_limit");
    let hasDeployMemLimit = false;
    if (deployPair && isMap(deployPair.value)) {
      const resources = getMapPair(deployPair.value, "resources");
      if (resources && isMap(resources.value)) {
        const limits = getMapPair(resources.value, "limits");
        if (limits && isMap(limits.value) && getMapPair(limits.value, "memory")) {
          hasDeployMemLimit = true;
        }
      }
    }
    if (!memLimitPair && !hasDeployMemLimit) {
      findings.push(
        makeFinding({
          ruleId: "DKR011",
          filePath,
          lineIndex,
          startOffset: svcStart,
          endOffset: svcEnd,
          message: `Service '${svcName}' has no memory limit (mem_limit or deploy.resources.limits.memory).`,
          quickFix: {
            title: "Add mem_limit: 512m",
            startOffset: svcInsertAt,
            endOffset: svcInsertAt,
            replacement: `\n${svcIndent}mem_limit: 512m`,
          },
        }),
      );
    }

    // DKR013: pid: host or ipc: host
    for (const nsKey of ["pid", "ipc"] as const) {
      const nsPair = getMapPair(svcMap, nsKey);
      if (nsPair && isScalar(nsPair.value) && String(nsPair.value.value).trim() === "host") {
        const [s, e] = getRange(nsPair.value);
        const [lineStart, lineEnd] = fullLineSpan(content, getRange(nsPair.key)[0]);
        findings.push(
          makeFinding({
            ruleId: "DKR013",
            filePath,
            lineIndex,
            startOffset: s,
            endOffset: e,
            message: `Service '${svcName}' shares host namespace (${nsKey}: host).`,
            quickFix: {
              title: `Remove ${nsKey}: host`,
              startOffset: lineStart,
              endOffset: lineEnd,
              replacement: "",
            },
          }),
        );
      }
    }

    // DKR014: missing security_opt no-new-privileges:true
    const secOptPair = getMapPair(svcMap, "security_opt");
    let hasNoNewPriv = false;
    if (secOptPair && isSeq(secOptPair.value)) {
      hasNoNewPriv = secOptPair.value.items.some(
        (it) => isScalar(it) && String(it.value).replace(/\s+/g, "") === "no-new-privileges:true",
      );
    }
    if (!hasNoNewPriv) {
      const quickFix =
        secOptPair && isSeq(secOptPair.value)
          ? (() => {
              const secInsert = lineInsertPointAfter(content, getRange(secOptPair.key)[1]);
              return {
                title: "Add no-new-privileges:true to security_opt",
                startOffset: secInsert,
                endOffset: secInsert,
                replacement: `\n${svcIndent}  - no-new-privileges:true`,
              };
            })()
          : {
              title: "Add security_opt: [no-new-privileges:true]",
              startOffset: svcInsertAt,
              endOffset: svcInsertAt,
              replacement: `\n${svcIndent}security_opt:\n${svcIndent}  - no-new-privileges:true`,
            };
      findings.push(
        makeFinding({
          ruleId: "DKR014",
          filePath,
          lineIndex,
          startOffset: svcStart,
          endOffset: svcEnd,
          message: `Service '${svcName}' is missing security_opt: ["no-new-privileges:true"].`,
          quickFix,
        }),
      );
    }

    // DKR017: missing read_only: true
    const roPair = getMapPair(svcMap, "read_only");
    if (!roPair || (isScalar(roPair.value) && (roPair.value as Scalar).value !== true)) {
      const quickFix =
        roPair && isScalar(roPair.value)
          ? {
              title: "Set read_only: true",
              startOffset: getRange(roPair.value)[0],
              endOffset: getRange(roPair.value)[1],
              replacement: "true",
            }
          : {
              title: "Add read_only: true",
              startOffset: svcInsertAt,
              endOffset: svcInsertAt,
              replacement: `\n${svcIndent}read_only: true`,
            };
      findings.push(
        makeFinding({
          ruleId: "DKR017",
          filePath,
          lineIndex,
          startOffset: svcStart,
          endOffset: svcEnd,
          message: `Service '${svcName}' has a writable root filesystem (read_only: true not set).`,
          quickFix,
        }),
      );
    }

    // DKR018: missing logging max-size rotation
    const logPair = getMapPair(svcMap, "logging");
    let hasLogMaxSize = false;
    if (logPair && isMap(logPair.value)) {
      const opts = getMapPair(logPair.value, "options");
      if (opts && isMap(opts.value) && getMapPair(opts.value, "max-size")) {
        hasLogMaxSize = true;
      }
    }
    if (!hasLogMaxSize) {
      findings.push(
        makeFinding({
          ruleId: "DKR018",
          filePath,
          lineIndex,
          startOffset: svcStart,
          endOffset: svcEnd,
          message: `Service '${svcName}' does not configure log rotation (logging.options.max-size).`,
          quickFix: !logPair
            ? {
                title: 'Add json-file log rotation (max-size: "10m", max-file: "3")',
                startOffset: svcInsertAt,
                endOffset: svcInsertAt,
                replacement: `\n${svcIndent}logging:\n${svcIndent}  driver: json-file\n${svcIndent}  options:\n${svcIndent}    max-size: "10m"\n${svcIndent}    max-file: "3"`,
              }
            : undefined,
        }),
      );
    }
  }

  return findings;
}

/**
 * Deterministic security auditor for .env files (reuses DKR009, DKR016, MCP006, MCP018).
 */
export function auditDotEnv(filePath: string, content: string): Finding[] {
  const findings: Finding[] = [];
  const lineIndex = new LineIndex(content);
  const lines = content.split("\n");
  let offset = 0;

  for (const raw of lines) {
    const lineStart = offset;
    const lineEnd = lineStart + raw.length;
    offset = lineEnd + 1;

    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    const m = raw.match(/^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=\s*(.*)$/);
    if (!m) continue;
    const key = m[1];
    let val = m[2].trim();
    // Strip trailing inline comment for unquoted values
    if (!val.startsWith('"') && !val.startsWith("'")) {
      const hashIdx = val.indexOf(" #");
      if (hashIdx !== -1) val = val.slice(0, hashIdx).trim();
    }
    const unquoted = val.replace(/^["']|["']$/g, "").trim();
    const valStart = lineStart + raw.indexOf("=") + 1;

    if (
      (key === "NODE_TLS_REJECT_UNAUTHORIZED" && unquoted === "0") ||
      (key === "PYTHONHTTPSVERIFY" && unquoted === "0") ||
      (key === "N8N_SECURE_COOKIE" && unquoted.toLowerCase() === "false")
    ) {
      findings.push(
        makeFinding({
          ruleId: "DKR016",
          filePath,
          lineIndex,
          startOffset: valStart,
          endOffset: lineEnd,
          message: `.env weakens transport/cookie security with ${key}=${unquoted}.`,
        }),
      );
      continue;
    }

    if (key === "LD_PRELOAD" || key === "DYLD_INSERT_LIBRARIES" || key === "LD_LIBRARY_PATH") {
      findings.push(
        makeFinding({
          ruleId: "MCP018",
          filePath,
          lineIndex,
          startOffset: lineStart,
          endOffset: lineEnd,
          message: `.env sets process-injection variable '${key}'.`,
        }),
      );
      continue;
    }

    if (/^(?:HOST|BIND_ADDR|LISTEN_ADDR|SERVER_HOST|APP_HOST)$/i.test(key) && unquoted === "0.0.0.0") {
      findings.push(
        makeFinding({
          ruleId: "MCP006",
          filePath,
          lineIndex,
          startOffset: valStart,
          endOffset: lineEnd,
          message: `.env binds ${key} to 0.0.0.0 (all interfaces). Restrict to 127.0.0.1.`,
        }),
      );
      continue;
    }

    const secretKind = detectHardcodedSecret(unquoted, key);
    if (secretKind) {
      findings.push(
        makeFinding({
          ruleId: "DKR009",
          filePath,
          lineIndex,
          startOffset: valStart,
          endOffset: lineEnd,
          message: `.env hardcodes ${secretKind} in '${key}'. Replace with \${${key}} secret injection.`,
        }),
      );
    }
  }

  return findings;
}
