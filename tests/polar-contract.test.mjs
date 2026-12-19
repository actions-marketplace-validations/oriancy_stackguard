import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import path from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const sg = require(path.resolve(import.meta.dirname, "../dist/core.cjs"));

function makeMemoryStorage() {
  const map = new Map();
  return {
    get: async (k) => map.get(k),
    store: async (k, v) => map.set(k, v),
    delete: async (k) => map.delete(k),
  };
}

function startMockPolarServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(async (req, res) => {
      let raw = "";
      for await (const chunk of req) raw += chunk;
      const body = raw ? JSON.parse(raw) : {};
      const out = await handler(req.url, body, req.headers);
      res.writeHead(out.status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(out.body));
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({
        baseUrl: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
}

test("PolarLicenseManager contract: real HTTP activate -> validate -> offline 14d grace -> expire -> revoke -> HTTP 500 resilience", async () => {
  let mode = "active";
  const receivedCalls = [];

  const mockServer = await startMockPolarServer((url, body, headers) => {
    receivedCalls.push({ url, body, headers });
    if (url.endsWith("/activate")) {
      if (mode === "http500") return { status: 500, body: { error: "internal" } };
      if (mode === "revoked") return { status: 200, body: { id: "act_rev", status: "revoked" } };
      return {
        status: 200,
        body: {
          id: "act_live_001",
          license_key: { status: "granted", expires_at: null },
        },
      };
    }
    if (url.endsWith("/validate")) {
      if (mode === "revoked") return { status: 200, body: { status: "revoked" } };
      if (mode === "expired") return { status: 200, body: { status: "granted", expires_at: "2020-01-01T00:00:00Z" } };
      if (mode === "http404") return { status: 404, body: { detail: "not found" } };
      return { status: 200, body: { status: "granted", expires_at: null } };
    }
    return { status: 404, body: {} };
  });

  // Redirect POLAR_API_BASE calls to our real local HTTP mock server
  const localFetch = async (input, init) => {
    const rewritten = String(input).replace(sg.POLAR_API_BASE, mockServer.baseUrl);
    const resp = await fetch(rewritten, init);
    return { ok: resp.ok, status: resp.status, json: () => resp.json() };
  };

  try {
    let fakeNow = Date.parse("2026-12-12T12:00:00Z");
    const storage = makeMemoryStorage();
    const mgr = new sg.PolarLicenseManager(storage, localFetch, () => fakeNow);

    // 1. Fresh user without license -> invalid (Free tier)
    const empty = await mgr.verify(false);
    assert.equal(empty.valid, false);

    // 2. HTTP 500 during activation -> throws cleanly, stores nothing
    mode = "http500";
    await assert.rejects(() => mgr.activateAndSave("SG-TEST-KEY-001", "ci-host"), /HTTP 500/);
    assert.equal(await mgr.readStored(), null);

    // 3. Real activation against local HTTP server -> valid & persisted with org_id
    mode = "active";
    const activated = await mgr.activateAndSave("SG-TEST-KEY-001", "ci-host");
    assert.equal(activated.activationId, "act_live_001");
    assert.equal(activated.status, "granted");
    const activateReq = receivedCalls.find((c) => c.url.endsWith("/activate") && c.body.key === "SG-TEST-KEY-001");
    assert.equal(activateReq.body.organization_id, sg.POLAR_ORGANIZATION_ID);

    // 4. Online verify -> valid
    const v1 = await mgr.verify(true);
    assert.equal(v1.valid, true);

    // 5. Offline network outage within 14-day grace -> stays valid (offlineGrace=true)
    const offlineMgr = new sg.PolarLicenseManager(
      storage,
      async () => { throw new Error("ENOTFOUND offline"); },
      () => fakeNow + 5 * 24 * 60 * 60 * 1000
    );
    const graceOk = await offlineMgr.verify(true);
    assert.equal(graceOk.valid, true);
    assert.equal(graceOk.offlineGrace, true);

    // 6. Offline > 14 days grace expired -> valid=false
    const expiredGraceMgr = new sg.PolarLicenseManager(
      storage,
      async () => { throw new Error("ENOTFOUND offline"); },
      () => fakeNow + sg.OFFLINE_GRACE_MS + 60_000
    );
    const graceExpired = await expiredGraceMgr.verify(true);
    assert.equal(graceExpired.valid, false);

    // 6b. Clock rollback (negative ageMs) MUST NOT grant infinite offline grace
    const rollbackMgr = new sg.PolarLicenseManager(
      storage,
      async () => { throw new Error("ENOTFOUND offline"); },
      () => fakeNow - 10 * 24 * 60 * 60 * 1000
    );
    const rollbackRes = await rollbackMgr.verify(true);
    assert.equal(rollbackRes.valid, false);

    // 7. Server revokes key -> immediate invalidation on online check
    mode = "revoked";
    const revokedRes = await mgr.verify(true);
    assert.equal(revokedRes.valid, false);

    // 8. Server reports past expires_at -> valid=false
    mode = "expired";
    const expiredRes = await mgr.verify(true);
    assert.equal(expiredRes.valid, false);

    for (const endpoint of ["/activate", "/validate"]) {
      const calls = receivedCalls.filter(({ url }) => url.endsWith(endpoint));
      assert.ok(calls.length > 0, endpoint);
      for (const { headers } of calls) assert.equal(headers["polar-version"], "2026-10", endpoint);
    }

    // 9. Clear wipes stored secret cleanly
    await mgr.clear();
    assert.equal(await mgr.readStored(), null);
  } finally {
    await mockServer.close();
  }
});
