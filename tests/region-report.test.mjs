// NP-1214-08 / spec §7.7: EXIT_REGION_REPORT gating. A session
// without a region header must never receive 0x0C (v0.1.2 interop);
// with regionReport set, the frame arrives once after Finished.
import { test } from "node:test";
import assert from "node:assert/strict";
import { HollowClient } from "../shared/client-core.js";
import { HollowServer } from "../shared/server-core.js";
import { deriveVerifier } from "../shared/protocol.js";
import { randomBytes } from "../shared/crypto.js";

function memoryTransportPair() {
  const a = { cb: null, closeCb: null };
  const b = { cb: null, closeCb: null };
  a.send = (bytes) => setImmediate(() => b.cb && b.cb(bytes));
  b.send = (bytes) => setImmediate(() => a.cb && a.cb(bytes));
  a.close = () => setImmediate(() => b.closeCb && b.closeCb());
  b.close = () => setImmediate(() => a.closeCb && a.closeCb());
  a.closeCarrier = a.close; b.closeCarrier = b.close;
  a.onMessage = (cb) => { a.cb = cb; };
  b.onMessage = (cb) => { b.cb = cb; };
  a.onClose = (cb) => { a.closeCb = cb; };
  b.onClose = (cb) => { b.closeCb = cb; };
  return [a, b];
}
const tick = (ms = 60) => new Promise((r) => setTimeout(r, ms));

async function session(regionReport) {
  const psk = randomBytes(32);
  const verifier = await deriveVerifier(psk);
  const [ct, st] = memoryTransportPair();
  new HollowServer({
    transport: st,
    verifiers: new Map([[1, verifier]]),
    ownHost: "hollow.example.workers.dev",
    zoneSuffix: "example.workers.dev",
    connectFn: async () => { throw new Error("unused"); },
    fetchFn: async () => { throw new Error("unused"); },
    regionReport,
  });
  const client = new HollowClient({ transport: ct, psk, keyId: 1 });
  const reports = [];
  client.onRegionReport = (r) => reports.push(r);
  await client.handshake();
  await tick();
  return { client, reports };
}

test("no region header: no 0x0C frame ever", async () => {
  const { client, reports } = await session(null);
  assert.equal(reports.length, 0);
  assert.equal(client.regionReport, null);
  client.close();
});

test("region session: report status+hint after Finished", async () => {
  const { client, reports } = await session({ status: 1, hint: 0x03 });
  assert.deepEqual(reports, [{ status: 1, hint: 0x03 }]);
  client.close();
});
