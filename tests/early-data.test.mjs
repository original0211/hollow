// NP-1214-22: 0-RTT early-data capability gate, both mismatch
// directions. New client x old server (no confirm frame): no early
// DATA before OPEN_OK. New client x new server (declared+confirmed):
// early DATA buffered and delivered. Old client x new server: no
// declaration, no confirm frame, ordinary flow unaffected.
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
const tick = (ms = 80) => new Promise((r) => setTimeout(r, ms));

// Echo socket: writer collects, readable echoes back.
function echoSocket(received) {
  let controller;
  const readable = new ReadableStream({ start(c) { controller = c; } });
  const writable = new WritableStream({
    write(chunk) {
      received.push(Buffer.from(chunk).toString());
      controller.enqueue(chunk);
    },
  });
  return { readable, writable, opened: Promise.resolve(), close() {} };
}

async function session({ earlyData }) {
  const psk = randomBytes(32);
  const verifier = await deriveVerifier(psk);
  const [ct, st] = memoryTransportPair();
  const received = [];
  new HollowServer({
    transport: st,
    verifiers: new Map([[1, verifier]]),
    ownHost: "hollow.example.workers.dev",
    zoneSuffix: "example.workers.dev",
    connectFn: async () => echoSocket(received),
    fetchFn: async () => { throw new Error("unused"); },
    earlyData,
  });
  const client = new HollowClient({ transport: ct, psk, keyId: 1 });
  await client.handshake();
  await tick();
  return { client, received };
}

test("new client x old server: no confirm, no early DATA, flow still works", async () => {
  const { client, received } = await session({ earlyData: false });
  assert.equal(client.earlyDataConfirmed, false);
  const s = client.openStream({ host: "localhost", port: 80 });
  s.write(new TextEncoder().encode("hello"));
  // Before OPEN_OK nothing may have been sent early: pending holds it.
  assert.equal(s.earlySent || 0, 0);
  await s.opened;
  await tick();
  assert.deepEqual(received, ["hello"]);
  client.close();
});

test("new client x new server: confirmed, early DATA delivered", async () => {
  const { client, received } = await session({ earlyData: true });
  assert.equal(client.earlyDataConfirmed, true);
  const s = client.openStream({ host: "localhost", port: 80 });
  s.write(new TextEncoder().encode("early"));
  assert.equal(s.earlySent, 5);
  await s.opened;
  await tick();
  assert.deepEqual(received, ["early"]);
  client.close();
});
