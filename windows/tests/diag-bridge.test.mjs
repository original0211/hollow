// NP-1210-07 bridge diag export tests: export works while the core
// is failing, never leaks the PSK, summary stays in budget.
import { test as _test } from "node:test";
const test = (name, fn) => _test(name, { timeout: 20000 }, fn);
import assert from "node:assert/strict";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const winDir = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
execFileSync("node", [path.join(winDir, "tools", "prepare-vendor.mjs")], { stdio: "ignore" });
const { CoreBridge } = await import("../src/core-bridge.js");

const PSK = Buffer.alloc(32, 0xab);

test("diag export while carriers cannot establish: no PSK leak, in budget", async () => {
  const bridge = new CoreBridge({
    workerUrl: "wss://hollow.example.workers.dev/",
    psk: PSK,
    poolSize: 4,
    backoffBaseMs: 50,
    makeTransport: async () => { throw new Error("dial refused token=shouldnotleak"); },
  });
  const text = bridge.diagText({ client: "0.3.10", os: "win32/x64", mode: "system-proxy" });
  assert.ok(text.startsWith("HOLLOW-DIAG/1 summary"));
  assert.ok(text.includes("carriers=0/4"));
  assert.ok(!text.includes(PSK.toString("hex")), "psk hex leaked");
  assert.ok(!text.includes("shouldnotleak"), "token leaked");
  assert.ok(text.length <= 2000, `summary ${text.length}`);
  await bridge.disconnect();
});

test("diag flow-fail ring + hideHosts via instrumented client", async () => {
  const bridge = new CoreBridge({
    workerUrl: "wss://hollow.example.workers.dev/",
    psk: PSK,
    poolSize: 2,
    makeTransport: async () => { throw new Error("nope"); },
  });
  // Drive the instrumented openStream wrapper with a fake client
  // whose opened promise rejects (stream-open failure surface).
  const fake = {
    _hollowBirth: { slot: 1, ip: null, bornAt: Date.now() },
    openStream: () => ({
      id: 1,
      opened: Promise.reject(new Error("OPEN_TIMEOUT")),
      onQueued: null,
      reset() {},
    }),
  };
  bridge._instrument(fake);
  const s = fake.openStream({ host: "www.example.com", port: 443 });
  await s.opened.catch(() => {});
  await new Promise((r) => setTimeout(r, 10));
  const shown = bridge.diagText({ client: "0.3.10" });
  assert.ok(shown.includes("www.example.com stage=STREAM_OPEN"), shown);
  assert.ok(shown.includes("slot=1"));
  const hidden = bridge.diagText({ client: "0.3.10", hideHosts: true });
  assert.ok(!hidden.includes("www.example.com"), "host leaked in hide mode");
  assert.equal(bridge.snapshot().diagRecentFlowFail, true);
  await bridge.disconnect();
});

// NP-1210-08 note 4: the renderer duplicates bannerDecision (classic
// script); feed both implementations the same vectors so a one-sided
// threshold change fails here.
test("renderer banner mirror matches shared bannerDecision on vectors", async () => {
  const fs = await import("node:fs");
  const src = fs.readFileSync(new URL("../src/renderer/renderer.js", import.meta.url), "utf8");
  const m = src.match(/function diagBannerDecision[\s\S]*?\n}/);
  assert.ok(m, "renderer mirror not found");
  const mirror = eval(`(${m[0].replace("function diagBannerDecision", "function")})`);
  const { bannerDecision } = await import("../vendor/shared/diag.js");
  const vectors = [
    [0, 0, 4, false, true], [10_000, 0, 4, false, true], [20_000, 0, 4, false, true],
    [30_000, 4, 4, false, false], [40_000, 1, 4, true, true], [80_000, 1, 4, true, true],
    [1_000_000, 1, 4, true, true], [1_100_000, 4, 4, false, false],
    [1_200_000, 1, 4, false, true], [1_300_000, 1, 4, false, true],
  ];
  let a = {}, b = {};
  for (const [nowMs, live, pool, reprobed, recentFlowFail] of vectors) {
    const ra = bannerDecision(a, { nowMs, live, pool, reprobed, recentFlowFail }); a = ra.state;
    const rb = mirror(b, nowMs, live, pool, reprobed, recentFlowFail); b = rb.state;
    assert.equal(rb.show, ra.show, `vector ${nowMs} live=${live}`);
  }
});

// NP-1210-09: missed pong + first-byte timeout marks suspect;
// data arrival disarms.
test("suspect marking: first-byte timeout with missed pong", async () => {
  const bridge = new CoreBridge({
    workerUrl: "wss://hollow.example.workers.dev/",
    psk: PSK, poolSize: 2, suspectFirstByteMs: 40,
    makeTransport: async () => { throw new Error("nope"); },
  });
  const mkStream = () => ({
    id: 1, state: "open", opened: Promise.resolve(), onQueued: null,
    onData: null, write: () => true, reset() {},
  });
  const dead = {
    _hollowBirth: { slot: 0, ip: null, bornAt: Date.now() },
    transport: { lastInboundAt: () => Date.now() - 60_000, pingIntervalMs: 45_000 },
    openStream: mkStream,
  };
  bridge._instrument(dead);
  const s1 = dead.openStream({ host: "a.example.com", port: 443 });
  s1.write(new Uint8Array([1]));
  await new Promise((r) => setTimeout(r, 90));
  assert.equal(dead._hollowSuspect, true, "suspect after first-byte timeout + missed pong");

  const alive = {
    _hollowBirth: { slot: 1, ip: null, bornAt: Date.now() },
    transport: { lastInboundAt: () => Date.now() - 60_000, pingIntervalMs: 45_000 },
    openStream: mkStream,
  };
  bridge._instrument(alive);
  const s2 = alive.openStream({ host: "b.example.com", port: 443 });
  let got = null;
  s2.onData = (c) => { got = c; };
  s2.write(new Uint8Array([1]));
  s2.onData(new Uint8Array([2])); // first byte arrives in time
  await new Promise((r) => setTimeout(r, 90));
  assert.ok(!alive._hollowSuspect, "data arrival disarms");
  assert.deepEqual([...got], [2]);
  await bridge.disconnect();
});

// NP-1210-09: wake reprobe probes slots, rebuilds failures.
test("reprobeAll: healthy pass, 1 fail rebuilds that slot, events ringed", async () => {
  const bridge = new CoreBridge({
    workerUrl: "wss://hollow.example.workers.dev/",
    psk: PSK, poolSize: 2, reprobeTimeoutMs: 60,
    makeTransport: async () => { throw new Error("nope"); },
  });
  bridge._want = true;
  const mkClient = (ok) => ({
    state: "open", streams: new Map(), opensSent: 0, closed: false,
    openStream: () => ({
      opened: ok ? Promise.resolve() : new Promise(() => {}),
      reset() {},
    }),
    close() { this.closed = true; this.state = "dead"; },
  });
  const a = mkClient(true), b = mkClient(true);
  bridge.sessions.adopt(a); bridge.sessions.adopt(b);
  let r = await bridge.reprobeAll("resume");
  assert.deepEqual([r.probed, r.failed], [2, 0]);
  assert.equal(a.closed || b.closed, false);

  b.openStream = () => ({ opened: new Promise(() => {}), reset() {} });
  r = await bridge.reprobeAll("resume");
  assert.deepEqual([r.probed, r.failed], [2, 1]);
  assert.equal(b.closed, true, "failed slot rebuilt");
  assert.equal(a.closed, false, "healthy slot untouched");
  const text = bridge.diagText({ client: "0.3.10" }, { full: true });
  assert.ok(text.includes("wake reprobe (resume)"), text.slice(0, 400));
  await bridge.disconnect();
});

test("NP-1214-01 strategy B early trigger (shadow) vs A no-op", async () => {
  for (const [strategy, expectFires] of [["A", 0], ["B", 1]]) {
    let fires = 0;
    const bridge = new CoreBridge({
      workerUrl: "wss://hollow.example.workers.dev/", psk: Buffer.alloc(32, 1),
      poolSize: 4,
      edgeCandidates: [1, 2, 3, 4].map((i) => ({ ip: `203.0.113.${i}`, rttMs: 100 })),
      measureEdgesFn: async () => { fires++; return bridge.edgeCandidates; },
      selfHealStrategy: strategy,
      remeasureTimeoutMs: 200,
      makeTransport: async () => { throw new Error("no dial"); },
    });
    bridge._want = true;
    const cs = [0, 1, 2, 3].map((i) => {
      const c = {
        state: "open", streams: new Map(), opensSent: 0,
        transport: { lastInboundAt: () => Date.now(), pingIntervalMs: 45000 },
        openStream: () => ({ id: 1, opened: Promise.resolve(), onData: null, write: () => true, reset() {} }),
        close() { this.state = "dead"; },
      };
      c._hollowBirth = { slot: i, ip: `203.0.113.${i + 1}`, bornAt: Date.now() };
      bridge._instrument(c);
      bridge.sessions.adopt(c);
      return c;
    });
    cs[0]._hollowSuspect = true;
    cs[1]._hollowSuspect = true;
    bridge._maybeStrategyBTrigger();
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(fires, expectFires, `strategy ${strategy}`);
    await bridge.disconnect().catch(() => {});
  }
});

test("NP-1214-03 strategy B tick recheck after min-interval suppression", async () => {
  let fires = 0;
  const bridge = new CoreBridge({
    workerUrl: "wss://hollow.example.workers.dev/", psk: Buffer.alloc(32, 1),
    poolSize: 4,
    edgeCandidates: [1, 2, 3, 4].map((i) => ({ ip: `203.0.113.${i}`, rttMs: 100 })),
    measureEdgesFn: async () => { fires++; return bridge.edgeCandidates; },
    selfHealStrategy: "B",
    edgeRemeasureMinIntervalMs: 120,
    remeasureTimeoutMs: 200,
    makeTransport: async () => { throw new Error("no dial"); },
  });
  bridge._want = true;
  const cs = [0, 1, 2, 3].map((i) => {
    const c = {
      state: "open", streams: new Map(), opensSent: 0,
      transport: { lastInboundAt: () => Date.now(), pingIntervalMs: 45000 },
      openStream: () => ({ id: 1, opened: Promise.resolve(), onData: null, write: () => true, reset() {} }),
      close() { this.state = "dead"; },
    };
    c._hollowBirth = { slot: i, ip: `203.0.113.${i + 1}`, bornAt: Date.now() };
    bridge._instrument(c);
    bridge.sessions.adopt(c);
    return c;
  });
  cs[0]._hollowSuspect = true;
  cs[1]._hollowSuspect = true;
  bridge._lastRemeasureAt = Date.now(); // inside min interval: event trigger suppressed
  bridge._maybeStrategyBTrigger();
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(fires, 0, "suppressed by min interval");
  await new Promise((r) => setTimeout(r, 150)); // interval lapses, no new event
  bridge._remeasureTick();
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(fires, 1, "tick recheck fires after suppression lapses");
  await bridge.disconnect().catch(() => {});
});
