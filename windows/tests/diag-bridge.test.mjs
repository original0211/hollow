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
