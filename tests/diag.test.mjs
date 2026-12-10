// NP-1210-07 diag formatter/sanitizer/banner tests.
// The golden fixture is mirrored in android/core/diag/diag_test.go —
// both sides must produce this exact text (HOLLOW-DIAG/1 同构).
import test from "node:test";
import assert from "node:assert/strict";
import { formatDiag, sanitize, hostOnly, hostHash, bannerDecision } from "../shared/diag.js";

export const FIXTURE = {
  genMs: new Date(2026, 4, 17, 14, 33, 10).getTime(),
  tzName: "Asia/Shanghai",
  snapLabel: "EVENT@14:31:02",
  client: "0.3.10", core: "0.3.10", os: "win32/x64",
  mode: "system-proxy", proxy: "127.0.0.1:2080", tun: "off",
  procUpSec: 7440, connUpSec: 2533,
  sinceMs: new Date(2026, 4, 17, 13, 50, 57).getTime(),
  clockDiffMs: 38, colo: "LHR", ray: "9f3ac21e", metaRttMs: 214, metaAgeSec: 40, srv: "worker-20260501",
  carriers: [
    { slot: 0, entry: "e2", state: "OPEN", upSec: 2281, probeRttMs: 689, deadMs: new Date(2026, 4, 17, 14, 2, 11).getTime(), deadReason: "PONG_TIMEOUT", fail: 0, weight: 1, coolSec: 0 },
    { slot: 1, entry: "e1", state: "BACKOFF", upSec: 0, probeRttMs: null, deadMs: new Date(2026, 4, 17, 14, 31, 2).getTime(), deadReason: "WS_CLOSE_1006", fail: 3, weight: 0.25, coolSec: 87 },
    { slot: 2, entry: "e3", state: "BUILDING", upSec: 0, probeRttMs: null, deadMs: null, fail: 0, weight: 0.6, coolSec: 0 },
    { slot: 3, entry: "e2", state: "OPEN", upSec: 2500, probeRttMs: 812, deadMs: null, fail: 0, weight: 1, coolSec: 0 },
  ],
  entries: [
    { id: "e2", endpoint: "104.21.34.56:443", rank: 1, rttLast: 689, rttEwma: 760, rttMin: 540, ageSec: 8, ok5m: 12, fail5m: 0, demoteSec: 0 },
    { id: "e3", endpoint: "cf3.example:443", rank: 2, rttLast: null, rttEwma: null, rttMin: null, ageSec: 55, ok5m: 2, fail5m: 4, demoteSec: 65 },
    { id: "e1", endpoint: "172.67.10.4:443", rank: 4, rttLast: null, rttEwma: null, rttMin: null, ageSec: 60, ok5m: 0, fail5m: 6, demoteSec: 120 },
  ],
  flowFails: [
    { ms: new Date(2026, 4, 17, 14, 32, 52).getTime(), host: "www.example.com", stage: "STREAM_OPEN", err: "OPEN_TIMEOUT", durMs: 20031, slot: 1, phoenix: 2, giveup: true },
    { ms: new Date(2026, 4, 17, 14, 31, 6).getTime(), host: "api.example.org", stage: "FIRST_FLIGHT", err: "WS_CLOSE_1006", durMs: 3120, slot: 1, phoenix: 2, giveup: true },
    { ms: new Date(2026, 4, 17, 14, 29, 30).getTime(), host: "cdn.example.net", stage: "DNS", err: "UPSTREAM_TIMEOUT", durMs: 5004, slot: null, phoenix: 0, giveup: false },
  ],
  phoenix: { try: 17, saved: 11, giveup: 6, bufDrop: 0, lastSavedAgeSec: 180 },
  dns: { q: 312, ok: 298, fail: 14, timeout: 5, cacheHit: 96, inflight5s: 0,
    upstreams: [
      { addr: "1.1.1.1", ok: 180, fail: 3, lastFailAgeSec: 360, lastFailReason: "TIMEOUT" },
      { addr: "8.8.8.8", ok: 118, fail: 11, lastFailAgeSec: 120, lastFailReason: "TIMEOUT" },
    ] },
  events: [
    { ms: new Date(2026, 4, 17, 14, 31, 2).getTime(), text: "C1 OPEN->DEAD WS_CLOSE_1006" },
    { ms: new Date(2026, 4, 17, 14, 31, 3).getTime(), text: "degrade 3/4->1/4" },
    { ms: new Date(2026, 4, 17, 14, 32, 3).getTime(), text: "reprobe e1=timeout e3=1910ms e2=812ms" },
  ],
  heal: { degradeMs: new Date(2026, 4, 17, 14, 31, 3).getTime(), reprobeMs: new Date(2026, 4, 17, 14, 32, 3).getTime(), result: "PARTIAL", recovered: false, ongoingSec: 127 },
  hideHosts: false,
};

test("diag golden fixture (summary)", () => {
  const out = formatDiag(FIXTURE);
  assert.ok(out.startsWith("HOLLOW-DIAG/1 summary\n"));
  assert.ok(out.includes("carriers=2/4"));
  assert.ok(out.includes("C1 e1 BACKOFF"));
  assert.ok(out.includes("heal: degrade@14:31:03"));
  assert.ok(out.includes("giveup=~6 buf_drop=0"));
  assert.ok(out.length <= 2000, `summary ${out.length} chars`);
});

test("diag sanitize: fake PSK/token/hex/path never appear", () => {
  const fakePsk = "a".repeat(64);
  const d = structuredClone(FIXTURE);
  d.flowFails[0].err = `dial failed psk=${fakePsk} token=sekret123 https://www.example.com/private/path?key=abc123`;
  d.flowFails[0].host = "https://user:pass@www.example.com:8443/private/path?x=1";
  d.events[0].text = `carrier dead key=${fakePsk} 0x${fakePsk}`;
  const out = formatDiag(d);
  assert.ok(!out.includes(fakePsk), "psk leaked");
  assert.ok(!out.includes("sekret123"), "token leaked");
  assert.ok(!out.includes("/private/path"), "path leaked");
  assert.ok(!out.includes("user:pass"), "userinfo leaked");
  assert.ok(out.includes("www.example.com"), "hostname kept");
});

test("diag hideHosts: hash only, no plaintext", () => {
  const d = { ...structuredClone(FIXTURE), hideHosts: true };
  const out = formatDiag(d);
  assert.ok(!out.includes("www.example.com"));
  assert.ok(out.includes(hostHash("www.example.com")));
});

test("diag summary length cap under worst case", () => {
  const d = structuredClone(FIXTURE);
  d.entries = Array.from({ length: 30 }, (_, i) => ({ id: "e" + i, endpoint: `203.0.113.${i}:443`, rank: i + 1, rttLast: 999, rttEwma: 999, rttMin: 999, ageSec: 9, ok5m: 9, fail5m: 9, demoteSec: i > 6 ? 60 : 0 }));
  d.flowFails = Array.from({ length: 20 }, (_, i) => ({ ms: d.genMs - i * 1000, host: "a-very-long-hostname-" + i + ".example.com", stage: "STREAM_OPEN", err: "X".repeat(120), durMs: 20031, slot: 1, phoenix: 2, giveup: true }));
  d.events = Array.from({ length: 20 }, (_, i) => ({ ms: d.genMs - i * 1000, text: "event " + "y".repeat(100) }));
  const out = formatDiag(d);
  assert.ok(out.length <= 2100, `worst-case summary ${out.length}`);
  assert.ok(out.includes("carriers=2/4"), "header/carriers never truncated");
});

test("diag core unreachable label", () => {
  const out = formatDiag({ genMs: FIXTURE.genMs, coreUnreachable: true, carriers: [] });
  assert.ok(out.includes("core=unreachable"));
});

test("banner: all-dead 10s, degraded needs reprobe, once per episode, cooldown", () => {
  let s = {};
  let r = bannerDecision(s, { nowMs: 0, live: 0, pool: 4, reprobed: false, recentFlowFail: true });
  assert.equal(r.show, false); s = r.state;
  r = bannerDecision(s, { nowMs: 10_000, live: 0, pool: 4, reprobed: false, recentFlowFail: true });
  assert.equal(r.show, true); s = r.state;
  r = bannerDecision(s, { nowMs: 20_000, live: 0, pool: 4, reprobed: false, recentFlowFail: true });
  assert.equal(r.show, false, "once per episode"); s = r.state;
  r = bannerDecision(s, { nowMs: 30_000, live: 4, pool: 4, reprobed: false, recentFlowFail: false });
  s = r.state; // recovered -> cooldown 15min
  r = bannerDecision(s, { nowMs: 40_000, live: 1, pool: 4, reprobed: true, recentFlowFail: true });
  s = r.state;
  r = bannerDecision(s, { nowMs: 80_000, live: 1, pool: 4, reprobed: true, recentFlowFail: true });
  assert.equal(r.show, false, "cooldown suppresses");
  // degraded without reprobe never shows
  s = {};
  r = bannerDecision(s, { nowMs: 0, live: 1, pool: 4, reprobed: false, recentFlowFail: true }); s = r.state;
  r = bannerDecision(s, { nowMs: 60_000, live: 1, pool: 4, reprobed: false, recentFlowFail: true });
  assert.equal(r.show, false);
});

test("hostOnly strips scheme/port/path/userinfo", () => {
  assert.equal(hostOnly("https://user:pass@www.example.com:8443/a?b=1"), "www.example.com");
  assert.equal(hostOnly("www.example.com:443"), "www.example.com");
  assert.equal(sanitize("token=abc123 rest"), "token=*** rest");
});
