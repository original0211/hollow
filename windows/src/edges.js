// Edge-IP selection (plan §5, M2-4 / NP-1114-11): curated Cloudflare anycast
// candidates, refreshable from the Worker's own /edges.json; per-candidate
// landing identification through /meta and handshake-RTT measurement
// (3 probes, median). Presentation rule (plan §5): a candidate is labelled
// by its measured landing — "落地 colo 所在国" — never a promised country.
import https from "node:https";
import net from "node:net";
import { HollowClient } from "../vendor/shared/client-core.js";
import { connectWs } from "../vendor/cli/src/ws-client.js";

// Keep in sync with worker/src/entry.js EDGES (the server copy is what
// /edges.json serves for refresh; this is the shipped fallback).
export const BUILTIN_EDGES = [
  { ip: "104.16.85.20", note: "Cloudflare anycast (104.16/16)" },
  { ip: "104.17.164.30", note: "Cloudflare anycast (104.17/16)" },
  { ip: "104.18.12.149", note: "Cloudflare anycast (104.18/16)" },
  { ip: "104.19.152.10", note: "Cloudflare anycast (104.19/16)" },
  { ip: "104.20.24.10", note: "Cloudflare anycast (104.20/16)" },
  { ip: "104.21.56.100", note: "Cloudflare anycast (104.21/16)" },
  { ip: "104.22.10.10", note: "Cloudflare anycast (104.22/16)" },
  { ip: "172.64.80.100", note: "Cloudflare anycast (172.64/16)" },
  { ip: "172.67.74.152", note: "Cloudflare anycast (172.67/16)" },
  { ip: "104.24.10.20", note: "Cloudflare anycast (104.24/16)" },
];

const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;
export function parseEdgesJson(text) {
  const obj = JSON.parse(text);
  if (!obj || !Array.isArray(obj.edges)) throw new Error("edges payload malformed");
  const out = [];
  for (const e of obj.edges.slice(0, 64)) {
    // v2 payload: bare IP strings (NP-1114-15 dropped the note field).
    const ip = typeof e === "string" ? e : e?.ip;
    if (ip && IPV4.test(ip)) out.push({ ip, note: typeof e === "object" && e ? String(e.note || "").slice(0, 80) : "" });
  }
  if (!out.length) throw new Error("edges payload empty");
  // NP-1214-25: server-side preferred pool rides the payload.
  if (Array.isArray(obj.preferred)) {
    const seen = new Set(out.map((e) => e.ip));
    for (const ip of obj.preferred.slice(0, 300)) {
      if (typeof ip === "string" && IPV4.test(ip) && isCloudflareIp(ip) && !seen.has(ip)) {
        seen.add(ip); out.push({ ip, note: "preferred" });
      }
    }
  }
  return out;
}
export function httpBaseOf(workerUrl) {
  const u = new URL(workerUrl);
  return `https://${u.host}`;
}
export const median = (xs) => {
  const s = [...xs].sort((a, b) => a - b);
  return s[Math.floor(s.length / 2)];
};

// GET the meta endpoint, optionally through a chosen edge IP (SNI/Host stay
// on the host). The path is deployment-specific (NP-1114-15) and arrives via
// the pairing/config channel — there is intentionally no default.
export function fetchMeta(workerUrl, { edgeIp = null, timeoutMs = 8000, path = null } = {}) {
  if (!path) return Promise.reject(new Error("meta path not configured (pairing/config channel)"));
  return new Promise((resolve, reject) => {
    const u = new URL(workerUrl);
    const req = https.request({
      hostname: edgeIp || u.hostname,
      servername: u.hostname,
      port: u.port || 443,
      path,
      headers: edgeIp ? { Host: u.host } : {},
      timeout: timeoutMs,
    }, (res) => {
      let body = "";
      res.on("data", (d) => { body += d; });
      res.on("end", () => {
        try { resolve(JSON.parse(body)); } catch { reject(new Error("/meta: bad JSON")); }
      });
    });
    req.on("timeout", () => req.destroy(new Error("/meta timeout")));
    req.on("error", reject);
    req.end();
  });
}
export function fetchRemoteEdges(workerUrl, { timeoutMs = 8000, path = null } = {}) {
  if (!path) return Promise.reject(new Error("edges path not configured (pairing/config channel)"));
  return new Promise((resolve, reject) => {
    const u = new URL(workerUrl);
    const req = https.request({ hostname: u.hostname, port: u.port || 443, path, timeout: timeoutMs }, (res) => {
      let body = "";
      res.on("data", (d) => { body += d; });
      res.on("end", () => { try { resolve(parseEdgesJson(body)); } catch (e) { reject(e); } });
    });
    req.on("timeout", () => req.destroy(new Error("/edges.json timeout")));
    req.on("error", reject);
    req.end();
  });
}

// NP-1118-59 (fix B): a probe gets the same class of bound as a
// real establishment (NP-1118-49). Before this, handshakeOnce
// passed no timeout to connectWs and raced nothing against the
// Hollow handshake, so one blackholed candidate could hang an
// entire measureEdges run — and with it the bridge's auto
// re-measure — forever.
export const PROBE_TIMEOUT_MS = 10000;

async function handshakeOnce(workerUrl, psk, keyId, edgeIp, timeoutMs = PROBE_TIMEOUT_MS) {
  const t0 = Date.now();
  const transport = await connectWs(workerUrl, { userAgent: "HollowClient/0.1", edgeIp, timeoutMs });
  const client = new HollowClient({ transport, psk, keyId });
  try {
    await Promise.race([
      client.handshake(),
      new Promise((_, rej) => {
        // NOT unref'd: a bounded deadline is real pending work —
        // unref'ing lets the event loop drain out from under the
        // race and the bound silently never fires.
        setTimeout(() => rej(new Error("probe handshake timed out")), Math.max(1, timeoutMs - (Date.now() - t0)));
      }),
    ]);
    return Date.now() - t0;
  } finally {
    try { client.close(); } catch { /* ignore */ }
  }
}

// Race a promise against the time left until `deadline`; on
// expiry the underlying work is abandoned (its late settlement
// is ignored by the race) and the caller records a failure.
function withinDeadline(promise, deadline, what) {
  const remaining = deadline - Date.now();
  if (remaining <= 0) return Promise.reject(new Error(`${what} budget exhausted`));
  return Promise.race([
    promise,
    new Promise((_, rej) => {
      setTimeout(() => rej(new Error(`${what} budget exhausted`)), remaining); // not unref'd: see handshakeOnce
    }),
  ]);
}

// Measure every candidate: 3 handshakes (median RTT) + one /meta landing.
// Failures are recorded per candidate (fail-open at selection time, never
// thrown as a whole). Deps injectable for tests.
export async function measureEdges({ workerUrl, psk, keyId = 1, edges, probe = handshakeOnce, meta = fetchMeta, metaPath = null, onProgress = null, probeTimeoutMs = PROBE_TIMEOUT_MS, candidateBudgetMs = 40000 }) {
  const results = {};
  // NP-1214-25: bounded-parallel candidates (serial at device RTT
  // took minutes; ranked list arrived after carriers settled).
  const queue = [...edges];
  const workers = Array.from({ length: Math.min(8, queue.length) }, async () => {
    while (queue.length) {
      const { ip } = queue.shift();
    // NP-1118-59 (fix B): a per-candidate total budget. A single
    // blackholed candidate costs at most one probe timeout (the
    // first failed probe ends its samples) and can never hold
    // the whole run hostage; 40 s still fits a slow-but-alive
    // candidate (3 probes inside the 10 s probe bound + /meta).
    const deadline = Date.now() + candidateBudgetMs;
    const samples = [];
    let error = null;
    for (let i = 0; i < 3; i++) {
      try { samples.push(await withinDeadline(Promise.resolve().then(() => probe(workerUrl, psk, keyId, ip, probeTimeoutMs)), deadline, "probe")); }
      catch (e) { error = e.message; break; }
    }
    let landing = null;
    if (samples.length === 3) {
      // fetchMeta itself rejects when no path is configured — landing then
      // stays unknown (fail-open), exactly like an unreachable endpoint.
      try { landing = await withinDeadline(Promise.resolve().then(() => meta(workerUrl, { edgeIp: ip, path: metaPath })), deadline, "probe"); } catch { /* landing unknown */ }
    }
    results[ip] = {
      ok: samples.length === 3,
      medianMs: samples.length === 3 ? median(samples) : null,
      colo: landing?.colo || null,
      country: landing?.country || null,
      error: samples.length === 3 ? null : (error || "probe failed"),
      at: new Date().toISOString(),
    };
    if (onProgress) onProgress(ip, results[ip]);
    }
  });
  await Promise.all(workers);
  return results;
}
export function bestEdge(results) {
  let best = null;
  for (const [ip, r] of Object.entries(results || {})) {
    if (r.ok && (best === null || r.medianMs < results[best].medianMs)) best = ip;
  }
  return best;
}
// NP-1117-27: the measured candidates as an RTT-ranked list
// ([{ ip, rttMs }], best first) for per-carrier entry dispersion.
// Only candidates that measured ok AND are still on the candidate
// list qualify; unmeasured or failed candidates are not dialed by
// rank (the single-pin fallback in bestEdge covers the winner).
export function rankedEdges(results, list = BUILTIN_EDGES) {
  const inList = new Set((list || []).map((e) => e.ip));
  const out = [];
  for (const [ip, r] of Object.entries(results || {})) {
    if (r && r.ok && typeof r.medianMs === "number" && inList.has(ip)) {
      out.push({ ip, rttMs: r.medianMs });
    }
  }
  return out.sort((a, b) => a.rttMs - b.rttMs);
}

// NP-1214-20 preferred entry pool (CFDirect optimizer sources):
// wetest per-carrier best list (NP-1214-25), CF-range filtered, merged into candidates;
// two-stage measure (TCP coarse screen top20 -> handshake median).
// Fail-open: any failure keeps the builtin/edges list. The pool is
// only IPs; SNI + PSK auth unchanged.
export const PREFERRED_SOURCES = ["https://www.wetest.vip/page/cloudflare/address_v4.html"];
const CF_V4_CIDRS = [
  "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
  "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
  "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
  "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
  "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
];
const ipv4Int = (ip) => ip.split(".").reduce((a, b) => a * 256 + Number(b), 0);
export function isCloudflareIp(ip) {
  if (!IPV4.test(ip)) return false;
  const v = ipv4Int(ip);
  return CF_V4_CIDRS.some((cidr) => {
    const [base, bits] = cidr.split("/");
    const size = 2 ** (32 - Number(bits));
    return Math.floor(v / size) === Math.floor(ipv4Int(base) / size);
  });
}
export function parsePreferredList(text) {
  const out = [];
  const seen = new Set();
  for (const line of String(text).split("\n")) {
    let host = line.trim().split(/[#\s]/)[0] || "";
    host = host.replace(/:\d+$/, "");
    if (host && !seen.has(host) && isCloudflareIp(host)) {
      seen.add(host);
      out.push(host);
    }
  }
  return out;
}
function fetchText(url, timeoutMs = 6000) {
  return new Promise((resolve) => {
    const req = https.get(url, { timeout: timeoutMs }, (res) => {
      let body = "";
      res.on("data", (d) => { body += d; if (body.length > 262144) req.destroy(); });
      res.on("end", () => resolve(body));
    });
    req.on("timeout", () => { req.destroy(); resolve(""); });
    req.on("error", () => resolve(""));
  });
}
export async function fetchPreferredPool({ sources = PREFERRED_SOURCES, cap = 300 } = {}) {
  const bodies = await Promise.all(sources.map((u) => fetchText(u)));
  const seen = new Set();
  const out = [];
  for (const b of bodies) {
    for (const ip of parsePreferredList(b)) {
      if (!seen.has(ip)) { seen.add(ip); out.push(ip); }
    }
  }
  return out.slice(0, cap);
}
export function tcpProbeRtt(ip, timeoutMs = 2000) {
  return new Promise((resolve) => {
    const t0 = Date.now();
    const sock = net.connect({ host: ip, port: 443 });
    const done = (v) => { try { sock.destroy(); } catch {} resolve(v); };
    sock.setTimeout(timeoutMs, () => done(null));
    sock.on("connect", () => done(Date.now() - t0));
    sock.on("error", () => done(null));
  });
}
export async function coarseScreen(ips, topN = 20, probe = tcpProbeRtt) {
  const results = [];
  let i = 0;
  async function worker() {
    while (i < ips.length) {
      const ip = ips[i++];
      const rtt = await probe(ip);
      if (rtt !== null) results.push({ ip, rtt });
    }
  }
  await Promise.all(Array.from({ length: Math.min(32, ips.length) }, worker));
  results.sort((a, b) => a.rtt - b.rtt);
  return results.slice(0, topN).map((r) => r.ip);
}
