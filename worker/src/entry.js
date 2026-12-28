// Hollow Worker entry (bundled into worker/src/index.js by tools/build-worker.mjs
// together with shared/crypto.js, shared/protocol.js, shared/server-core.js).
// Cloudflare script name: injected at deploy time from out-of-repo
// config and never recorded in this repo (NP-1114-47).
import { connect } from "cloudflare:sockets";

// §2-4: unauthenticated, non-Upgrade requests get exactly this fixed page:
// no protocol information, no outbound action. Changing these bytes changes
// the unauthenticated response surface and must be logged per spec §10.
const STATIC_PAGE = "<!doctype html><html><head><title>ok</title></head><body><p>ok</p></body></html>\n";

// NP-1114-11 added read-only meta + edges endpoints; the M2 red-team sweep
// (NP-1114-15) tightened that disposition into its final form: both
// endpoints live at unguessable paths carrying a deployment-random segment
// held in the META_SEG secret (never in this repo), the edges payload is
// IPs only, and every other non-Upgrade path still gets exactly the static
// page — the formal tightening of the frozen §2-4 surface. Clients learn
// the paths through the pairing/config channel.
const EDGES = [
  "104.16.85.20", "104.17.164.30", "104.18.12.149", "104.19.152.10",
  "104.20.24.10", "104.21.56.100", "104.22.10.10", "104.24.10.20",
  "172.64.80.100", "172.67.74.152",
];

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

function cfTransport(serverWs) {
  let msgCb = null, closeCb = null;
  serverWs.accept();
  serverWs.addEventListener("message", (ev) => {
    if (!msgCb) return;
    const d = ev.data;
    msgCb(d instanceof ArrayBuffer ? new Uint8Array(d) : new Uint8Array(d));
  });
  serverWs.addEventListener("close", () => { if (closeCb) closeCb(); });
  serverWs.addEventListener("error", () => { if (closeCb) closeCb(); });
  return {
    send(b) { try { serverWs.send(b); } catch {} },
    close() { try { serverWs.close(1000); } catch {} },
    closeCarrier() { try { serverWs.close(1000); } catch {} }, // §8.1: code 1000, no reason
    onMessage(cb) { msgCb = cb; },
    onClose(cb) { closeCb = cb; },
  };
}

export default {
  async fetch(request, env) {
    const reqUrl = new URL(request.url);
    const seg = env.META_SEG || null; // NP-1114-15: unguessable-path segment
    if (seg && request.method === "GET" && reqUrl.pathname === `/${seg}/meta`) {
      const cf = request.cf || {};
      return Response.json({ colo: cf.colo || null, country: cf.country || null });
    }
    if (seg && request.method === "GET" && reqUrl.pathname === `/${seg}/edges.json`) {
      // NP-1214-25: preferred pool fetched server-side (client-side
      // direct fetch of the list host is unreachable on the device
      // path); cached per isolate, fail-open to builtin only.
      const preferred = await preferredPool().catch(() => []);
      return Response.json({ version: 3, edges: EDGES, preferred });
    }
    if ((request.headers.get("Upgrade") || "").toLowerCase() !== "websocket") {
      return new Response(STATIC_PAGE, {
        headers: { "content-type": "text/html; charset=utf-8" },
      });
    }
    // §7.7 region mode: valid token + DO binding -> session
    // terminates inside a DO created with the location hint.
    // Required without DO capability -> refuse (never silently
    // direct). No/invalid header -> direct, byte-identical.
    const regionToken = request.headers.get("X-Hollow-Exit-Region");
    const hint = regionToken ? REGIONS[regionToken] : undefined;
    if (regionToken && hint === undefined &&
        request.headers.get("X-Hollow-Exit-Region-Required") === "1") {
      // NP-1214-13: invalid token + Required refuses, never direct.
      return new Response(STATIC_PAGE, {
        headers: { "content-type": "text/html; charset=utf-8" },
      });
    }
    if (hint !== undefined) {
      const required = request.headers.get("X-Hollow-Exit-Region-Required") === "1";
      if (env.HOLLOW_DO) {
        const stub = env.HOLLOW_DO.get(env.HOLLOW_DO.newUniqueId(), { locationHint: regionToken });
        return stub.fetch(request);
      }
      if (required) {
        return new Response(STATIC_PAGE, {
          headers: { "content-type": "text/html; charset=utf-8" },
        });
      }
      return terminate(request, env, { status: 0, hint });
    }
    return terminate(request, env, null);
  },
};

function terminate(request, env, regionReport) {
    const verifiers = new Map();
    if (env.PSK_V_HEX) verifiers.set(1, hexToBytes(env.PSK_V_HEX));
    if (env.PSK_V_HEX_2) verifiers.set(2, hexToBytes(env.PSK_V_HEX_2));
    const host = new URL(request.url).host;
    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    const transport = cfTransport(server);
    new HollowServer({
      transport,
      verifiers,
      ownHost: host,
      zoneSuffix: host.split(".").slice(1).join("."),
      connectFn: async ({ hostname, port }) => connect({ hostname, port }),
      fetchFn: (url, init) => fetch(url, init),
      regionReport,
      earlyData: request.headers.get("X-Hollow-Early-Data") === "1",
      edgesReport: request.headers.get("X-Hollow-Edges") === "1" ? preferredPool().catch(() => []) : null,
    });
    return new Response(null, { status: 101, webSocket: client });
}

// §7.7 DO terminator: session state lives only in instance memory,
// never DO storage. The hint was applied at creation by the entry
// Worker; report status 1 (hint adopted) per spec — actual egress
// country is not knowable server-side and is never reported.
export class HollowDO {
  constructor(state, env) {
    this.env = env;
  }
  async fetch(request) {
    const regionToken = request.headers.get("X-Hollow-Exit-Region");
    const hint = regionToken ? REGIONS[regionToken] : 0;
    return terminate(request, this.env, { status: 1, hint });
  }
}

// NP-1214-25 server-side preferred pool. Source is wetest (微测网)
// per-carrier best CF IPs; bestcf random-region lists contain
// non-CF servers (0/317 CF yield measured) and are not used.
const PREFERRED_SOURCES = ["https://www.wetest.vip/page/cloudflare/address_v4.html"];
const CF_V4_CIDRS = [
  "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
  "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
  "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
  "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
  "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
];
function ipToInt(ip) {
  const p = ip.split(".").map(Number);
  if (p.length !== 4 || p.some((n) => !(n >= 0 && n <= 255))) return null;
  return ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0;
}
function isCfIp(ip) {
  const v = ipToInt(ip);
  if (v === null) return false;
  return CF_V4_CIDRS.some((cidr) => {
    const [base, bits] = cidr.split("/");
    const b = ipToInt(base), n = Number(bits);
    return (v >>> (32 - n)) === (b >>> (32 - n));
  });
}
let poolCache = { at: 0, ips: [] };
async function preferredPool() {
  if (Date.now() - poolCache.at < 3600_000 && poolCache.ips.length) return poolCache.ips;
  const texts = await Promise.all(PREFERRED_SOURCES.map(async (u) => {
    const r = await fetch(u, { signal: AbortSignal.timeout(6000) });
    return r.ok ? await r.text() : "";
  }));
  const seen = new Set(); const ips = [];
  for (const t of texts) for (const line of t.split("\n")) {
    const m = line.match(/(\d+\.\d+\.\d+\.\d+)/);
    if (m && isCfIp(m[1]) && !seen.has(m[1])) { seen.add(m[1]); ips.push(m[1]); }
    if (ips.length >= 300) break;
  }
  // NP-1214-27: negative cache — empty yield still stamps the
  // cache (5 min) so edges requests don't each wait on the fetch.
  poolCache = { at: Date.now() - (ips.length ? 0 : 3300_000), ips };
  return ips;
}
