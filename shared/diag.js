// NP-1210-07 one-tap diagnostic export (HOLLOW-DIAG/1).
// Pure formatter + sanitizer + banner logic, shared by the Windows
// bridge; android/core/diag mirrors this file. Golden-fixture tests
// on both sides pin the same marker lines + length budget (the gen
// line carries local time, so pinning is marker-level, NP-1210-08).
//
// Privacy (design §3): the input is a whitelist shape built by the
// platform aggregator — never a config dump. Every free-text field
// still passes sanitize(): token=/key= pairs and >=32-char hex runs
// are redacted, URLs collapse to hostname. Target hosts keep their
// hostname (single-site vs systemic failure is the point) unless
// hideHosts is on, in which case a stable short hash groups them.

export function sanitize(text) {
  let s = String(text ?? "");
  s = s.replace(/([A-Za-z0-9_-]*?(?:token|key|psk|secret|password|passwd|auth)[A-Za-z0-9_-]*)=([^\s&;]+)/gi, "$1=***");
  s = s.replace(/\b(?:0x)?[0-9a-fA-F]{32,}\b/g, "***");
  s = s.replace(/https?:\/\/([^\s/:?#]+)(?::\d+)?(?:[/?#][^\s]*)?/gi, "$1");
  s = s.replace(/\s+/g, " ").trim();
  return s.slice(0, 120);
}

// Hostname only: strip scheme, port, path, query, userinfo.
export function hostOnly(raw) {
  let s = String(raw ?? "").trim();
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
  s = s.split("/")[0].split("?")[0].split("#")[0];
  if (s.includes("@")) s = s.split("@").pop();
  if (s.startsWith("[")) { const e = s.indexOf("]"); s = e >= 0 ? s.slice(1, e) : s; }
  else s = s.split(":")[0];
  return s.slice(0, 80) || "-";
}

// Stable short grouping hash for hidden-host mode (FNV-1a, 6 hex).
export function hostHash(host) {
  let h = 0x811c9dc5;
  for (let i = 0; i < host.length; i++) { h ^= host.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
  return "h" + h.toString(16).padStart(8, "0").slice(0, 6);
}

export function fmtDur(sec) {
  if (sec == null || !Number.isFinite(sec)) return "-";
  const neg = sec < 0; let a = Math.abs(Math.round(sec));
  const h = Math.floor(a / 3600), m = Math.floor((a % 3600) / 60), s = a % 60;
  let out;
  if (h > 0) out = `${h}h${String(m).padStart(2, "0")}m`;
  else if (m > 0) out = `${m}m${String(s).padStart(2, "0")}s`;
  else out = `${s}s`;
  return (neg ? "-" : "") + out;
}

function fmtClock(ms) {
  if (!ms) return "-";
  const d = new Date(ms);
  const p = (n) => String(n).padStart(2, "0");
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

function fmtGen(ms, tzName) {
  const d = new Date(ms);
  const p = (n) => String(n).padStart(2, "0");
  const off = -d.getTimezoneOffset();
  const sign = off >= 0 ? "+" : "-";
  const oh = p(Math.floor(Math.abs(off) / 60)), om = p(Math.abs(off) % 60);
  const iso = `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}${sign}${oh}:${om}`;
  return tzName ? `${iso}(${tzName})` : iso;
}

const num = (v, suffix = "") => (v == null || !Number.isFinite(v) ? "-" : `${Math.round(v)}${suffix}`);

// data: whitelist shape (see header). opts: {full:boolean}
export function formatDiag(d, opts = {}) {
  const full = !!opts.full;
  const now = d.genMs;
  const age = (ms) => (ms ? Math.round((now - ms) / 1000) : null);
  const lines = [];
  lines.push(`HOLLOW-DIAG/1 ${full ? "full" : "summary"}`);
  lines.push(`gen=${fmtGen(now, d.tzName)} snap=${d.snapLabel || "now"}${d.coreUnreachable ? " core=unreachable" : ""}`);
  lines.push(`client=${d.client || "-"} core=${d.core || "-"} os=${d.os || "-"} mode=${d.mode || "-"} proxy=${d.proxy || "-"} tun=${d.tun || "off"}`);
  lines.push(`proc_up=${fmtDur(d.procUpSec)} conn_up=${fmtDur(d.connUpSec)} since=${fmtClock(d.sinceMs)} clock_diff_vs_meta=${d.clockDiffMs == null ? "-" : (d.clockDiffMs >= 0 ? "+" : "") + Math.round(d.clockDiffMs) + "ms"}`);
  lines.push(`colo=${d.colo || "-"} ray=${d.ray || "-"} meta_rtt=${num(d.metaRttMs, "ms")}@${d.metaAgeSec == null ? "-" : "-" + fmtDur(d.metaAgeSec)} srv=${d.srv || "-"}`);
  const carriers = d.carriers || [];
  const live = carriers.filter((c) => c.state === "OPEN").length;
  lines.push(`carriers=${live}/${carriers.length}`);
  for (const c of carriers) {
    lines.push(` C${c.slot} ${c.entry || "-"} ${c.state} up=${fmtDur(c.upSec)} probe_rtt=${num(c.probeRttMs, "ms")} dead=${c.deadMs ? fmtClock(c.deadMs) + "/" + sanitize(c.deadReason || "-") : "-"} fail=${c.fail ?? 0} w=${c.weight == null ? "-" : c.weight.toFixed(2)} cool=${fmtDur(c.coolSec ?? 0)}`);
  }
  let entries = [...(d.entries || [])].sort((a, b) => (a.rank ?? 99) - (b.rank ?? 99));
  if (!full) {
    const top = entries.slice(0, 6);
    const demoted = entries.slice(6).filter((e) => (e.demoteSec ?? 0) > 0);
    entries = [...top, ...demoted];
  }
  const entryLines = () => [`entries(${full ? "all" : "top6+demoted"}):`, ...entries.map((e) => {
    const rtt = e.rttLast == null && e.rttEwma == null ? "timeout" : `${num(e.rttLast)}/${num(e.rttEwma)}/${num(e.rttMin)}ms`;
    return ` ${e.id} ${sanitize(e.endpoint || "-")} rank=${e.rank ?? "-"} rtt=${rtt} @${e.ageSec == null ? "-" : "-" + fmtDur(e.ageSec)} ok/fail5m=${e.ok5m ?? 0}/${e.fail5m ?? 0} demote=${fmtDur(e.demoteSec ?? 0)}`;
  })];
  const failsAll = [...(d.flowFails || [])].sort((a, b) => b.ms - a.ms);
  let fails = full ? failsAll.slice(0, 20) : failsAll.slice(0, 5);
  const failHead = `flow_fail(shown=latest${fails.length} of recent${Math.min(failsAll.length, 20)}):`;
  const failLines = () => fails.map((f) => {
    const host = hostOnly(f.host);
    const shown = d.hideHosts ? hostHash(host) : host;
    return ` -${fmtDur(age(f.ms) ?? 0)} ${shown} stage=${f.stage || "-"} err=${sanitize(f.err || "-")} dur=${num(f.durMs, "ms")} slot=${f.slot ?? "-"} phoenix=${f.phoenix ?? 0}${f.giveup ? " giveup" : ""}`;
  });
  const ph = d.phoenix || {};
  const phLine = `phoenix conn: try=${ph.try ?? 0} saved=${ph.saved ?? 0} giveup=~${ph.giveup ?? 0} buf_drop=${ph.bufDrop == null ? "-" : ph.bufDrop} last_saved=${ph.lastSavedAgeSec == null ? "-" : "-" + fmtDur(ph.lastSavedAgeSec)}`;
  let dnsLines = [];
  if (d.dns) {
    const dn = d.dns;
    dnsLines.push(`dns q=${dn.q ?? 0} ok=${dn.ok ?? 0} fail=${dn.fail ?? 0} timeout=${dn.timeout ?? 0} cache_hit=${dn.cacheHit ?? 0} inflight5s=${dn.inflight5s ?? 0}`);
    for (const u of dn.upstreams || []) {
      dnsLines.push(` up:${sanitize(u.addr)} ok/fail=${u.ok ?? 0}/${u.fail ?? 0} last_fail=${u.lastFailAgeSec == null ? "-" : "-" + fmtDur(u.lastFailAgeSec) + "/" + sanitize(u.lastFailReason || "-")}`);
    }
  } else dnsLines.push("dns -");
  const eventsAll = [...(d.events || [])].sort((a, b) => b.ms - a.ms);
  let events = (full ? eventsAll.slice(0, 20) : eventsAll.slice(0, 5)).reverse();
  const eventLines = () => ["events(latest" + events.length + "):", ...events.map((e) => ` ${fmtClock(e.ms)} ${sanitize(e.text)}`)];
  let healLine = "heal: -";
  if (d.heal) {
    const h = d.heal;
    healLine = `heal: degrade@${fmtClock(h.degradeMs)} reprobe@${fmtClock(h.reprobeMs)} result=${h.result || "-"} recovered=${h.recovered ? "YES" : "NO"} ongoing=${fmtDur(h.ongoingSec)}`;
  }
  const regionLine = d.region
    ? `region: ${sanitize(d.region.token || "-")} report=${d.region.reportStatus ?? "-"} budget_pct=${d.region.budgetPct ?? "-"} fallback=${d.region.fallback ? "YES" : "NO"}`
    : "region: -";
  const speedLine = d.speed
    ? `speed: hs_rtt_ms=${d.speed.hsRttMs ?? "-"} open_p50_ms=${d.speed.openP50Ms ?? "-"} open_p95_ms=${d.speed.openP95Ms ?? "-"} n=${d.speed.n ?? 0} pool=${d.speed.poolYield ?? "-"} edges=${d.speed.edgesFetch ?? "-"}`
    : "speed: -";
  const assemble = () => [...lines, regionLine, speedLine, ...entryLines(), failHead, ...failLines(), phLine, ...dnsLines, ...eventLines(), healLine].join("\n");
  const limit = full ? 9000 : 2000;
  let truncated = 0;
  let out = assemble();
  // Truncation order (design §5): event tail first, then oldest flow
  // fails. Header, carriers and counters never truncate.
  while (out.length > limit && entries.length > 6) { entries = entries.slice(0, -1); truncated++; out = assemble(); }
  while (out.length > limit && events.length > 0) { events = events.slice(1); truncated++; out = assemble(); }
  while (out.length > limit && fails.length > 0) { fails = fails.slice(0, -1); truncated++; out = assemble(); }
  if (truncated > 0) out += `\ntruncated=${truncated}`;
  return out;
}

// Ring buffer (flow fails / events), newest last.
export class Ring {
  constructor(cap = 20) { this.cap = cap; this.items = []; }
  push(item) { this.items.push(item); if (this.items.length > this.cap) this.items.splice(0, this.items.length - this.cap); }
  list() { return [...this.items]; }
}

// Degrade banner decision (design §6), pure for tests.
// state: {episodeStartMs, shownEpisodeId, cooldownUntilMs, dismissedEpisodeId}
// input: {nowMs, live, pool, reprobed, recentFlowFail}
// Returns {show, episodeId, state} — caller persists state.
export function bannerDecision(state, input) {
  const s = { ...state };
  const { nowMs, live, pool, reprobed, recentFlowFail } = input;
  const degraded = pool > 0 && (live === 0 || live * 4 <= pool);
  if (!degraded) {
    if (s.episodeStartMs != null) { s.episodeStartMs = null; s.cooldownUntilMs = nowMs + 15 * 60 * 1000; }
    return { show: false, state: s };
  }
  if (s.episodeStartMs == null) { s.episodeStartMs = nowMs; s.episodeId = (s.episodeId || 0) + 1; }
  const heldMs = nowMs - s.episodeStartMs;
  const thresholdMet = live === 0 ? heldMs >= 10_000 : heldMs >= 30_000 && reprobed;
  const show = thresholdMet && recentFlowFail && nowMs >= (s.cooldownUntilMs || 0)
    && s.shownEpisodeId !== s.episodeId && s.dismissedEpisodeId !== s.episodeId;
  if (show) s.shownEpisodeId = s.episodeId;
  return { show, episodeId: s.episodeId, state: s };
}
