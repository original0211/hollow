// Electron main (M2-1…M2-3): single instance, tray-resident; the CoreBridge
// owns protocol state, SOCKS lifecycle follows connect/disconnect, every exit
// path disconnects the bridge (closing the SOCKS port) and restores the
// system proxy. Pairing/import (M2-3): every import payload — paste, file,
// QR, or an OS-delivered hollow:// link — is staged in memory only and
// applied solely after the in-app confirmation (red-team correction 4);
// payloads are never logged.
import { app, BrowserWindow, Tray, Menu, ipcMain, nativeImage, dialog, clipboard, powerMonitor, nativeTheme } from "electron";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { CoreBridge } from "./core-bridge.js";
import { loadConfig, saveConfig, loadOrCreatePsk, loadPsk, writePsk, tightenPskAcl, verifierHex, PskCorruptError, pskStatus, configDir, validPort } from "./config.js";
import { parseAnyPayload, previewOf, buildExportObject, buildLink, qrDataUrl, bgraToRgba, decodeQrFromPixels, validateWorkerUrl, validateHttpPath } from "./pairing.js";
import { BUILTIN_EDGES, fetchRemoteEdges, fetchMeta, measureEdges, bestEdge, rankedEdges, fetchPreferredPool, coarseScreen, isCloudflareIp } from "./edges.js";
import { makePacProvider, startPacServer } from "./pac.js";
import * as sysproxy from "./sysproxy.js";
import { HelperClient, HELPER_PIPE_PATH } from "./helper-client.js";
import { resolveHelperFiles, ensureHelperRunning } from "./helper-launch.js";
import { runWizard, deleteDeployedWorker, WIZARD_SCRIPT_NAME } from "./deploy-wizard.js";
import { cfApiFor as cfApiForImpl, cfDeployScript as cfDeployScriptImpl, probeWizardLiveness as probeWizardLivenessImpl } from "./wizard-effects.js";
import { loadCfToken, writeCfToken, deleteCfToken, cfTokenTail } from "./config.js";
import { HollowClient } from "../vendor/shared/client-core.js";
import { connectWs } from "../vendor/cli/src/ws-client.js";
import { deriveVerifier } from "../vendor/shared/protocol.js";
import net from "node:net";
import { HelperWatch } from "./helper-watch.js";
import { planTunEnable, planCandidateRefresh, edgeModeDisabledInTun } from "./tun-policy.js";
import { formatDiag } from "../vendor/shared/diag.js";
import { TunGraceSupervisor, createStaleRestoreHandler, tunStatusView, modeFamily } from "./tun-supervisor.js";
import { readNetcfgBackup } from "./netcfg-backup.js";
import { execFile } from "node:child_process";
import dns from "node:dns/promises";

const here = path.dirname(fileURLToPath(import.meta.url));
// One data home (NP-1114-35): Electron's userData (Chromium profile and
// caches) lives INSIDE the Hollow config dir — not in a second dir
// derived from package.json's name (%APPDATA%\hollow-windows), which is
// how the true-device run ended up with two homes. configDir() is the
// single source of truth. Pre-existing hollow-windows dirs hold only
// Chromium caches (Hollow data always lived in configDir()) and are
// ignored — no migration, and nothing is ever auto-deleted.
try {
  app.setPath("userData", configDir());
  console.log(`userData: unified into the config dir (${configDir()})`);
} catch (e) {
  // Never silent (NP-1114-35 closeout): if unification fails the two
  // homes diverge again — that fact must be visible in the log.
  console.log(`userData: unification FAILED (${e.message}) — Electron default applies (${app.getPath("userData")}); config/PSK still use the config dir`);
}
let cfg = loadConfig();
// Config persistence must never take the app down (M2-5 hardening): a locked
// or temporarily unwritable config dir logs and keeps the in-memory state.
function safeSave() {
  try { saveConfig(cfg); } catch (e) { log(`config save failed (continuing in-memory): ${e.message}`); }
}
const logs = [];
function log(m) {
  const line = `${new Date().toISOString()} ${m}`;
  logs.push(line); if (logs.length > 300) logs.shift();
  if (win && !win.isDestroyed()) win.webContents.send("hollow:log", line);
}

let win = null, tray = null, bridge = null, proxyOn = false, bridgeError = null;

// NP-1118-01 (a): 1 s traffic sampler — turns the bridge's cumulative
// wire counters into per-second rates for the status view.
// Display-only; the counters never feed any decision.
let lastTraffic = null, lastTrafficAt = 0, lastTrafficBridge = null;
setInterval(() => {
  if (!bridge || !win || win.isDestroyed()) { lastTraffic = null; lastTrafficBridge = null; return; }
  const t = bridge.snapshot().traffic;
  const now = Date.now();
  if (lastTraffic && lastTrafficBridge === bridge && now > lastTrafficAt) {
    const dt = (now - lastTrafficAt) / 1000;
    win.webContents.send("hollow:event", {
      type: "traffic",
      upRate: Math.max(0, Math.round((t.up - lastTraffic.up) / dt)),
      downRate: Math.max(0, Math.round((t.down - lastTraffic.down) / dt)),
      up: t.up, down: t.down,
    });
  }
  lastTraffic = t; lastTrafficAt = now; lastTrafficBridge = bridge;
}, 1000);

function getBridge() {
  if (!bridge) {
    let psk;
    try { psk = loadOrCreatePsk(); }
    catch (e) {
      // Corrupt PSK: Error state, no silent regeneration (NP-1114-07).
      bridgeError = e instanceof PskCorruptError ? e.message : String(e.message || e);
      log(`PSK error: ${bridgeError}`);
      return null;
    }
    bridgeError = null;
    bridge = new CoreBridge({ workerUrl: cfg.workerUrl, psk, keyId: cfg.keyId, log, edgeIp: resolveEdgeIp(), poolSize: cfg.poolSize, exitRegion: cfg.exitRegion || null, regionBudgetUsedSec: (cfg.regionBudget && cfg.regionBudget.date === new Date().toISOString().slice(0, 10)) ? cfg.regionBudget.usedSec : 0, edgeCandidates: cfg.edgeMode === "auto" ? rankedEdges(cfg.edgeResults || {}, edgeList()) : null,
      // NP-1118-53: degraded-pool auto re-measurement (the bridge
      // only invokes this while a ranked candidate list is active).
      measureEdgesFn: async () => {
        // NP-1214-20: merge preferred pool (6 h cache in cfg,
        // fail-open), TCP coarse screen, then handshake median.
        let list = edgeList();
        try {
          let pool = (bridge && bridge.serverPool && bridge.serverPool.length)
            ? bridge.serverPool.filter(isCloudflareIp) // NP-1228-03 frame pool first
            : (cfg.preferredPool && Date.now() - cfg.preferredPool.at < 6 * 3600e3)
            ? cfg.preferredPool.ips.filter(isCloudflareIp) : null; // NP-1214-22 cache re-filter
          if (!pool) {
            pool = await fetchPreferredPool();
            if (pool.length) cfg = { ...cfg, preferredPool: { at: Date.now(), ips: pool } };
          }
          if (pool && pool.length) {
            const seen = new Set(list.map((e) => e.ip));
            const merged = [...list];
            for (const ip of pool) if (!seen.has(ip)) merged.push({ ip, note: "preferred" });
            const screened = await coarseScreen(merged.map((e) => e.ip), 16);
            for (const e of list) { // builtin quota 4
              if (screened.length >= 20) break;
              if (!screened.includes(e.ip)) screened.push(e.ip);
            }
            if (screened.length) list = screened.map((ip) => ({ ip, note: "preferred" }));
          }
        } catch { /* fail-open to edgeList */ }
        const results = await measureEdges({ workerUrl: cfg.workerUrl, psk, keyId: cfg.keyId, edges: list, metaPath: cfg.metaPath });
        cfg = { ...cfg, edgeResults: results };
        safeSave();
        return rankedEdges(results, list);
      } });
    setInterval(() => {
      if (bridge && bridge.exitRegion) {
        cfg = { ...cfg, regionBudget: { date: new Date().toISOString().slice(0, 10), usedSec: Math.round(bridge.regionBudgetUsedSec) } };
        safeSave();
      }
    }, 60000).unref?.();
    let restoring = false;
    bridge.onEvent((ev) => {
      // RF-06-03: if the bridge lands in its Error terminal state while the
      // system proxy points at us, give the user's proxy back immediately —
      // a dead carrier must not blackhole their browsing. Reconnecting is
      // transient and deliberately does NOT restore.
      if (ev.type === "state" && tunOn) grace.noteBridgeStatus(ev.state);
      if (ev.type === "state" && ev.state === "error" && proxyOn && !restoring && modeFamily(cfg.proxyMode) === "sysproxy") {
        restoring = true;
        log("bridge entered Error terminal state — restoring system proxy");
        teardownProxy().finally(() => { restoring = false; });
      }
      // NP-1117-19 (item 5): piggyback runtime proxy verification on
      // state events while the proxy is on.
      if (ev.type === "state" && (ev.state === "connected" || ev.state === "reconnecting")
          && proxyOn && modeFamily(cfg.proxyMode) === "sysproxy") {
        void verifyProxyInBackground();
      }
      // NP-1118-01 (h): remember that this configuration has
      // connected successfully once — auto-connect and the
      // first-run gate both key off it.
      if (ev.type === "state" && ev.state === "connected" && !cfg.lastConnectedAt) {
        cfg = { ...cfg, lastConnectedAt: Date.now() };
        safeSave();
        log("first successful connection recorded (auto-connect armed)");
      }
      // Landing identification (M2-4): on each fresh Connected, read /meta
      // through the same edge selection and surface where we landed.
      if (ev.type === "state" && ev.state === "connected") {
        if (!cfg.metaPath) { log("landing identification skipped: meta path not configured (pairing/config channel)"); return; }
        fetchMeta(cfg.workerUrl, { edgeIp: bridge ? bridge.edgeIp : null, path: cfg.metaPath })
          .then((m) => {
            lastMeta = { ...m, atMs: Date.now() };
            log(`landing: colo ${m.colo || "?"} / country ${m.country || "?"}${bridge && bridge.edgeIp ? ` via edge ${bridge.edgeIp}` : " (default route)"}`);
            if (win && !win.isDestroyed()) win.webContents.send("hollow:meta", { ...m, edgeIp: bridge ? bridge.edgeIp : null });
          })
          .catch(() => log("landing identification failed (/meta unreachable) — continuing without it"));
      }
    });
    bridge.onEvent((ev) => {
      if (win && !win.isDestroyed()) win.webContents.send("hollow:event", ev);
      if (tray) tray.setToolTip(`Hollow — ${ev.state || bridge.state}`);
    });
  }
  return bridge;
}

async function restoreProxyQuietly() {
  if (process.platform !== "win32") return;
  try {
    const r = await sysproxy.restore(log);
    if (r.restored) log(`system proxy restored (mode=${r.mode})`);
    else if (r.mode === "snapshot" || r.mode === "degraded-corrupt-backup") log(`WARNING proxy restore incomplete: ${JSON.stringify(r)}`);
  } catch (e) { log(`proxy restore failed: ${e.message}`); }
  proxyOn = false;
}

// Wait until the bridge reports Connected (or a terminal/timeout outcome).
function waitConnected(b, ms = 30000) {
  if (b.state === "connected") return Promise.resolve(true);
  return new Promise((resolve) => {
    const to = setTimeout(() => { cleanup(); resolve(false); }, ms);
    const on = (ev) => {
      if (ev.type !== "state") return;
      if (ev.state === "connected") { cleanup(); resolve(true); }
      if (ev.state === "error") { cleanup(); resolve(false); }
    };
    const cleanup = () => { clearTimeout(to); };
    b.onEvent(on);
  });
}

async function doConnect() {
  const b = getBridge();
  if (!b) return; // PSK error already logged + surfaced via getState
  try {
    await b.startSocks(cfg.socksPort);
  } catch (e) {
    // NP-1117-07 (Q4): the SOCKS entry is the only local door. If it did
    // not come up, connecting anyway would let the system proxy be
    // enabled against the configured port where nothing listens — a
    // blackhole. Fail closed: no connect, no proxy enable, and the UI
    // gets the error state with the cause.
    log(`socks start failed: ${e.message} — not connecting; system proxy NOT enabled`);
    b._setState("error", `socks start failed: ${e.message}`);
    return;
  }
  if (modeFamily(cfg.proxyMode) === "tun" && process.platform === "win32") {
    // TUN (T-4): helper takeover + bearer pin BEFORE the bridge dials, so
    // the carrier itself can only ever leave via its pinned /32.
    try {
      await enableTun(b);
    } catch (e) {
      if (e && typeof e.code === "string" && e.code.startsWith("TUN_")) {
        // NP-1117-07 (d4) honest surface, extended by NP-1118-38:
        // every launch-path failure gets its own named state —
        // nothing was changed on the system, TUN is simply not on.
        const copy = {
          TUN_HELPER_MISSING: "TUN 助手文件缺失（hollow-tun-helper.exe / wintun.dll 不在程序目录），本模式不可用",
          TUN_HELPER_BROKEN: "TUN 助手校验失败（wintun.dll 缺失或非钉版构建），本模式不可用",
          TUN_UAC_CANCELED: "已取消管理员授权，TUN 未启用",
          TUN_LAUNCH_FAILED: `TUN 助手拉起失败：${e.message}`,
          TUN_HELPER_DOWN: "TUN 助手未能就绪，本模式尚未启用",
        }[e.code] ?? `TUN 启用失败：${e.message}`;
        log(`TUN enable failed [${e.code}]: ${e.message}`);
        b._setState("error", copy);
      } else {
        log(`TUN enable failed: ${e.message} — not connecting (no silent fallback to a bare SOCKS)`);
      }
      return;
    }
    await b.connect();
    const okTun = await waitConnected(b);
    if (!okTun) {
      log("TUN: carrier did not reach Connected — unwinding the takeover");
      await disableTun();
      return;
    }
    log("TUN mode active (system proxy untouched — routing takeover only)");
    return;
  }
  await b.connect();
  if ((cfg.proxyMode === "global" || cfg.proxyMode === "pac") && process.platform === "win32") {
    // Enable only once traffic can actually flow (M2-2): a proxy pointing at
    // a dead carrier would blackhole the user's browsing.
    const ok = await waitConnected(b);
    if (ok) {
      try { await applyProxyMode(b); }
      catch (e) { log(`system proxy enable failed: ${e.message}`); }
    } else {
      log("system proxy NOT enabled: carrier did not reach Connected");
    }
  }
}

// Apply the saved sysproxy-family mode against a live bridge
// (NP-1117-07 d2): one path for connect time AND for a settings save
// while connected, so a mode change takes effect immediately instead
// of at the next connect. "off" tears down (registry restored at
// once); global<->pac switches the written form under the held
// snapshot (the user's original state is never touched).
async function applyProxyMode(b) {
  // NP-1117-19 (item 4): the switch ORDER lives in
  // sysproxy.applyProxyModeCore (unit-tested) — pac->global writes
  // the registry before the PAC endpoint closes, never the reverse.
  await sysproxy.applyProxyModeCore(cfg.proxyMode, {
    enableGlobal: async () => {
      await sysproxy.enableGlobal(b.socksPort || cfg.socksPort, log);
      proxyOn = true;
      log(`system proxy enabled (global, http=127.0.0.1:${b.socksPort || cfg.socksPort})`);
    },
    stopPac,
    startPac: async () => { await startPac(b); },
    enablePac: async () => {
      await sysproxy.enablePac(pacServer.url, log);
      proxyOn = true;
      log(`system proxy enabled (PAC, ${pacServer.url})`);
    },
    teardown: teardownProxy,
  });
}

// NP-1117-19 (item 5): runtime re-verification. While our proxy is
// on, bridge state events piggyback a check of the four registry
// values against what we wrote; an external change is logged and the
// current mode is re-asserted (visibly, never silently). Runs only
// on connected/reconnecting events — a disconnected bridge never
// touches the registry here.
let verifyingProxy = false;
async function verifyProxyInBackground() {
  if (verifyingProxy || process.platform !== "win32" || !bridge) return;
  verifyingProxy = true;
  try {
    let expected = null;
    if (cfg.proxyMode === "global") expected = sysproxy.writtenFor(bridge.socksPort || cfg.socksPort);
    else if (cfg.proxyMode === "pac" && pacServer) expected = sysproxy.writtenForPac(pacServer.url);
    if (!expected) return;
    const v = await sysproxy.verifyAgainst(expected, log);
    if (v && !v.ok) {
      log(`proxy: registry changed externally (mismatch: ${v.mismatches.join(",")}) — re-asserting ${cfg.proxyMode} mode`);
      await applyProxyMode(bridge);
    }
  } catch (e) { log(`proxy: runtime verification failed: ${e.message}`); }
  finally { verifyingProxy = false; }
}

// PAC endpoint (M2-4): serves the live PAC (SOCKS port + direct list are
// read per request, so edits apply without a restart). The URL carries a
// per-install random segment (H-15-01): a generic loopback /proxy.pac URL
// would be a weak fingerprint for the proxy self-heal judgement; the random
// segment makes our written AutoConfigURL installation-specific.
let pacServer = null;
let pacProvider = null;
function ensurePacSeg() {
  if (!cfg.pacSeg) {
    cfg = { ...cfg, pacSeg: crypto.randomBytes(8).toString("hex") };
    safeSave();
  }
  return cfg.pacSeg;
}
async function startPac(b) {
  if (pacServer) return pacServer;
  // NP-1117-19 (item 2): the PAC comes from the provider — the live
  // bridge port or the last good PAC, never a config-guessed port.
  if (!pacProvider) {
    pacProvider = makePacProvider({
      getPort: () => bridge && bridge.socksPort,
      getDirectHosts: () => cfg.directHosts || [],
      log,
    });
  }
  pacServer = await startPacServer({
    preferredPort: cfg.pacPort || 18080,
    log,
    pathSeg: ensurePacSeg(),
    getPac: pacProvider.getPac,
  });
  return pacServer;
}
async function stopPac() {
  if (pacServer) { const s = pacServer; pacServer = null; await s.close().catch(() => {}); }
}
// One teardown for every exit path (disconnect, quit, RF-06-03 error path):
// stop serving PAC, then give the registry back.
async function teardownProxy() {
  await stopPac();
  if (proxyOn) await restoreProxyQuietly();
}
function resolveEdgeIp() {
  if (cfg.edgeMode === "manual") return cfg.preferredEdgeIp || null;
  if (cfg.edgeMode === "auto") return bestEdge(cfg.edgeResults || {});
  return null;
}
// NP-1117-27: keep the bridge's single pin and its ranked candidate
// list in step with the current selection/measurement. Dispersion
// (the ranked list) is an auto-mode behavior; manual and default
// modes keep the single-entry behavior.
function syncBridgeEdges() {
  if (!bridge) return;
  bridge.setEdgeIp(resolveEdgeIp());
  bridge.setEdgeCandidates(cfg.edgeMode === "auto" ? rankedEdges(cfg.edgeResults || {}, edgeList()) : null);
}

async function doDisconnect() {
  if (tunOn) await disableTun();
  await teardownProxy();
  if (bridge) await bridge.disconnect();
}

// ---- TUN mode (T-4 integration, NP-1114-25) ----
// The helper owns the routing takeover; this process owns the plan
// (tun-policy), the grace orchestration (tun-supervisor) and the stale
// action path. Mode families are mutually exclusive: proxyMode "tun"
// never touches the sysproxy path and vice versa.
let helperClient = null, helperWatch = null, helperStatusCache = null, tunOn = false;
const grace = new TunGraceSupervisor({
  monoNow: () => performance.now(),
  onAutoRestore: (reason) => {
    log(`TUN auto-restore: ${reason} — returning the system to its pre-TUN state`);
    disableTun().catch((e) => log(`TUN auto-restore failed: ${e.message}`));
  },
});
// ---- Helper launch (NP-1118-38) ----
// Resolution: the portable/loose layout keeps hollow-tun-helper.exe
// and wintun.dll next to the app exe; the dev layout stages them
// under dist/. helper-launch.js holds the decision logic; the real
// effects (fs, PowerShell elevation, pipe probes) live here.
function resolveHelper() {
  return resolveHelperFiles({
    appDir: path.dirname(process.execPath),
    fallbackDir: path.join(here, "..", "dist"),
    exists: (p) => fs.existsSync(p),
  });
}
function helperExePath() {
  const r = resolveHelper();
  return r.ok ? r.exe : path.join(here, "..", "dist", "hollow-tun-helper.exe");
}
function psQuote(s) { return "'" + String(s).replace(/'/g, "''") + "'"; }
// Elevated start via ShellExecute "runas" (PowerShell Start-Process
// -Verb RunAs). {wait:false} returns once the consent is granted and
// the process created; {wait:true} also waits for its exit code
// (for --restore-tun). A declined prompt resolves canceled:true —
// Start-Process throws "canceled by the user" in that case.
function spawnElevated(exe, args = [], { wait = false, timeoutMs = 120000 } = {}) {
  return new Promise((resolve) => {
    const argList = args.length ? ` -ArgumentList ${args.map(psQuote).join(",")}` : "";
    const cmd = wait
      ? `$p = Start-Process -FilePath ${psQuote(exe)}${argList} -Verb RunAs -Wait -PassThru; exit $p.ExitCode`
      : `Start-Process -FilePath ${psQuote(exe)}${argList} -Verb RunAs`;
    execFile("powershell.exe", ["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", cmd],
      { timeout: timeoutMs }, (err, _stdout, stderr) => {
        if (!err) return resolve({ ok: true });
        const text = `${stderr || ""} ${err.message || ""}`;
        if (/cancel/i.test(text)) return resolve({ ok: false, canceled: true, detail: "UAC 已取消" });
        resolve({ ok: false, detail: text.trim().slice(0, 300) || "提权拉起失败" });
      });
  });
}
function pipeProbe() {
  return new Promise((resolve) => {
    const s = net.createConnection(HELPER_PIPE_PATH);
    s.once("connect", () => { s.destroy(); resolve(true); });
    s.once("error", () => resolve(false));
  });
}
async function waitPipeReady(timeoutMs) {
  const end = Date.now() + timeoutMs;
  for (;;) {
    if (await pipeProbe()) return true;
    if (Date.now() >= end) return false;
    await new Promise((r) => setTimeout(r, 250));
  }
}
function runCheckDll(exe) {
  return new Promise((resolve) => {
    execFile(exe, ["--check-dll"], { timeout: 10000 }, (err) => resolve(!err));
  });
}
let helperLaunchedByUs = false;
async function ensureHelper() {
  const r = await ensureHelperRunning({
    resolveFiles: resolveHelper,
    pipeReady: pipeProbe,
    checkDll: runCheckDll,
    spawnElevated: (exe) => spawnElevated(exe),
    waitReady: waitPipeReady,
    log,
  });
  if (r.ok && r.launched) helperLaunchedByUs = true;
  return r;
}
// Stop the helper process (app quit, or an enable that failed after
// WE launched it). The shutdown verb is refused while TUN is up, so
// this only ever lands on an idle helper; the dead-man switch and
// --restore-tun remain the backstops for every other exit path.
async function shutdownHelper() {
  const h = getHelper();
  try {
    if (!h.connected) await h.connect();
    await h.request("shutdown", null, 2000);
    log("helper shutdown requested");
  } catch (e) {
    log(`helper shutdown not confirmed (${e.message}) — a resident helper is harmless and self-guards`);
  }
  try { h.close(); } catch { /* ignore */ }
  helperLaunchedByUs = false;
}
function runRestoreTunCli() {
  const r = resolveHelper();
  if (!r.ok) { log("restore-tun: helper files missing — cannot run the CLI fallback"); return Promise.resolve(false); }
  // --restore-tun must run elevated (it unwinds routes); pre-NP-1118-38
  // this ran unelevated and could only fail on a real machine.
  return spawnElevated(r.exe, ["--restore-tun"], { wait: true, timeoutMs: 120000 }).then((x) => x.ok);
}
function getHelper() {
  if (helperClient) return helperClient;
  helperWatch = new HelperWatch({
    wallNow: () => Date.now(),
    monoNow: () => performance.now(),
    onStale: () => {
      void staleRestoreHandler();
    },
  });
  const staleRestoreHandler = createStaleRestoreHandler({
    isStale: () => helperWatch.check() === "stale",
    pingIpc: () => helperClient ? helperClient.ping() : Promise.resolve(false),
    ipcRestore: async () => {
      if (!helperClient) return false;
      try { await helperClient.request("restore", null, 5000); return true; } catch { return false; }
    },
    spawnRestoreCli: runRestoreTunCli,
    log,
    onOutcome: (r) => { if (win && !win.isDestroyed()) win.webContents.send("hollow:event", { type: "tun-stale", ...r }); },
  });
  helperClient = new HelperClient({
    log,
    onHeartbeat: () => helperWatch.noteHeartbeat(),
    onClose: () => { helperStatusCache = null; },
  });
  return helperClient;
}
async function resolveWorkerIps() {
  try {
    const host = new URL(cfg.workerUrl).hostname;
    const addrs = await dns.resolve4(host);
    return addrs;
  } catch { return []; }
}
async function enableTun(b) {
  const ensured = await ensureHelper();
  if (!ensured.ok) {
    const err = new Error(ensured.detail || ensured.code);
    err.code = ensured.code;
    throw err;
  }
  const h = getHelper();
  try {
    await h.connect();
  } catch (e) {
    // NP-1117-07 (d4): distinguish "helper not running" (pipe refuses)
    // from plan refusals — the caller surfaces it as a named state.
    const err = new Error(`helper pipe unreachable: ${e.message}`);
    err.code = "TUN_HELPER_DOWN";
    throw err;
  }
  const plan = planTunEnable({
    edgeMode: cfg.edgeMode || "default",
    preferredEdgeIp: cfg.preferredEdgeIp || null,
    autoBestIp: bestEdge(cfg.edgeResults || {}),
    candidates: edgeList(),
    resolvedIps: cfg.edgeMode === "default" || !(cfg.edgeMode) ? await resolveWorkerIps() : [],
  });
  for (const s of plan.stripped ?? []) log(`TUN candidate stripped: ${s.ip} (${s.reason})`);
  if (!plan.ok) throw new Error(`TUN plan refused: ${plan.reason}`);
  try {
    await h.request("enable_tun", { socksPort: b.socksPort || cfg.socksPort, exclusions: plan.pins });
  } catch (e) {
    // We launched this helper and the takeover never engaged:
    // do not leave a stray resident behind (a pre-existing
    // resident is left alone — it is not ours to stop).
    if (helperLaunchedByUs) { log(`TUN enable_tun failed (${e.message}) — stopping the helper we launched`); await shutdownHelper(); }
    throw e;
  }
  b.setBearerLock(plan.pins);
  if (b.state === "connected" || b.state === "reconnecting") b.setEdgeIp(plan.bearerIp);
  tunOn = true;
  grace.noteTunActive(true);
  grace.noteBridgeStatus(b.state);
  log(`TUN enabled: bearer pinned to ${plan.bearerIp}, ${plan.pins.length} exclusions`);
}
async function disableTun() {
  grace.noteTunActive(false);
  tunOn = false;
  if (bridge) bridge.setBearerLock(null);
  const h = getHelper();
  try {
    if (h.connected) await h.request("disable_tun", null, 8000);
  } catch (e) { log(`helper disable_tun failed (${e.message}) — the helper dead-man switch remains as backstop`); }
}
setInterval(() => {
  if (tunOn) {
    grace.check();
    if (helperWatch && helperWatch.check() === "stale") { /* onStale fires inside check() */ }
    const h = getHelper();
    if (h.connected) h.request("status", null, 2000).then((f) => { helperStatusCache = f.result ?? null; }).catch(() => {});
  }
}, 1000);

function createWindow() {
  win = new BrowserWindow({
    width: 620, height: 840, show: false,
    webPreferences: { preload: path.join(here, "preload.cjs"), contextIsolation: true, nodeIntegration: false, sandbox: true },
  });
  // Renderer containment (NP-1114-07): no new windows, no navigation away.
  win.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  win.webContents.on("will-navigate", (e, url) => {
    if (!url.startsWith("file://")) e.preventDefault();
  });
  win.loadFile(path.join(here, "renderer", "index.html"));
  win.on("close", (e) => { if (!app.isQuitting) { e.preventDefault(); win.hide(); } }); // close = to tray (plan §4)
  win.once("ready-to-show", () => win.show());
}
let lastMeta = null; // NP-1210-07: /meta cache for diag export

// NP-1210-07 diagnostic export text. Core dead/absent still exports
// UI-side fields with core=unreachable (design §1/§7).
function diagExportText(full = false) {
  const platform = {
    client: app.getVersion(),
    os: `${process.platform}/${process.arch}`,
    mode: modeFamily(cfg.proxyMode) === "tun" ? "tun" : "system-proxy",
    tun: modeFamily(cfg.proxyMode) === "tun" ? "on" : "off",
    colo: lastMeta ? lastMeta.colo : null,
    ray: lastMeta && lastMeta.ray ? String(lastMeta.ray).slice(0, 8) : null,
    metaAgeSec: lastMeta ? Math.round((Date.now() - lastMeta.atMs) / 1000) : null,
    hideHosts: !!cfg.diagHideHosts,
  };
  if (bridge) return bridge.diagText(platform, { full });
  return formatDiag({
    genMs: Date.now(), tzName: Intl.DateTimeFormat().resolvedOptions().timeZone || "",
    coreUnreachable: true, client: platform.client, core: platform.client,
    os: platform.os, mode: platform.mode, tun: platform.tun,
    colo: platform.colo, ray: platform.ray, metaAgeSec: platform.metaAgeSec,
    carriers: [], entries: [], flowFails: [], events: [], dns: null, hideHosts: platform.hideHosts,
  }, { full });
}

function trayIcon() {
  // NP-1214-07 logo A: accent light on light taskbar, accent
  // dark variant on dark (logo-final.md).
  const name = nativeTheme.shouldUseDarkColors ? "tray-dark.png" : "tray.png";
  return nativeImage.createFromPath(path.join(here, "..", "assets", name));
}

function createTray() {
  tray = new Tray(trayIcon());
  nativeTheme.on("updated", () => { if (tray) tray.setImage(trayIcon()); });
  tray.setToolTip("Hollow — disconnected");
  tray.setContextMenu(Menu.buildFromTemplate([
    { label: "连接", click: () => doConnect().catch((e) => log(`connect failed: ${e.message}`)) },
    { label: "断开", click: () => doDisconnect().catch((e) => log(`disconnect failed: ${e.message}`)) },
    { type: "separator" },
    { label: "显示主窗口", click: () => { if (win) { win.show(); win.focus(); } } },
    { label: "复制诊断", click: () => { clipboard.writeText(diagExportText(false)); log("diag summary copied (tray)"); } },
    { label: "还原代理并退出", click: async () => { app.isQuitting = true; await doDisconnect(); await restoreProxyQuietly(); app.quit(); } },
  ]));
  tray.on("double-click", () => { if (win) win.isVisible() ? win.hide() : win.show(); });
}

// Emergency restore runs BEFORE the single-instance lock (NP-1114-05 side
// item): if the main instance is hung while holding the lock, this short
// process must still be able to put the user's proxy back.
if (process.argv.includes("--restore-proxy")) {
  app.whenReady().then(async () => {
    try {
      const r = await sysproxy.restore((m) => console.log(m));
      console.log(`restore-proxy: ${JSON.stringify(r)}`);
    } catch (e) { console.error(`restore-proxy failed: ${e.message}`); }
    app.quit();
  });
} else if (!app.requestSingleInstanceLock()) {
  app.quit();
}
else {
  app.on("second-instance", (_e, argv) => {
    if (win) { win.show(); win.focus(); }
    // An OS-delivered hollow:// link arrives here: stage it for the SAME
    // in-app confirmation as every other import (correction 4) — never
    // applied silently.
    const link = argv.find((a) => typeof a === "string" && a.startsWith("hollow://"));
    if (link) stageImport(link, "os-link");
  });
  app.on("open-url", (e, url) => { e.preventDefault(); if (url.startsWith("hollow://")) stageImport(url, "os-link"); });
  app.whenReady().then(async () => {
    // NP-1210-09: wake/unlock reprobe — carriers may have died
    // silently during sleep; probe every slot instead of waiting
    // out the silence bound while showing "connected".
    for (const ev of ["resume", "unlock-screen"]) {
      powerMonitor.on(ev, () => {
        log(`powerMonitor ${ev}: reprobing carriers`);
        if (bridge) void bridge.reprobeAll(ev);
      });
    }
    try { app.setAsDefaultProtocolClient("hollow"); } catch { /* dev/unpacked may refuse */ }
    // First-run PSK (NP-1114-35, closing the NP-1114-23 note): create the
    // PSK at STARTUP when it is simply missing, so the verifier V is
    // copyable from the first frame. A CORRUPT psk.bin is never touched
    // here — loadOrCreatePsk's hard-error discipline stands (NP-1114-07).
    if (pskStatus().state === "missing") {
      try { loadOrCreatePsk(); log("PSK created on first run"); }
      catch (e) { log(`PSK creation failed: ${e.message}`); }
    }
    void tightenPskAcl(log); // startup ACL verification pass (NP-1114-07)
    const st = pskStatus();
    if (st.state === "corrupt") log(`PSK ERROR: psk.bin is corrupt (${st.bytes} bytes) — delete it or re-import a config to recover; nothing was regenerated`);
    if (process.platform === "win32") {
      try {
        const h = await sysproxy.selfHealOnStartup(log);
        if (h.mode && h.mode !== "none" && h.mode !== "not-windows") log(`startup proxy check: ${JSON.stringify(h)}`);
      } catch { /* ignore */ }
    }
    createWindow(); createTray();
    // NP-1118-01 (h): resume the last working configuration once,
    // at startup. A single attempt through the normal connect path:
    // a terminal failure lands in the error state with its reason
    // (and the one-click retry), never in an extra retry loop here.
    if (cfg.autoConnect !== false && cfg.lastConnectedAt && pskStatus().state === "ok") {
      log("auto-connect: resuming the last successful configuration");
      void doConnect().catch((e) => log(`auto-connect failed: ${e.message}`));
    }
    if (process.env.HOLLOW_UI_SMOKE === "1") void runUiSmoke();
    if (process.env.HOLLOW_TOUR_DIR) void runTour();
    const link = process.argv.find((a) => typeof a === "string" && a.startsWith("hollow://"));
    if (link) setTimeout(() => stageImport(link, "os-link"), 600);
  });
  app.on("window-all-closed", (e) => { if (e) e.preventDefault?.(); }); // tray-resident
  app.on("before-quit", async () => {
    try { await doDisconnect(); } catch { /* ignore */ }
    // NP-1118-38: the app's own lifecycle end also stops the
    // helper process (only when we are connected to one — the
    // takeover is already unwound by doDisconnect; a helper we
    // never touched this session is left to its dead-man switch).
    if (helperClient && helperClient.connected) { try { await shutdownHelper(); } catch { /* ignore */ } }
  });
}

// Packaged-state UI smoke (NP-1114-35): this guard exists because the
// renderer/preload surface was a CI blind spot for the SECOND time
// (first: NP-1114-12 class — checks that parse but never execute the
// shipped surface). It runs the real main process and the real page:
// env-gated self-probe used by CI
// (tools/run-ui-smoke.mjs) against BOTH the source tree and the built
// artifact. Loads the real window, waits for the first render, then
// asserts the bridge is exposed and refresh() rewrote the placeholders.
// Exit code is the verdict; HOLLOW_UI_SMOKE_OUT optionally gets JSON.
// NP-1118-01 screenshot tour (evidence tooling, env-gated like the
// UI smoke): HOLLOW_TOUR_DIR=<dir> HOLLOW_TOUR_MODE=good|bad drives
// the real window through the states the delivery receipt needs and
// captures each frame. Never active in normal runs.
async function runTour() {
  const dir = process.env.HOLLOW_TOUR_DIR;
  const mode = process.env.HOLLOW_TOUR_MODE || "good";
  const shot = async (name) => {
    try {
      const img = await win.webContents.capturePage();
      fs.writeFileSync(path.join(dir, name), img.toPNG());
      console.log(`TOUR shot ${name}`);
    } catch (e) { console.log(`TOUR shot ${name} failed: ${e.message}`); }
  };
  try {
    fs.mkdirSync(dir, { recursive: true });
    await new Promise((resolve, reject) => {
      const to = setTimeout(() => reject(new Error("did-finish-load timeout")), 20000);
      win.webContents.once("did-finish-load", () => { clearTimeout(to); resolve(); });
    });
    await new Promise((r) => setTimeout(r, 1200));
    if (mode === "firstrun") {
      await shot("shot-firstrun.png");
    } else if (mode === "auto") {
      // No manual connect: the app must have auto-connected itself.
      if (bridge) {
        const t0 = Date.now();
        for (;;) {
          const snap = bridge.snapshot();
          if (bridge.sessions.healthyCount() >= bridge.poolSize && snap.connectedSince && Date.now() - snap.connectedSince > 2000) break;
          if (Date.now() - t0 > 45000) break;
          await new Promise((r) => setTimeout(r, 250));
        }
      }
      await new Promise((r) => setTimeout(r, 800));
      await shot("shot-autoconnect.png");
      console.log(`TOUR auto state=${bridge ? bridge.state : "no-bridge"}`);
    } else if (mode === "bad") {
      await doConnect().catch(() => {});
      const t0 = Date.now();
      while (Date.now() - t0 < 45000) { if (bridge && bridge.state === "error") break; await new Promise((r) => setTimeout(r, 250)); }
      await new Promise((r) => setTimeout(r, 900));
      await shot("shot-error.png");
    } else {
      await shot("shot-disconnected.png");
      await doConnect().catch(() => {});
      const ok = bridge ? await waitConnected(bridge, 45000) : false;
      // Wait for the STEADY state — full pool, continuously
      // connected for >= 2 s — so the shot does not catch a mid-ramp
      // degrade or a re-establishment window.
      if (bridge) {
        const t0 = Date.now();
        for (;;) {
          const snap = bridge.snapshot();
          if (bridge.sessions.healthyCount() >= bridge.poolSize && snap.connectedSince && Date.now() - snap.connectedSince > 2000) break;
          if (Date.now() - t0 > 45000) break;
          await new Promise((r) => setTimeout(r, 250));
        }
      }
      await new Promise((r) => setTimeout(r, 800));
      await shot("shot-connected.png");
      await win.webContents.executeJavaScript(`(() => { const d = document.getElementById("adv-settings"); if (d) { d.open = true; d.scrollIntoView(); } return !!d; })()`);
      await new Promise((r) => setTimeout(r, 600));
      await shot("shot-advanced.png");
      console.log(`TOUR connected=${ok}`);
    }
  } catch (e) { console.log(`TOUR failed: ${e.message}`); }
  app.exit(0);
}

async function runUiSmoke() {
  const finish = (code, verdict) => {
    console.log("UI-SMOKE " + JSON.stringify(verdict));
    if (process.env.HOLLOW_UI_SMOKE_OUT) { try { fs.writeFileSync(process.env.HOLLOW_UI_SMOKE_OUT, JSON.stringify(verdict)); } catch { /* ignore */ } }
    app.exit(code);
  };
  try {
    await new Promise((resolve, reject) => {
      const to = setTimeout(() => reject(new Error("did-finish-load timeout")), 20000);
      win.webContents.once("did-finish-load", () => { clearTimeout(to); resolve(); });
    });
    await new Promise((r) => setTimeout(r, 900)); // first refresh() settles
    const probe = await win.webContents.executeJavaScript(`({
      hollow: typeof window.hollow,
      state: document.getElementById("state").textContent,
      verifier: document.getElementById("verifier").textContent,
    })`);
    const healthy = probe.hollow === "object" && probe.state !== "状态：—" && !probe.state.startsWith("界面桥未就绪") && probe.verifier !== "—";
    finish(healthy ? 0 : 1, { ...probe, healthy });
  } catch (e) {
    finish(2, { healthy: false, error: String((e && e.message) || e) });
  }
}

ipcMain.handle("hollow:getState", () => ({
  firstRun: (cfg.workerUrl === "wss://hollow.example.workers.dev/" || cfg.workerUrl === "wss://hollow.example.workers.dev") && !cfg.lastConnectedAt,
  tun: tunStatusView({ proxyMode: cfg.proxyMode, helperAlive: !!(helperClient && helperClient.connected && helperWatch && !helperWatch.stale && helperWatch.gaps() !== null), helperStatus: helperStatusCache, graceRemainingMs: grace.graceRemainingMs() }),
  netcfgBackup: (() => { try { const r = readNetcfgBackup(configDir()); return { kind: r.kind, problems: r.problems }; } catch { return { kind: "corrupt", problems: ["read failed"] }; } })(),
  ...(bridge ? bridge.snapshot() : { state: bridgeError ? "error" : "disconnected", detail: bridgeError || "", connectedSince: null, socksPort: null, queuedNow: 0, stats: null }),
  logs: logs.slice(-80),
  settings: { workerUrl: cfg.workerUrl, socksPort: cfg.socksPort, proxyMode: cfg.proxyMode, configDir: configDir(), directHosts: cfg.directHosts || [], edgeMode: cfg.edgeMode || "default", preferredEdgeIp: cfg.preferredEdgeIp || null, metaPath: cfg.metaPath || "", edgesPath: cfg.edgesPath || "", poolSize: cfg.poolSize, pacPort: cfg.pacPort, pacSeg: cfg.pacSeg || "", autoConnect: cfg.autoConnect !== false, diagHideHosts: !!cfg.diagHideHosts, exitRegion: cfg.exitRegion || "", lastConnectedAt: cfg.lastConnectedAt || null },
  psk: pskStatus(),
  pskFileExists: fs.existsSync(path.join(configDir(), "psk.bin")),
}));
ipcMain.handle("hollow:connect", async () => { await doConnect(); return bridge.snapshot(); });
ipcMain.handle("hollow:disconnect", async () => { await doDisconnect(); return bridge ? bridge.snapshot() : { state: "disconnected" }; });
ipcMain.handle("hollow:saveSettings", async (_e, s) => {
  // NP-1118-01 (c): settings apply on change — every field reports
  // its own outcome (applied / error / needsReconnect) so the UI can
  // show it in place instead of silently snapping back. Partial
  // payloads are fine: only the fields present are touched. Config
  // semantics and field meanings are unchanged.
  const prevMode = cfg.proxyMode;
  const errors = {};
  let needsReconnect = false;
  if (typeof s.workerUrl === "string" && s.workerUrl !== cfg.workerUrl) {
    // Same validation as the import path (NP-1114-12): wss only, ws only for
    // localhost — the settings page must not be a laxer door than pairing.
    try {
      validateWorkerUrl(s.workerUrl);
      cfg = { ...cfg, workerUrl: s.workerUrl };
      log(`settings saved: workerUrl=${s.workerUrl}`);
      if (bridge && bridge.state === "connected") needsReconnect = true; // a live bridge keeps the URL it was built with
    } catch (e) { errors.workerUrl = e.message; log(`settings workerUrl rejected: ${e.message} (kept ${cfg.workerUrl})`); }
  }
  if (s.proxyMode !== undefined) {
    if (!["off", "global", "pac", "tun"].includes(s.proxyMode)) errors.proxyMode = "unknown proxy mode";
    else if (s.proxyMode !== cfg.proxyMode) { cfg = { ...cfg, proxyMode: s.proxyMode }; log(`settings saved: proxyMode=${s.proxyMode}`); }
  }
  if (Array.isArray(s.directHosts)) {
    cfg = { ...cfg, directHosts: s.directHosts.map((h) => String(h).trim().toLowerCase()).filter(Boolean).slice(0, 200) };
    log(`settings saved: ${cfg.directHosts.length} direct hosts`);
  }
  // Endpoint paths (NP-1114-15): manual entry is the other half of the
  // config channel (the pairing payload is the first). Values are validated
  // like payload paths and never echoed to the log.
  for (const key of ["metaPath", "edgesPath"]) {
    if (typeof s[key] === "string") {
      const v = s[key].trim();
      if (v === "") { cfg = { ...cfg, [key]: null }; log(`settings saved: ${key} cleared`); }
      else {
        try { validateHttpPath(v, key); cfg = { ...cfg, [key]: v }; log(`settings saved: ${key} set`); }
        catch (e) { errors[key] = e.message; log(`settings ${key} rejected: ${e.message}`); }
      }
    }
  }
  // Fields the NP-1118-01 settings layer exposes (all pre-existing
  // config fields — newly editable, semantics untouched).
  let socksChanged = false;
  if (s.socksPort !== undefined) {
    const p = validPort(s.socksPort);
    if (p === null) errors.socksPort = "invalid port (expected integer 1-65535)";
    else if (p !== cfg.socksPort) { cfg = { ...cfg, socksPort: p }; socksChanged = true; log(`settings saved: socksPort=${p}`); }
  }
  if (s.poolSize !== undefined) {
    const n = Math.floor(Number(s.poolSize));
    if (!Number.isFinite(n) || n < 1 || n > 8) errors.poolSize = "invalid pool size (expected 1-8)";
    else if (n !== cfg.poolSize) {
      cfg = { ...cfg, poolSize: n };
      log(`settings saved: poolSize=${n}`);
      if (bridge && bridge.state === "connected") needsReconnect = true; // pool size is a bridge construction parameter
    }
  }
  if (s.autoConnect !== undefined && typeof s.autoConnect === "boolean" && s.autoConnect !== (cfg.autoConnect !== false)) {
    cfg = { ...cfg, autoConnect: s.autoConnect };
    log(`settings saved: autoConnect=${s.autoConnect}`);
  }
  if (s.exitRegion !== undefined) {
    const v = s.exitRegion === "" ? null : s.exitRegion;
    if (v !== null && !["wnam","enam","weur","eeur","apac","apac-ne","apac-se","oc"].includes(v)) errors.exitRegion = "invalid region";
    else if (v !== (cfg.exitRegion || null)) {
      cfg = { ...cfg, exitRegion: v };
      log(`settings saved: exitRegion=${v}`);
      if (bridge && bridge.state === "connected") needsReconnect = true;
    }
  }
  if (s.diagHideHosts !== undefined && typeof s.diagHideHosts === "boolean" && s.diagHideHosts !== !!cfg.diagHideHosts) {
    cfg = { ...cfg, diagHideHosts: s.diagHideHosts };
    log(`settings saved: diagHideHosts=${s.diagHideHosts}`);
  }
  let pacPortChanged = false;
  if (s.pacPort !== undefined) {
    const p = validPort(s.pacPort);
    if (p === null) errors.pacPort = "invalid port (expected integer 1-65535)";
    else if (p !== cfg.pacPort) { cfg = { ...cfg, pacPort: p }; pacPortChanged = true; log(`settings saved: pacPort=${p}`); }
  }
  safeSave();
  // Apply on the next connect: drop a non-connected bridge so it rebuilds.
  if (bridge && (bridge.state === "disconnected" || bridge.state === "error")) bridge = null;
  // Live application of what can move now.
  if (bridge && bridge.state === "connected") {
    if (socksChanged && bridge.socksPort) {
      // Restart the SOCKS entry on the new port, then re-assert the
      // system proxy (its written form carries the port).
      try {
        await bridge.stopSocks();
        await bridge.startSocks(cfg.socksPort);
        if (proxyOn && process.platform === "win32" && modeFamily(cfg.proxyMode) === "sysproxy") await applyProxyMode(bridge);
      } catch (e) { errors.socksPort = e.message; log(`socks port apply failed: ${e.message}`); }
    }
    if (pacPortChanged && pacServer) {
      try {
        await stopPac();
        if (proxyOn && cfg.proxyMode === "pac" && process.platform === "win32") await applyProxyMode(bridge);
      } catch (e) { errors.pacPort = e.message; log(`pac port apply failed: ${e.message}`); }
    }
  }
  // Mode changes (NP-1117-07 d2, widened by NP-1118-01 c): when
  // connected, a change that stays outside the TUN family applies
  // NOW through the same applyProxyMode path — including to "off",
  // which restores the registry immediately rather than at
  // disconnect (same end state, earlier; flagged in the NP-1118-01
  // receipt). Transitions involving TUN keep their connect-time
  // sequencing (the bearer <redacted> must precede the dial), so they are
  // reported as needsReconnect instead of being applied halfway.
  if (cfg.proxyMode !== prevMode && bridge && bridge.state === "connected") {
    if (process.platform === "win32" && modeFamily(cfg.proxyMode) !== "tun" && modeFamily(prevMode) !== "tun") {
      try { await applyProxyMode(bridge); }
      catch (e) { errors.proxyMode = e.message; log(`system proxy mode apply failed: ${e.message}`); }
    } else {
      needsReconnect = true;
      log(`proxy mode change (${prevMode} -> ${cfg.proxyMode}) applies on the next connect`);
    }
  }
  return { ok: Object.keys(errors).length === 0, errors, needsReconnect, workerUrl: cfg.workerUrl, proxyMode: cfg.proxyMode, directHosts: cfg.directHosts, socksPort: cfg.socksPort, poolSize: cfg.poolSize, pacPort: cfg.pacPort, autoConnect: cfg.autoConnect !== false };
});

// ---- Deployment wizard (NP-1118-42) ----
// deploy-wizard.js holds the orchestration; the real effects live
// here. The token reaches ONLY the Cloudflare API and the token
// store — never logs, never diagnostics, never the renderer
// (the renderer only ever sees its last four characters).
// NP-1118-66 (B3/B4): the effects themselves live in
// wizard-effects.js, where every wait is bounded (30 s abort on
// the API fetches; the liveness handshake raced at 15 s). These
// bindings keep the NP-1118-42 call sites unchanged.
function cfApiFor(token) {
  return cfApiForImpl(fetch, token);
}
async function cfDeployScript(token, args) {
  return cfDeployScriptImpl(fetch, token, args);
}
async function probeWizardLiveness(pairing) {
  return probeWizardLivenessImpl(pairing, { fetchImpl: fetch, connectWs, HollowClient });
}
let wizardRunning = false;
let wizardAccountId = null;
ipcMain.handle("hollow:wizardState", () => ({
  hasToken: !!loadCfToken(), tokenTail: cfTokenTail(),
  accountId: cfg.cfAccountId ?? wizardAccountId ?? null,
  deployedUrl: cfg.cfAccountId ? (cfg.workerUrl || null) : null,
}));
ipcMain.handle("hollow:wizardStart", async (_e, { token, accountId } = {}) => {
  if (wizardRunning) return { ok: false, code: "WIZARD_BUSY", detail: "向导正在运行" };
  const useToken = (typeof token === "string" && token.trim()) ? token.trim() : loadCfToken();
  if (!useToken) return { ok: false, step: "verify", code: "TOKEN_INVALID", detail: "没有可用的令牌" };
  wizardRunning = true;
  try {
    const result = await runWizard({
      api: cfApiFor(useToken),
      deployScript: (args) => cfDeployScript(useToken, args),
      getBundle: () => fs.readFileSync(path.join(here, "..", "vendor", "worker-bundle.txt"), "utf8"),
      randomBytes: (n) => new Uint8Array(crypto.randomBytes(n)),
      randomHex: (n) => crypto.randomBytes(n).toString("hex"),
      deriveVerifierHex: async (psk) => Buffer.from(await deriveVerifier(psk)).toString("hex"),
      probeLiveness: probeWizardLiveness,
      now: () => Date.now(),
      sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
      progress: (p) => { if (win && !win.isDestroyed()) win.webContents.send("hollow:event", { type: "wizard-progress", ...p }); },
      onTokenVerified: async (_t, account) => { writeCfToken(useToken); wizardAccountId = account.id; },
      finalize: async (pairing, account) => {
        writePsk(pairing.psk);
        cfg = { ...cfg, workerUrl: pairing.workerUrl, keyId: pairing.keyId, metaPath: pairing.metaPath, edgesPath: pairing.edgesPath, cfAccountId: account.id };
        safeSave();
        if (bridge && (bridge.state === "disconnected" || bridge.state === "error")) bridge = null;
        log(`wizard: deployed ${WIZARD_SCRIPT_NAME} to the user's own account; config saved — connecting`);
        void doConnect();
      },
    }, { token: useToken, accountId: accountId ?? undefined });
    if (!result.ok) log(`wizard stopped at ${result.step} [${result.code}]: ${result.detail}`);
    return result;
  } finally {
    wizardRunning = false;
  }
});
ipcMain.handle("hollow:wizardDeleteWorker", async () => {
  const token = loadCfToken();
  const accountId = wizardAccountId ?? cfg.cfAccountId ?? null;
  if (!token || !accountId) return { ok: false, detail: "没有已存令牌或账号记录" };
  const r = await deleteDeployedWorker({ api: cfApiFor(token) }, { accountId });
  log(`wizard: delete deployed worker -> ${r.ok ? "ok" : "failed"}`);
  return r;
});
ipcMain.handle("hollow:wizardDeleteToken", () => {
  deleteCfToken();
  log("wizard: stored Cloudflare token deleted");
  return { ok: true };
});

// ---- Edge-IP selection (M2-4) ----
function edgeList() { return cfg.edgeListCache || BUILTIN_EDGES; }
ipcMain.handle("hollow:getEdges", () => ({
  edges: edgeList(), results: cfg.edgeResults || {},
  edgeMode: cfg.edgeMode || "default", preferredEdgeIp: cfg.preferredEdgeIp || null,
  activeEdgeIp: bridge ? bridge.edgeIp : resolveEdgeIp(),
}));
ipcMain.handle("hollow:refreshEdges", async () => {
  try {
    const list = await fetchRemoteEdges(cfg.workerUrl, { path: cfg.edgesPath });
    cfg = { ...cfg, edgeListCache: list };
    safeSave();
    log(`edge list refreshed from /edges.json (${list.length} candidates)`);
    return { ok: true, edges: list };
  } catch (e) {
    log(`edge list refresh failed (${e.message}) — keeping the built-in list`);
    return { ok: false, error: e.message, edges: edgeList() };
  }
});
ipcMain.handle("hollow:measureEdges", async () => {
  let psk;
  try { psk = loadOrCreatePsk(); } catch (e) { return { ok: false, error: e.message }; }
  log("edge measurement started (3 handshakes per candidate)");
  const results = await measureEdges({
    workerUrl: cfg.workerUrl, psk, keyId: cfg.keyId, edges: edgeList(), metaPath: cfg.metaPath,
    onProgress: (ip, r) => { if (win && !win.isDestroyed()) win.webContents.send("hollow:edgeProgress", { ip, result: r }); },
  });
  cfg = { ...cfg, edgeResults: results };
  safeSave();
  syncBridgeEdges();
  log(`edge measurement done: best=${bestEdge(results) || "none"}`);
  return { ok: true, results };
});
ipcMain.handle("hollow:setEdgeSelection", (_e, { mode, ip }) => {
  if (["default", "auto", "manual"].includes(mode)) cfg = { ...cfg, edgeMode: mode };
  if (typeof ip === "string" && ip) cfg = { ...cfg, preferredEdgeIp: ip };
  safeSave();
  syncBridgeEdges();
  log(`edge selection: mode=${cfg.edgeMode}${cfg.edgeMode === "manual" ? ` ip=${cfg.preferredEdgeIp}` : ""} (applies to the next carrier)`);
  return { edgeMode: cfg.edgeMode, preferredEdgeIp: cfg.preferredEdgeIp, activeEdgeIp: resolveEdgeIp() };
});

// ---- Pairing & import (M2-3) ----
// The staged payload lives ONLY in this variable (never disk, never logs)
// until the user confirms in the UI. Applying writes the PSK (if any) and
// the config, then drops a non-connected bridge so the next connect uses it.
let pendingImport = null;
function currentPskExists() {
  try { return loadPsk() !== null; } catch { return true; } // corrupt counts as exists
}
function stageImport(text, source) {
  try {
    const parsed = parseAnyPayload(text);
    pendingImport = parsed;
    const preview = previewOf(parsed, { currentPskExists: currentPskExists(), verifierOf: verifierHex });
    if (win && !win.isDestroyed()) {
      win.webContents.send("hollow:import", { preview, source });
      win.show(); win.focus();
    }
    log(`import staged from ${source}: awaiting in-app confirmation`);
    return { ok: true, preview };
  } catch (e) {
    log(`import rejected (${source}): ${e.message}`); // message only — never the payload
    return { ok: false, error: e.message };
  }
}
function decodeImageToPayload(img) {
  if (!img || img.isEmpty()) throw new Error("no image");
  const size = img.getSize();
  const rgba = bgraToRgba(img.toBitmap());
  return decodeQrFromPixels(rgba, size.width, size.height);
}

ipcMain.handle("hollow:importPreview", (_e, { text }) => stageImport(String(text ?? ""), "paste"));
ipcMain.handle("hollow:importFromFile", async () => {
  const r = await dialog.showOpenDialog(win, { properties: ["openFile"], filters: [{ name: "Hollow config", extensions: ["json"] }] });
  if (r.canceled || !r.filePaths[0]) return { ok: false, error: "cancelled" };
  return stageImport(fs.readFileSync(r.filePaths[0], "utf8"), "file");
});
ipcMain.handle("hollow:importFromQrFile", async () => {
  const r = await dialog.showOpenDialog(win, { properties: ["openFile"], filters: [{ name: "Images", extensions: ["png", "jpg", "jpeg", "bmp", "webp"] }] });
  if (r.canceled || !r.filePaths[0]) return { ok: false, error: "cancelled" };
  try { return stageImport(decodeImageToPayload(nativeImage.createFromPath(r.filePaths[0])), "qr-file"); }
  catch (e) { return { ok: false, error: e.message }; }
});
ipcMain.handle("hollow:importFromClipboard", () => {
  try { return stageImport(decodeImageToPayload(clipboard.readImage()), "qr-clipboard"); }
  catch (e) { return { ok: false, error: e.message }; }
});
ipcMain.handle("hollow:importConfirm", async () => {
  if (!pendingImport) return { ok: false, error: "nothing staged" };
  const p = pendingImport; pendingImport = null;
  if (p.psk) { writePsk(p.psk); await tightenPskAcl(log); }
  cfg = { ...cfg, workerUrl: p.workerUrl, keyId: p.keyId };
  // Endpoint paths ride the pairing channel (NP-1114-15): applied when the
  // payload carries them, values never logged.
  if (p.metaPath) cfg = { ...cfg, metaPath: p.metaPath };
  if (p.edgesPath) cfg = { ...cfg, edgesPath: p.edgesPath };
  safeSave();
  if (bridge && (bridge.state === "disconnected" || bridge.state === "error")) bridge = null;
  bridgeError = null;
  log("import applied (payload not logged)");
  return { ok: true };
});
ipcMain.handle("hollow:importCancel", () => { pendingImport = null; log("import cancelled by user"); return { ok: true }; });
ipcMain.handle("hollow:exportToFile", async (_e, { includePsk }) => {
  let psk = null;
  if (includePsk) { try { psk = loadPsk(); } catch { return { ok: false, error: "PSK file is corrupt" }; } }
  const obj = buildExportObject({ workerUrl: cfg.workerUrl, keyId: cfg.keyId, psk, metaPath: cfg.metaPath, edgesPath: cfg.edgesPath });
  const r = await dialog.showSaveDialog(win, { defaultPath: includePsk ? "hollow-config-with-key.json" : "hollow-config.json", filters: [{ name: "Hollow config", extensions: ["json"] }] });
  if (r.canceled || !r.filePath) return { ok: false, error: "cancelled" };
  fs.writeFileSync(r.filePath, JSON.stringify(obj, null, 2) + "\n");
  log(`config exported (${includePsk ? "with" : "without"} PSK)`);
  return { ok: true, file: path.basename(r.filePath) };
});
ipcMain.handle("hollow:qrOwnConfig", async (_e, { includePsk }) => {
  let psk = null;
  if (includePsk) { try { psk = loadPsk(); } catch { return { ok: false, error: "PSK file is corrupt" }; } }
  const link = buildLink({ workerUrl: cfg.workerUrl, keyId: cfg.keyId, psk, metaPath: cfg.metaPath, edgesPath: cfg.edgesPath });
  return { ok: true, dataUrl: await qrDataUrl(link) };
});
ipcMain.handle("hollow:copyVerifier", () => {
  const st = pskStatus();
  if (st.verifier) clipboard.writeText(st.verifier);
  return { ok: !!st.verifier };
});
// NP-1118-01 (g): the diagnostics drawer copies the same log lines
// the app keeps in memory — nothing new is collected.
ipcMain.handle("hollow:copyLogs", () => { clipboard.writeText(logs.join("\n")); return { ok: true, lines: logs.length }; });
// NP-1210-07: summary -> clipboard; full -> save-file dialog.
ipcMain.handle("hollow:copyDiag", async (_e, { full } = {}) => {
  const text = diagExportText(!!full);
  if (!full) { clipboard.writeText(text); return { ok: true, chars: text.length }; }
  const stamp = new Date().toISOString().slice(0, 19).replace(/[-:T]/g, "");
  const r = await dialog.showSaveDialog(win, { defaultPath: `hollow-diag-${stamp}.txt`, filters: [{ name: "Text", extensions: ["txt"] }] });
  if (r.canceled || !r.filePath) return { ok: false, canceled: true };
  fs.writeFileSync(r.filePath, text);
  return { ok: true, chars: text.length, path: r.filePath };
});
ipcMain.handle("hollow:testConnection", async () => {
  // A real handshake against the configured Worker with the current PSK —
  // the pairing acceptance probe. Uses a throwaway client, not the bridge.
  let psk;
  try { psk = loadOrCreatePsk(); } catch (e) { return { ok: false, error: e.message }; }
  const t0 = Date.now();
  let transport = null, client = null, timer = null;
  try {
    const { HollowClient } = await import("../vendor/shared/client-core.js");
    const { connectWs } = await import("../vendor/cli/src/ws-client.js");
    const work = (async () => {
      transport = await connectWs(cfg.workerUrl, { userAgent: "HollowClient/0.1" });
      client = new HollowClient({ transport, psk, keyId: cfg.keyId });
      await client.handshake();
    })();
    work.catch(() => {}); // the race owns the outcome; silence late rejections
    await Promise.race([
      work,
      new Promise((_, rej) => { timer = setTimeout(() => rej(new Error("handshake timeout (15s)")), 15000); }),
    ]);
    return { ok: true, ms: Date.now() - t0 };
  } catch (e) {
    return { ok: false, error: e.message, ms: Date.now() - t0 };
  } finally {
    clearTimeout(timer);
    // NP-1114-12: close the underlying connection on EVERY path — on timeout
    // the attempt may still be mid-flight and must not leave a dangling socket.
    try { client?.close(); } catch { /* ignore */ }
    try { transport?.close(); } catch { /* ignore */ }
  }
});
