// NP-1210-01 token lint, WARNING mode until the hard gate.
// Runs ~/workspace/design-tokens/lint_tokens.py over the UI sources
// when that file is present (developer machines); on CI it is absent
// and the literal scan skips with a note (the expiry tripwire below
// still runs — it needs no external file).
//
// Mechanical tripwire (NP-1210-03): every `token-lint: allow` line
// must carry `expires YYYY-MM-DD`. An allow whose expiry has passed
// is reported as an explicit EXPIRED error (not a silent skip), and
// from the hard-gate date 2026-12-24 both literal violations and
// expired/malformed allows FAIL the check (exit 1). Renewal means
// re-verifying the local token tables against tokens.css v3.0.1 and
// only then moving the expiry dates — before 2026-12-24.
// Known blind spots of lint_tokens.py (registered with the design
// line): it does not scan .kt/.xml and only matches #RRGGBB.
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, extname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HARD_GATE = "2026-12-24";
const here = dirname(fileURLToPath(import.meta.url)); // windows/tools
const repo = join(here, "..", "..");
const targets = [
  join(repo, "windows", "src"),
  join(repo, "android", "app", "src", "main"),
];
const today = new Date().toISOString().slice(0, 10);
const hard = today >= HARD_GATE;
let problems = 0;

// --- expiry tripwire over allow lines ---
const EXTS = new Set([".css", ".html", ".js", ".ts", ".tsx", ".dart", ".py", ".md", ".xml", ".kt"]);
function* walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) yield* walk(p);
    else if (EXTS.has(extname(p))) yield p;
  }
}
for (const t of targets) {
  for (const f of walk(t)) {
    const lines = readFileSync(f, "utf8").split("\n");
    lines.forEach((line, i) => {
      if (!line.includes("token-lint: allow")) return;
      const m = line.match(/expires (\d{4}-\d{2}-\d{2})/);
      if (!m) {
        problems++;
        console.log(`token-lint: MALFORMED allow (no expiry date) ${f}:${i + 1}`);
      } else if (m[1] < today || (hard && m[1] <= today)) {
        problems++;
        console.log(`token-lint: EXPIRED allow (expired ${m[1]}, re-verify token table against tokens.css before renewing) ${f}:${i + 1}`);
      }
    });
  }
}

// --- literal scan via lint_tokens.py ---
const lint = process.env.HOLLOW_TOKEN_LINT
  || join(homedir(), "workspace", "design-tokens", "lint_tokens.py");
if (!existsSync(lint)) {
  console.log("token-lint: literal scan skipped (lint_tokens.py not present on this machine)");
} else {
  const r = spawnSync("python3", [lint, ...targets], { encoding: "utf8" });
  process.stdout.write(r.stdout || "");
  if (r.status !== 0) problems++;
}

if (problems > 0) {
  if (hard) {
    console.log(`token-lint: HARD GATE (since ${HARD_GATE}) — ${problems} problem(s), failing the check`);
    process.exit(1);
  }
  console.log(`token-lint: WARNING only (hard gate from ${HARD_GATE}) — ${problems} problem(s) above`);
}
process.exit(0);
