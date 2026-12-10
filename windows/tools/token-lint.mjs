// NP-1210-01 token lint, WARNING mode (never blocks the build).
// Runs ~/workspace/design-tokens/lint_tokens.py over the UI sources
// when that file is present (developer machines); on CI it is absent
// and this step skips with a note. Literal colours outside the
// sanctioned token tables (token-lint: allow, expiring 2026-12-24)
// are printed as warnings. On 2026-12-24 this switches to a hard
// gate: re-verify the local token tables against tokens.css v3.0.0,
// renew the allow dates, and make violations fail the check.
// Known blind spots of lint_tokens.py (registered with the design
// line): it does not scan .kt/.xml and only matches #RRGGBB.
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url)); // windows/tools
const repo = join(here, "..", "..");
const lint = process.env.HOLLOW_TOKEN_LINT
  || join(homedir(), "workspace", "design-tokens", "lint_tokens.py");

if (!existsSync(lint)) {
  console.log("token-lint: skipped (lint_tokens.py not present on this machine)");
  process.exit(0);
}
const targets = [
  join(repo, "windows", "src"),
  join(repo, "android", "app", "src", "main"),
];
const r = spawnSync("python3", [lint, ...targets], { encoding: "utf8" });
process.stdout.write(r.stdout || "");
if (r.status !== 0) {
  console.log("token-lint: WARNING only (hard gate from 2026-12-24) — literal colours above must move to semantic tokens");
}
process.exit(0);
