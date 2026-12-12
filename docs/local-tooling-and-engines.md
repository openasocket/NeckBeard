# Local Tooling, Deterministic Engines & Offline Datasets

<p align="left">
  <a href="https://neckbeard.tech"><img src="../assets/badge.png" width="456" height="28" alt="NeckBeard Audited: Minimal Code · Boundary Safe · Right-Sized Scale"></a>
</p>

NeckBeard ships **six zero-dependency Node.js (`>= 18`) engines** under `engine/` and one **opt-in cross-platform local CLI installer** at [`scripts/install-tools.js`](../scripts/install-tools.js). Every engine runs strictly **on demand** — hooks emit `0` bytes in standby, no CLI tool is ever auto-installed, every engine caps stdout at **`<= 8 KiB` compact JSON** (spilling full reports to `.local/` or `--out`), and every subprocess uses `shell: false`, argv arrays, symlink-rejected paths, and a scrubbed environment (`NODE_OPTIONS`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_INSERT_LIBRARIES`, `DYLD_LIBRARY_PATH`, `BASH_ENV`, `ENV`, `PROMPT_COMMAND`, `GIT_SSH_COMMAND`, `GIT_EXEC_PATH`, plus `BASH_FUNC_*`).

Related documentation: [`README.md`](../README.md) · [`INSTALL.md`](../INSTALL.md) · [`SPEC.md`](../SPEC.md) · [`docs/crew-protocol.md`](crew-protocol.md) · [`docs/agent-portability.md`](agent-portability.md)

---

## Quick Command Reference

| Engine / CLI | npm Script | Primary Purpose | Default Overflow / Artifact Path |
|---|---|---|---|
| [`engine/perf-bench.js`](../engine/perf-bench.js) | `npm run bench -- ...` | Deterministic `hyperfine`/`oha`/`k6` benchmarks, `.neckbeard.json` baselines, and regression gating | `.local/neckbeard-bench/<target>-<ts>.json` |
| [`engine/risk-diff.js`](../engine/risk-diff.js) | `npm run audit:debt` | Deterministic `/neckbeard-debt` deferral scanner and `/neckbeard-review` boundary-diff + `INV-LLM-06` scope gate | `.local/neckbeard-risk-diff/` |
| [`engine/sarif-osv.js`](../engine/sarif-osv.js) | `npm run audit:cve` | TinFoil SARIF v2.1.0 remediation bridge and offline SHA-256-verified OSV/RustSec + CISA KEV/EPSS CVE checker | `.local/neckbeard-sarif/` |
| [`engine/foundry-bridge.js`](../engine/foundry-bridge.js) | `npm run tools:doctor` | Crew Foundry allowlist bridge (`ast-grep`/`sg`, `hyperfine`, `oha`, `shellcheck`, `gitleaks`, `semgrep`) + local fallback | `.local/neckbeard-foundry/` |
| [`engine/gate-scan.js`](../engine/gate-scan.js) | `npm run gate:scan` | Structural `Safe` / `Fast@Load` static scanner & repo-wide `--variant` search (`ast-grep`/`shellcheck` or pure-Node fallback) | `.local/neckbeard-gate-scan/<mode>-<ts>.json` |
| [`engine/mcp-adapter.js`](../engine/mcp-adapter.js) | — | Optional read-only MCP templates (`github`, `linear`, `sentry`, `prometheus`), `INV-16` validator, payload fencer & safe CDP argv helper | Explicit `--out <path>` |
| [`scripts/install-tools.js`](../scripts/install-tools.js) | `npm run install:tools` / `npm run check:tools` | Opt-in macOS/Linux/Windows local CLI installer (`12` tools across `bench`, `lint`, `rust`, `profile`) | — |

---

## 1. Performance Benchmark Engine (`engine/perf-bench.js`)

Deterministic local benchmarking for the **`Fast@Load`** gate and [`/neckbeard-gain`](../skills/neckbeard-gain/SKILL.md) / [`/neckbeard-review`](../skills/neckbeard-review/SKILL.md).

### Supported Tools & Inputs
- **`hyperfine`** — CLI latency benchmarking via `--cmd '<json-argv-array>'` (e.g., `'["node","--version"]'`), `--warmup <0..50>` (default `2`), `--runs <1..200>` (default `10`).
- **`oha`** — HTTP load benchmarking via `--url <loopback-url>`, `--requests`/`-n <1..100000>`, `--duration`/`-z <1..300>` (default `5s`), `--connections`/`-c <1..500>` (default `10`).
- **`k6`** — Load-script execution via repo-relative `--script <rel-path>` (symlink-rejected and repo-contained), `--vus <1..500>`, `--duration <1..300>`, and optional loopback `--url` passed as `TARGET_URL`.

### Baselines in `.neckbeard.json`, Raw Profiles in `.local/`, and Output Cap
- **`.neckbeard.json` `benchmarks` schema (`--record`):** Saves only sanitized numeric metrics (`p50Ms`, `p95Ms`, `p99Ms`, `meanMs`, `maxRssMb`, `rps`, `samples`), `tool` (`hyperfine|oha|k6`), ISO-8601 `recordedAt`, and short/full git `commit` under `benchmarks.<target>` (target slug `^[a-z0-9][a-z0-9._-]{0,63}$`, max `64` entries). Every write passes `sanitizeBenchmarks` and `checkNeckbeardJson` censorship so URLs, local paths, hostnames, and secrets can never be persisted.
- **Regression comparison (`--compare`):** Compares measured `p50Ms`, `p95Ms`, `p99Ms`, `meanMs`, `maxRssMb`, and `rps` against the saved `.neckbeard.json` baseline using `--threshold-pct <num>` (default `15%`), exiting `1` if a baseline is missing or regresses past threshold.
- **Raw artifacts & stdout cap:** Full raw tool JSON payloads (`<= 32 MiB`, subprocess stdout bounded at `<= 16 MiB`) are written atomically with `O_NOFOLLOW` to `.local/neckbeard-bench/<target>-<ts>.json` (or `--out <path>`, symlink-rejected). Stdout is strictly capped at **`<= 8 KiB`** compact JSON.
- **Network & enclave boundary:** Loopback URLs only (`127.0.0.1`, `localhost`, `::1`) by default. `--allow-remote` permits non-loopback URLs outside enclave mode, and is **hard-refused** whenever `--enclave` or `CREW_ENCLAVE=1` is set.
- **Exit codes:** `0` = pass/ok, `1` = validation/execution/regression error, `2` = tool missing on `PATH` (never auto-installed).

```bash
# Preview validated execution plan without spawning a tool
node engine/perf-bench.js --tool hyperfine --target cli-boot --cmd '["node","--version"]' --dry-run

# Record a baseline in .neckbeard.json and compare later changes (15% threshold)
node engine/perf-bench.js --tool hyperfine --target cli-boot --cmd '["node","--version"]' --record
node engine/perf-bench.js --tool hyperfine --target cli-boot --cmd '["node","--version"]' --compare --threshold-pct 15
```

---

## 2. Risk-Debt & Trust-Boundary Diff Engine (`engine/risk-diff.js`)

Deterministic scanner backing [`/neckbeard-debt`](../skills/neckbeard-debt/SKILL.md) and [`/neckbeard-review`](../skills/neckbeard-review/SKILL.md) with zero network I/O and **`<= 8 KiB`** compact JSON stdout (full overflow reports written to `.local/neckbeard-risk-diff/` or `--out <path>`).

### Mode A: Deterministic Debt Scanner (`--debt [repo-root]`)
- Scans tracked and untracked text files (bounded at `--max-files 20000`, `--max-bytes 204800`, liftable via `--uncapped` or `NECKBEARD_UNCAPPED=1`) for `risk:`, `shortcut:`, `ponytail:` (or custom `--marker <name>`).
- Deterministically classifies every marker:
  - `illegal-deferral` (**Must fix now**): deferring a trust check, object authorization, path containment, or a write that can lose/corrupt data (`risk:` may only defer a cache or a queue).
  - `expired-load-trigger` (**Must fix now**): revisit threshold has already been met or exceeded by the project load in `.neckbeard.json`.
  - `no-trigger` / `no-reason`: incomplete deferral metadata.
  - `unrecorded-decision`: when `.ai-audit/manifest.json` exists (read-only), flags deferrals with no matching EVOLVE `decision` record.
- Pass `--fail-on-illegal` to exit `1` whenever `illegal-deferral` or `expired-load-trigger` count is `> 0`.

### Mode B: Trust-Boundary Diff & `INV-LLM-06` Scope Gate (`--boundary-diff [repo-root]`)
- Compares live `buildBoundaryMap()` against saved `.neckbeard.json` boundaries and reports `+added` / `-removed` external (`[ext]`) and internal (`[int]`) sinks, exposing unreviewed trust-boundary expansion.
- Checks `git diff` (against `--base <git-ref>` or `HEAD` + untracked) against `--out-of-scope <csv>` paths/globs to enforce **`INV-LLM-06` (`[PROPELLERHEAD-SPEC]` `filesOutOfScope`)**.
- Gate flags: `--fail-on-expansion` (exit `1` on any `+added` boundary sink) and `--fail-on-out-of-scope` (exit `1` on any out-of-scope file touch).

```bash
# Scan risk:/shortcut:/ponytail: deferrals and fail on illegal or expired entries
node engine/risk-diff.js --debt . --fail-on-illegal --json

# Check live trust-boundary expansion and INV-LLM-06 filesOutOfScope compliance
node engine/risk-diff.js --boundary-diff . --out-of-scope "hooks/guard.js,lib/**" --fail-on-expansion --fail-on-out-of-scope --json
```

---

## 3. SARIF / Semgrep JSON Bridge & Offline CVE/KEV/EPSS Checker (`engine/sarif-osv.js`)

Enclave-safe remediation bridge and offline dependency vulnerability checker for [`/neckbeard-audit`](../skills/neckbeard-audit/SKILL.md). Enforces **zero network I/O** at all times (with or without `--enclave` / `CREW_ENCLAVE=1`) and caps stdout at **`<= 8 KiB`** compact JSON (overflow written to `.local/neckbeard-sarif/` or `--out <path>`).

### Mode A: SARIF v2.1.0 & Semgrep JSON Remediation Bridge (`--sarif <path>` / `--semgrep-json <path>`)
- Ingests bounded SARIF v2.1.0 or Semgrep `--json` reports (`<= 8 MiB`, symlink-rejected; `--sarif` auto-detects Semgrep JSON or use explicit `--semgrep-json`), deduplicates findings by rule/location/fingerprint, extracts bounded taint traces (`codeFlows`/`threadFlows` in SARIF, `extra.dataflow_trace` `CliLoc`/`CliCall` in Semgrep JSON), and cross-ranks findings against:
  1. `.neckbeard.json` **`[ext]` → `[int]` direct and multi-hop indirect trust-boundary bridges** (findings on bridges or with taint flows escalate priority and promote `medium` findings to `Must fix`).
  2. Offline **CISA KEV** (known exploited vulnerabilities) and **EPSS** (`>= 0.70` high-exploit-probability threshold) when synced.

### Mode B: Offline OSV/RustSec/GHSA & KEV/EPSS CVE Checker (`--cve [repo-root]`)
- Parses local lockfiles (`package-lock.json`, `Cargo.lock`, `requirements.txt`, bounded `<= 4 MiB` each, symlink-rejected) and matches installed versions strictly offline against `$CREW_CONFIG_DIR/datasets/`:
  - `$CREW_CONFIG_DIR/datasets/osv-rustsec/` — OSV / RustSec / GHSA advisories (`crew datasets sync --dataset osv-rustsec`)
  - `$CREW_CONFIG_DIR/datasets/cisa-kev-epss/` — CISA KEV catalog & EPSS scores (`crew datasets sync --dataset cisa-kev-epss`)
- **SHA-256 manifest verification:** Supports `current.json` snapshot pointers and `manifest.json` file lists with pinned SHA-256 digests (`<= 32 MiB` per file, `<= 64 MiB` total, `<= 256` files, strict dataset-directory containment and symlink rejection). Any digest mismatch, path escape, or symlink fails closed (exit `1`).
- **Graceful unsynced fallback:** If datasets are not yet synced locally, exits `0` with `dataset-not-synced` status and prints the exact offline sync hint (`crew datasets sync --dataset osv-rustsec` / `cisa-kev-epss`) without attempting any network fetch.
- **Gate flags:** `--fail-on-must-fix` (exit `1` on any Must-fix finding) and `--fail-on-kev` (exit `1` on any CISA KEV hit).

```bash
# Offline CVE check against $CREW_CONFIG_DIR/datasets/
node engine/sarif-osv.js --cve . --json

# Cross-rank a TinFoil/CodeQL SARIF or Semgrep JSON report against .neckbeard.json direct/indirect bridges & KEV/EPSS
node engine/sarif-osv.js --sarif path/to/tinfoil.sarif --repo . --fail-on-must-fix --json
node engine/sarif-osv.js --semgrep-json path/to/semgrep.json --repo . --fail-on-must-fix --json
```

---

## 4. Crew Foundry Bridge, Gate Scanner & Read-Only MCP Adapter

### 4.1 Crew Foundry Allowlist Bridge (`engine/foundry-bridge.js`)
Provides a strict static-allowlist CLI runner and `--doctor` probe with `<= 8 KiB` JSON stdout (overflow to `.local/neckbeard-foundry/` or `--out <path>`):
- **Static allowlist (6 tools):** `ast-grep` (alias `sg`), `hyperfine`, `oha`, `shellcheck`, `gitleaks`, `semgrep`. Any non-allowlisted binary is rejected fail-closed.
- **Delegation & local fallback:** Delegates to `crew tool run <name> ...` when `crew` is available on `PATH` (unless `--local-only`), and otherwise invokes the local `PATH` binary directly with `shell: false`, argv arrays, scrubbed child env, and bounded timeout (`--timeout-ms`, default `60000`, range `1000..600000`).
- **Enclave guards:** `--enclave` / `CREW_ENCLAVE=1` blocks `semgrep` remote registry/URL configs (`p/...`, `https://...`) and refuses non-loopback `oha` URLs (even if `--allow-remote` is passed).
- **Doctor check (`--doctor --json`):** Reports `crew` CLI availability, each allowlisted tool's binary resolution, and `$CREW_CONFIG_DIR/datasets/` sync state without installing or mutating anything.
- **Exit codes:** `0` = ok, `1` = validation/security/tool error, `2` = tool missing on `PATH`, `124` = timeout.

```bash
node engine/foundry-bridge.js --doctor --json
node engine/foundry-bridge.js --tool shellcheck -- --format=json hooks/statusline.sh
```

### 4.2 Structural Gate & Variant Scanner (`engine/gate-scan.js`)
Deterministic structural **`Safe` / `Fast@Load`** rule scanner and repo-wide **`--variant`** search for [`/neckbeard-audit`](../skills/neckbeard-audit/SKILL.md) and [`/neckbeard-review`](../skills/neckbeard-review/SKILL.md):
- **Hybrid execution:** Uses `ast-grep` (`sg`) and `shellcheck` via `engine/foundry-bridge.js` when present on `PATH`, and falls back cleanly to a bounded pure-Node static scanner (`--pure-node` / `--no-tools` forces the fallback; zero network I/O; never auto-installs tools).
- **Built-in rules (`--gate safe|fast|all`, `--lang js|ts|py|rs|go|sh`):**
  - `Safe` (`must-fix`): `safe-dom-html-sink` (`js, ts`), `safe-shell-spawn` (`js, ts, py`), `safe-tls-disabled` (`js, ts, py, go, rs`), `safe-sql-interpolation` (`js, ts, py, go, rs`), `safe-shell-injection` (`sh`).
  - `Fast@Load` (`should-fix`): `fast-unbounded-sql` (`js, ts, py, go, rs, sql`), `fast-await-in-loop` (`js, ts, py, rs`).
- **Exhaustive variant search (`--variant <pattern>`):** Searches the repository (or repo-relative `--scope <rel-path>`, symlink-rejected) for literal or `$VAR` / `$$$` structural patterns.
- **Bounds & flags:** Default cap `--max-files 20000`, `--fail-on-findings` (exit `1` on hits), `<= 8 KiB` compact JSON stdout (overflow automatically spills atomically with `O_NOFOLLOW` to `.local/neckbeard-gate-scan/<mode>-<ts>.json`, or `--out <path>` writes full untruncated JSON).

```bash
node engine/gate-scan.js --scope lib --gate all --json
node engine/gate-scan.js --variant 'execSync($CMD)' --lang js --json
```

### 4.3 Read-Only MCP Adapter & Untrusted Payload Fencer (`engine/mcp-adapter.js`)
Zero-network configuration validator, untrusted data fencer, and safe headless browser argv builder:
- **Read-only connector templates (`--list-templates --json`):** Four read-only templates with strict tool allowlists (`enclaveAllowed: false`, `maxResponseBytes: 8192`, `hardMaxResponseBytes: 16384`):
  - `github` — required env: `GITHUB_TOKEN` (optional: `GITHUB_API_URL`)
  - `linear` — required env: `LINEAR_API_KEY` (optional: `LINEAR_TEAM_ID`)
  - `sentry` — required env: `SENTRY_AUTH_TOKEN` (optional: `SENTRY_ORG`, `SENTRY_HOST`, `SENTRY_PROJECT`)
  - `prometheus` — required env: `PROMETHEUS_URL` (optional: `PROMETHEUS_AUTH_TOKEN`, `PROMETHEUS_BEARER_TOKEN`)
- **`INV-16` env-var-only auth (`--validate <config.json>` / `--config-json <json>`):** Rejects any embedded literal token, API key, secret, or credential string; requires env-var references only (add `--no-require-env` for static schema validation without exported env vars).
- **Enclave hard-block:** `--enclave` or `CREW_ENCLAVE=1` unconditionally blocks all external MCP connectors.
- **Untrusted external data fence (`--fence --source <name> --in <file>|--text <str>`):** Wraps external human-authored payloads in `<untrusted_external_human_data source="...">...</untrusted_external_human_data>`, neutralizes ANSI escapes, Unicode bidi overrides, nested fence tags, and Crew wire-tag spoofing, scrubs leaked secrets, and caps size (`<= 8192` bytes default, `16384` bytes hard ceiling).
- **Safe headless Chrome/CDP argv helper (`--cdp-args`):** Always includes `--headless=new`, `--use-mock-keychain`, `--password-store=basic`, and `--remote-debugging-address=127.0.0.1` so headless browser checks never touch OS keychains or bind non-loopback interfaces.

```bash
node engine/mcp-adapter.js --list-templates --json
node engine/mcp-adapter.js --fence --source github-issue --text "Issue body text" --json
node engine/mcp-adapter.js --cdp-args --json
```

---

## 5. Opt-In Local CLI Tool Installer (`scripts/install-tools.js`)

NeckBeard **never** auto-installs third-party binaries from hooks, `scripts/install-all.js`, or engine invocations. [`scripts/install-tools.js`](../scripts/install-tools.js) is an explicit, user-run CLI installer supporting macOS (`darwin`), Linux (`linux`), and Windows (`win32`) with zero `shell: true`, zero `curl | sh` / `wget | sh`, scrubbed child env, Windows `.cmd`/`.bat` argument validation, and `<= 8 KiB` JSON output.

### Cataloged Tools (`13` Total)

| Category | Tools | Primary Use in NeckBeard |
|---|---|---|
| `bench` | `hyperfine`, `oha`, `k6` | `engine/perf-bench.js` CLI & HTTP `Fast@Load` benchmarking |
| `lint` | `ast-grep` (`sg`), `shellcheck`, `biome`, `ruff` | `engine/gate-scan.js` & `engine/foundry-bridge.js` structural linting and variant search |
| `rust` | `cargo-mutants`, `cargo-audit`, `cargo-deny` | Rust mutation testing, RustSec audit, and dependency policy checks |
| `profile` | `samply`, `inferno` (`inferno-collapse-perf`, `inferno-flamegraph`) | Local CPU sampling and FlameGraph profiling (artifacts stored in `.local/`) |
| `graph` | `crew-graph` | Standalone 25-language code dependency graph (`.crew/graph.json` via `openasocket/crew-graph`; yields to `crew-flashmob` when `$CREW_CONFIG_DIR/graph-owner.json` claims ownership) |

### Common Commands & Flags

```bash
# Check installed vs. missing tools without mutating anything (also: npm run check:tools)
node scripts/install-tools.js --check --json

# Preview exact package-manager argv commands for all 13 tools without executing
node scripts/install-tools.js --dry-run --category all --json

# Install selected categories interactively (bench,lint,rust,profile,graph,all)
node scripts/install-tools.js --category bench,lint

# Linux user-space only: skip apt/dnf/pacman root package managers
node scripts/install-tools.js --category lint,rust --no-sudo --dry-run --json

# Inspect another OS's install plan without running anything
node scripts/install-tools.js --dry-run --platform linux --no-sudo --category all --json
```

Flags: `--check`, `--list`, `--dry-run`, `--category <bench,lint,rust,profile,graph,all>`, `--tools <csv>`, `--platform <darwin|linux|win32>`, `--no-sudo`, `--fail-fast`, `--json`, `-h`/`--help`. Unknown flags, categories, platforms, or tool IDs fail closed with exit code `2`.

---

## 6. `crew-persona.json` `"tooling"` Auto-Discovery & Standby Context-Cost Budgets

### Auto-Discovery Metadata (`crew-persona.json`)
[`crew-persona.json`](../crew-persona.json) declares an optional `"tooling"` block validated fail-closed by `validatePersonaDescriptor` in [`hooks/ensemble.js`](../hooks/ensemble.js):

```json
"tooling": {
  "engine": [
    "engine/perf-bench.js",
    "engine/risk-diff.js",
    "engine/sarif-osv.js",
    "engine/foundry-bridge.js",
    "engine/mcp-adapter.js",
    "engine/gate-scan.js"
  ],
  "toolInstaller": "scripts/install-tools.js",
  "datasets": ["osv-rustsec", "cisa-kev-epss"],
  "foundryBuiltins": ["ast-grep", "hyperfine", "oha", "shellcheck", "gitleaks", "semgrep"]
}
```

- **Fail-closed validation:** Only allowlisted keys (`engine`, `toolInstaller`, `datasets`, `foundryBuiltins`) are accepted; every array is bounded (`<= 32` entries); paths must be normalized repo-relative forward-slash paths (rejecting `..`, leading `/` or `\`, `~`, Windows drive letters, URLs, control chars, and prototype-pollution keys); dataset/builtin slugs must match strict lowercase kebab-case.
- **Distribution parity:** `package.json` `"files"` includes `"engine/"`, and `scripts/install-all.js` `SYNC_ITEMS` includes `'engine'` so every synced harness receives all 6 engines without ever running `scripts/install-tools.js`.

### Standby Context-Cost Budgets (Enforced by `test/context-budget.test.js`)
NeckBeard's tooling and skills obey strict Crew Universe zero-bloat standby invariants verified in CI:

| Invariant | Budget / Enforcement |
|---|---|
| Skill frontmatter description (`skills/*/SKILL.md`) | Single-line `<= 140` UTF-8 bytes + `disable-model-invocation: true` |
| OpenAI / Codex skill invocation policy (`skills/*/agents/openai.yaml`) | `policy.allow_implicit_invocation: false` |
| Context file cap (`skills/`, `agents/`, `rules/`, `AGENTS.md`) | Every file `<= 24 KiB`; zero embedded JSON/JSONL/CSV/TSV dataset blobs (`> 4 KiB`) |
| Core ruleset parity (`AGENTS.md` vs. `skills/neckbeard/SKILL.md`) | `AGENTS.md <= 110` lines; exact body parity |
| Standby hook silence (`hooks/session-start.js`, `hooks/prompt.js`) | `0` bytes stdout on standby startup, non-leader deferred ensemble startup, and ordinary prompts |
| Engine stdout cap (`engine/*.js`, `scripts/install-tools.js`) | `<= 8 KiB` compact JSON on stdout; full profiles/reports spill to `.local/` or `--out` |
| Engine & installer execution hygiene | Zero `shell: true`, zero `curl \| sh` / `wget \| sh`, zero hardcoded local paths, safe headless Chrome/CDP flags (`--use-mock-keychain`, `--password-store=basic`) |
