<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png">
    <img src="assets/logo.png" width="220" alt="NeckBeard, the principal engineer who has run the postmortem for every shortcut">
  </picture>
</p>

<h1 align="center">NeckBeard</h1>

<p align="center">
  <em>He tips his fedora once. He deletes your 300-line helper, adds <code>AND owner_id = $1</code>, and goes back to his ThinkPad.</em>
</p>

<p align="center">
  <a href="https://neckbeard.tech"><img src="assets/badge.png" width="456" height="28" alt="NeckBeard Audited: Minimal Code · Boundary Safe · Right-Sized Scale"></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/code-Minimal%20%26%20Reused%20(0%20Bloat)-111714?style=flat-square&labelColor=0b0e0c&color=22c55e" alt="Minimal & Reused Code">
  <img src="https://img.shields.io/badge/security-Trust--Boundary%20Safe%20%26%20Live%20Secret%20Guard-111714?style=flat-square&labelColor=0b0e0c&color=38bdf8" alt="Trust-Boundary Safe & Live Secret Guard">
  <img src="https://img.shields.io/badge/scale-Targeted%20Scalability%20(Fast%20at%20Your%20Load%2C%20Not%20100x)-111714?style=flat-square&labelColor=0b0e0c&color=f59e0b" alt="Targeted Scalability">
  <img src="https://img.shields.io/badge/UX-Complexity%20Hidden%20Inside%20(0%20Knobs)-111714?style=flat-square&labelColor=0b0e0c&color=22c55e" alt="Complexity Hidden Inside">
  <a href="https://www.itsavibe.ai"><img src="https://img.shields.io/badge/provenance-VIBES%20Audit%20%26%20Local%20Telemetry-111714?style=flat-square&labelColor=0b0e0c&color=38bdf8" alt="VIBES Audit & Local Telemetry"></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/version-v0.4.1%20%C2%B7%20AGPL--3.0-111714?style=flat-square&labelColor=0b0e0c&color=22c55e" alt="v0.4.1 AGPL-3.0"></a>
</p>

<p align="center">
  <img src="assets/hero.png" width="880" alt="NeckBeard: Inspired by Ponytail's minimalism, with a trust boundary, a named load, and complexity hidden inside.">
</p>

<p align="center">
  <strong>Smallest change that is correct, safe at the boundary it crosses, fast and scalable at a named load, simple for the end user, and finished.</strong><br>
  <sub>Inspired by <a href="https://github.com/DietrichGebert/ponytail">Ponytail</a> and its minimalist question ladder—lean is that ladder rather than a fourth gate.</sub>
</p>

---

You know him. Fedora on the coat rack. ThinkPad X220 with a TrackPoint worn smooth. Has been on the 3 a.m. incident bridge for every *"we'll add object auth in v2"* and *"nobody will ever upload a 50,000-row CSV"* shortcut in the company's history. You hand him a 400-line pull request; he squints through thick frames, mutters *"logged in is not allowed,"* deletes half the diff, absorbs the retry and validation logic inside the boundary so the user never sees a knob, and leaves one hostile-input test behind.

**NeckBeard** puts him inside your AI coding agent.

The full rules and gates live in [`skills/neckbeard/SKILL.md`](skills/neckbeard/SKILL.md) and [`AGENTS.md`](AGENTS.md); both files contain the exact same ruleset.

---

## How it works

<p align="center">
  <img src="assets/ladder.png" width="880" alt="Ask four framing questions, then walk the 6-rung question ladder and take the first rung that passes the gates.">
</p>

Before touching a file, NeckBeard reads the code, its callers, and its tests, names the trust boundary and load as a number, hides necessary complexity behind safe defaults, and walks the six-rung minimalist ladder (inspired by Ponytail).

Then it enforces the three gates from line one:

<p align="center">
  <img src="assets/gates.png" width="880" alt="The Three Gates: Safe, Fast and scalable at the named number, and Done & Simple for the end user.">
</p>

> [!IMPORTANT]
> **Simple on the outside, complete on the inside.** A "minimal diff" that pushes flags, multi-step ceremony, or raw stack traces onto the end user is not minimal—it is unfinished. NeckBeard hides necessary complexity inside the module behind safe defaults.

---

## Reviews & Audits with Concrete Proof

<p align="center">
  <img src="assets/review.png" width="880" alt="/neckbeard-review and /neckbeard-audit: every finding has a concrete exploit or bottleneck at the named load, variant search across the repo, and a root fix.">
</p>

`/neckbeard-review` and `/neckbeard-audit` never play CWE bingo or offer vague *"consider refactoring"* advice. Every finding requires a concrete case (*who sends what and what they get*, *which input breaks what user flow*, or *what concurrency at the named load triggers what bottleneck or race*), automatically searches the repo for all variants of every **Must fix** and **Should fix** flaw, and proposes the smallest root fix that deletes code.

- **No Artificial Finding Cap:** `/neckbeard-audit` (`lite`, `complete`, and `security` focus) never caps or hides findings at an arbitrary limit. Every confirmed **Must fix** and **Should fix** issue is reported in full; if a repository has a very large volume of findings (`> 25`), NeckBeard states the exact total found and explicitly alerts/prompts you to expand every remaining item in line-by-line detail or export them into a remediation `SPEC.md` / `.maestro/playbooks/` checklist.
- **Math-Backed Refactor vs. Rewrite-from-Scratch Assessment:** Before ever recommending a rewrite, `/neckbeard-audit` computes and shows the explicit engineering effort/time math comparing **`E_patch`** (`root fixes × affected LOC/callers + hostile-input verification tests`) against **`E_rewrite`** (`clean minimal LOC to pass all 3 gates + caller migration + full test parity × regression risk`). Recommending a full rewrite from scratch is exceedingly rare and only happens when the math proves `E_patch > E_rewrite`.

---

## Skills, Commands & Modes

All **8 skills** declare `disable-model-invocation: true`, so harnesses keep them in zero-bloat standby until you explicitly invoke them.

| Skill | Arguments / Flags | Mode | What it does |
|---|---|---|---|
| [`neckbeard`](skills/neckbeard/SKILL.md) | `[lite\|full\|paranoid\|off]` | Writer / ruleset | Applies the 6-rung question ladder and the three gates (`Safe`, `Fast@Load`, `Done`) across `lite`, `full`, `paranoid` (`ultra`), and `off` levels. |
| [`neckbeard-review`](skills/neckbeard-review/SKILL.md) | `[--ci]` | Read-only report | Reviews a diff or PR against the gates with concrete exploit/bottleneck cases, repo-wide variant search, PRISM `.ai-audit/` risk focus, and `--ci` gate mode. |
| [`neckbeard-audit`](skills/neckbeard-audit/SKILL.md) | `[security] [lite\|complete] [path]` | Read-only report | Audits a repo or folder (`lite` default, `complete` full-tree with upfront time/token/tool-call warning, or `security` `Safe`-gate-only focus) with zero artificial finding cap, full variant search, and `E_patch` vs. `E_rewrite` math. |
| [`neckbeard-rerun`](skills/neckbeard-rerun/SKILL.md) | `[original_findings.md]` | Remediation receipt | Verifies mitigations against a prior audit findings file and writes a remediation receipt (still open, changed-but-unvalidated lines, and post-audit commits/files). Not a `lite` or `complete` re-audit. |
| [`neckbeard-debt`](skills/neckbeard-debt/SKILL.md) | `[marker]` | Read-only report | Scans tracked and untracked files for `risk:`, `shortcut:`, and `ponytail:` markers, flagging `illegal-deferral`, `expired-load-trigger`, and `.ai-audit/manifest.json` `unrecorded-decision`. |
| [`neckbeard-map`](skills/neckbeard-map/SKILL.md) | `[--uncapped]` | Config & topology | Scans tracked production files (default `20,000`-file cap; `--uncapped` lifts the cap) to refresh `boundaries` and `architecture` in `.neckbeard.json` and `~/.config/neckbeard/telemetry/workspaces-meta.json`. |
| [`neckbeard-gain`](skills/neckbeard-gain/SKILL.md) | `[--open]` | Read-only report / UI | Prints the local telemetry & VIBES scoreboard and opens the 5-tab Security & Engineering Command Center (`~/.config/neckbeard/telemetry/dashboard.html`). |
| [`neckbeard-memory`](skills/neckbeard-memory/SKILL.md) | `[inspect\|pin\|unpin\|edit\|forget\|reset ...]` | Memory inspector | Inspects, pins, edits, forgets, or resets NeckBeard's `$CREW_CONFIG_DIR` 3-Tier Memory (`preferences`, `insights`, `learned-skills`, `dead-ends`) and audits enclave isolation. |

### Interactive Command Surface

In hook-enabled hosts (Claude Code, Cursor, Pi/Oh My Pi), invoke commands with `/neckbeard`, `/larry`, `/lari`, `$neckbeard`, or `@neckbeard` (or say `"stop neckbeard"`):

- `/neckbeard <prompt>` (or `/neckbeard <level> <prompt>`) — Turn-scoped one-shot activation; returns to silent standby on the next ordinary prompt.
- `/neckbeard on|off|status|lite|full|paranoid|ultra` — Enable or disable NeckBeard for the session, inspect status, or switch level (`ultra` aliases `paranoid`).
- `/neckbeard load [val|sink=val]` — View or set the project's default load target or per-boundary `boundaryLoad` override.
- `/neckbeard map [--uncapped]` — Build or refresh the trust-boundary and inter-module architecture maps.
- `/neckbeard share [on|off]` — Toggle Git sharing of `.neckbeard.json` vs. local-only storage.
- `/neckbeard crew` — Show active Crew Universe peer status and project context.
- `/neckbeard memory [args]` — Run the `$CREW_CONFIG_DIR` 3-Tier Memory inspector (`inspect`, `pin`, `unpin`, `edit`, `forget`, `reset`).
- `/neckbeard rerun [args]` — Run `hooks/rerun-plan.js` against a prior audit findings file.
- `/neckbeard band [on|off|import|board]` — Toggle the Claude Code `AbovePrompt` HUD, run background telemetry import, or build/open the local HTML board.
- `/crew on|off|status` — Enable lazy relevance-gated Crew Universe mode across installed personas, return all personas to standby, or inspect Crew status.

### On-Demand Local Engines & Opt-In Tooling

NeckBeard ships six zero-dependency local engines under `engine/` plus an opt-in cross-platform CLI installer at [`scripts/install-tools.js`](scripts/install-tools.js). Every engine runs strictly on demand (**`0` bytes** in standby, **`<= 8 KiB`** compact JSON stdout with overflow written to `.local/` or `--out`, zero `shell: true`, never auto-installs tools):

| Command / Script | npm Alias | Purpose |
|---|---|---|
| `node engine/perf-bench.js --tool <hyperfine\|oha\|k6> --target <slug> [--record\|--compare]` | `npm run bench -- ...` | Deterministic `Fast@Load` benchmarking, `.neckbeard.json` baselines, and regression gating (loopback-only by default; enclave-safe). |
| `node engine/risk-diff.js --debt [repo] \| --boundary-diff [repo]` | `npm run audit:debt` | Deterministic `/neckbeard-debt` deferral classifier (`illegal-deferral`, `expired-load-trigger`, `unrecorded-decision`) and `/neckbeard-review` trust-boundary diff + `INV-LLM-06` `filesOutOfScope` gate. |
| `node engine/sarif-osv.js --sarif <file> \| --cve [repo]` | `npm run audit:cve` | Zero-network TinFoil SARIF v2.1.0 remediation bridge and offline SHA-256-verified `$CREW_CONFIG_DIR/datasets/` (`osv-rustsec`, `cisa-kev-epss`) CVE checker. |
| `node engine/foundry-bridge.js --doctor \| --tool <name>` | `npm run tools:doctor` | Crew Foundry static allowlist (`ast-grep`/`sg`, `hyperfine`, `oha`, `shellcheck`, `gitleaks`, `semgrep`) + direct `PATH` fallback and doctor probe. |
| `node engine/gate-scan.js [--scope <path>] [--variant <pattern>]` | `npm run gate:scan` | Structural `Safe` / `Fast@Load` scanner and exhaustive repo-wide `--variant` search (`ast-grep`/`shellcheck` or bounded pure-Node fallback). |
| `node engine/mcp-adapter.js --list-templates \| --validate \| --fence \| --cdp-args` | — | Optional read-only MCP templates (`github`, `linear`, `sentry`, `prometheus`), `INV-16` env-var-only validator, `<untrusted_external_human_data>` fencer, enclave hard-block, and safe headless Chrome/CDP argv helper. |
| `node scripts/install-tools.js --check \| --dry-run \| --category <csv>` | `npm run check:tools` / `npm run install:tools` | Opt-in macOS/Linux/Windows installer for 12 optional CLI tools (`bench`, `lint`, `rust`, `profile`) with `--no-sudo` support. |

Full engine flags, schemas, offline dataset layout, and standby context-cost budgets: **[`docs/local-tooling-and-engines.md`](docs/local-tooling-and-engines.md)**.

---

## Project Load Default, Trust-Boundary Map & Sharing (`.neckbeard.json`)

When you don't specify load parameters in a prompt, NeckBeard checks `.neckbeard.json` (and repo docs). If no load target exists and the **Fast** gate applies, NeckBeard asks one concise question to ascertain load, saves it as the project default, and reuses it automatically moving forward.

For **trust boundaries**, NeckBeard never asks you to do its threat modeling: it derives the boundary itself from the ask, the code, and a **concise internal & external trust-boundary + architecture map** capped at `<= 1,200` chars (`~300` tokens, configurable via `NECKBEARD_MAP_CHARS`, default `1200`) injected at `SessionStart` and `SubagentStart` when active:
- **External boundaries (`[ext]`):** `ingress` (`http-in`, `cli-in`, `webhook-in`), `egress` (`http-out`), and `supply` (`ci`).
- **Internal boundaries (`[int]`):** `auth` (`auth`), `data` (`sql`, `fs`, `serde`), `exec` (`proc`, `crypto`, `env`), and `ai` (`ai`).
- When an architectural detail is ambiguous, NeckBeard defaults to **siding toward a fail-closed conclusion** rather than pausing to ask.

### What Sharing Means (Enabled by Default) & How to Toggle It

- **Shared by default (`/neckbeard share on`):** NeckBeard writes `.neckbeard.json` at the repository root with `"shared": true`. **Sharing means committing `.neckbeard.json` to Git** so teammates, subagents, git worktrees, and CI review runs (`/neckbeard-review --ci`) immediately use the exact same load target and trust-boundary map without cold-start discovery tokens.
- **Strict automatic censorship:** Both [`hooks/surface.js`](hooks/surface.js) and [`hooks/guard.js`](hooks/guard.js) strictly censor `.neckbeard.json`. Boundary entries are restricted to `<repo-relative-posix-path>-><closed-sink-enum>`; any URLs, internal hostnames, IP addresses, emails, absolute local paths, or secrets are stripped on save and blocked by the `PreToolUse` guard across raw, NFKC, JSON-escaped, URL-decoded, and Base64 views.
- **Disable sharing (`/neckbeard share off`):** Moves the project's load target and boundary map out of the repository into `~/.config/neckbeard/projects/<repo>-<hash>.json` (or `$XDG_CONFIG_HOME/neckbeard/projects/<repo>-<hash>.json`), removes `.neckbeard.json` from the working tree (and untracks it via `git rm --cached`), and adds `.neckbeard.json` to `.git/info/exclude` so it is never committed.
- **Re-enable sharing (`/neckbeard share on`):** Writes the sanitized `.neckbeard.json` back to the repository root and removes it from `.git/info/exclude` so it can be committed to Git.
- **Automatic Boundary-Expansion Drift Alerts & Debt Expiry Triggers:**
  - When a code change adds a new external or internal boundary sink not present in `.neckbeard.json`, NeckBeard flags the unreviewed boundary expansion (`⚠ +N boundary`) in prompt context, in the Claude Code and Pi status bars, and in [`/neckbeard-review`](skills/neckbeard-review/SKILL.md).
  - [`/neckbeard-debt`](skills/neckbeard-debt/SKILL.md) compares `risk:` comment revisit thresholds against the load in `.neckbeard.json` and flags any deferral whose trigger has already been crossed as `expired-load-trigger` under **Must fix now**.

---

## Claude Code Banner (`AbovePrompt` HUD) & Security Command Center

In Claude Code (CLI and Desktop), NeckBeard loads [`hooks/claude-band.json`](hooks/claude-band.json) ([`hooks/band/register.tsx`](hooks/band/register.tsx)) to render an interactive HUD above the prompt input box and maintain a **100% local** JSONL telemetry store (`~/.config/neckbeard/telemetry/sessions.jsonl`) and self-contained 5-tab **NeckBeard Security & Engineering Command Center** (`~/.config/neckbeard/telemetry/dashboard.html`). An optional terminal statusline script is also shipped at [`hooks/statusline.sh`](hooks/statusline.sh).

- **High-Value Baseline Engineering Intelligence (Even Without VIBES):**
  - **4-Card 3-Gate & Economics Scoreboard:**
    - **API Spend & Unit Economics:** Total spend (`$`), cost per session, cost per turn, and percentage share of All-Workspaces spend.
    - **Prompt-Cache Dollar Savings:** Estimated dollar savings (`$ saved`) from cached read tokens and prompt-cache hit rate (`%`) benchmarked against the portfolio average.
    - **Agent Compute vs. Wall-Clock Time (`VELOCITY`):** Quantifies total engineering volume for the selected scope by comparing cumulative **Agent Compute Hours** (total active agent execution time across all sessions, including parallel subagents/playbooks) against merged **Human Wall-Clock Time** (de-overlapped calendar execution time, showing the parallel concurrency multiplier, active calendar days, average duration per session, and `% of All-Workspaces agent time`).
    - **Security Shield & Code Delta (`3 GATES`):** `PreToolUse` guard blocks, net refactor line delta (`+inserted / -deleted LOC`), and VIBES / TRACE issue resolution.
  - **14-Day Cost, Session & Cache Velocity SVG Chart + Repo & Model Economics Tables:** Visualizes daily API spend and prompt-cache efficiency, ranks every local repository in a clickable scorecard, and breaks down token/cache/cost efficiency per model (`Opus`, `Sonnet`, `Haiku`).
  - **Interactive External `[ext]` → Internal `[int]` Trust-Boundary Graph & Searchable Session Forensics:** Maps saved `.neckbeard.json` boundaries and highlights unreviewed boundary-expansion drift (`⚠ +N boundary`).
- **Exponential 5-Pillar Deep Forensics When VIBES (`.ai-audit/`) Is Enabled:**
  - When `.ai-audit/` ([VIBES Protocol](https://www.itsavibe.ai)) is present in a workspace, [`hooks/vibes.js`](hooks/vibes.js) and [`hooks/band-import.js`](hooks/band-import.js) unlock the **5-Pillar VIBES Hub** (`VIBES v1.1` content-addressed `manifest.entries` hash resolution & `line_start`/`line_end` file attribution, `VERIFY v1.0` DSSE & high-assurance attestation coverage, `PRISM v1.0` 3-panel SVG risk histogram + turn-by-turn risk trajectory sparkline + file hotspots, `EVOLVE v1.0` architectural decisions & reasoning chains, `TRACE v1.0` incident/IoC forensics, and a turn-level `.ai-audit/annotations.jsonl` provenance inspector).
  - When `.ai-audit/` is not yet initialized in a selected workspace, the Command Center provides a one-click **"Preview Reference VIBES Forensics"** interactive demo and quickstart onboarding (`vibecheck init --project-name my-app --assurance-level high && vibes install-hooks && vibecheck verify`).
- **HUD commands:** `/neckbeard band [on|off|import|board]` or `/neckbeard-gain [--open]`.

---

## Harness Support

| Harness | What it loads |
|---|---|
| **Claude Code** | Full plugin: loads every skill under `skills/`, [`hooks/claude-hooks.json`](hooks/claude-hooks.json) (standby-safe session & subagent injection, `/neckbeard` & `/crew` command router, and fail-closed `PreToolUse` guard), [`hooks/claude-band.json`](hooks/claude-band.json) (`AbovePrompt` telemetry banner & local HTML board), and optional [`hooks/statusline.sh`](hooks/statusline.sh). |
| **Codex** | Loads [`.codex-plugin/plugin.json`](.codex-plugin/plugin.json) (`"skills": "./skills/"`, no Claude lifecycle hooks) and reads [`AGENTS.md`](AGENTS.md) for always-on workspace rules. |
| **GitHub Copilot CLI** | Loads [`.github/plugin/plugin.json`](.github/plugin/plugin.json) (every skill under `skills/`, no hooks) and reads [`AGENTS.md`](AGENTS.md) / [`.github/copilot-instructions.md`](.github/copilot-instructions.md). |
| **Copilot Editor & Antigravity IDE** | Read [`AGENTS.md`](AGENTS.md) from the open repository root as always-on workspace instructions. |
| **Antigravity CLI (`agy`)** | Loads root [`plugin.json`](plugin.json) and `skills/` without hooks. Default **`skills` (1× quota) mode** renames installed `agents/` → `agents.disabled/`, strips `"agents"` from installed `plugin.json` and `.cursor-plugin/plugin.json`, and writes a reversible fenced 1× rule block in `~/.gemini/GEMINI.md`. Switch to **`agents` (4×) mode** via `--antigravity-mode=agents`, `--antigravity-agents`, or `CREW_ANTIGRAVITY_MODE=agents`. |
| **Grok CLI / Grok Build** | Loads [`.grok-plugin/marketplace.json`](.grok-plugin/marketplace.json) (`"source": "./"`) and every skill under `skills/` without hooks. |
| **Pi (`pi`) & Oh My Pi (`omp`)** | Load [`pi-extension/index.js`](pi-extension/index.js) via `"pi"` in [`package.json`](package.json) for a live TUI status bar (`● 🧔 neckbeard: FULL` when busy / `○ 🧔 neckbeard: FULL` when idle; `🛡️ N blocked` appends only when guard blocks > 0), turn-by-turn rule/map injection, and `/neckbeard*` commands. |
| **OpenCode & Kilo Code** | Load [`.opencode/plugins/neckbeard.mjs`](.opencode/plugins/neckbeard.mjs) (synced to `~/.config/opencode/plugins/neckbeard.mjs`) to inject the ruleset, load target, and trust-boundary map every turn and register every skill under `skills/`. |
| **Gemini CLI** | Loads [`gemini-extension.json`](gemini-extension.json), setting `contextFileName` to [`AGENTS.md`](AGENTS.md) and discovering `skills/`. |
| **Cursor** | Native Cursor plugin: loads [`.cursor-plugin/plugin.json`](.cursor-plugin/plugin.json), lazy rule [`rules/neckbeard.mdc`](rules/neckbeard.mdc) (`alwaysApply: false`), all skills & subagents, and [`hooks/cursor-hooks.json`](hooks/cursor-hooks.json) via [`hooks/cursor-adapter.js`](hooks/cursor-adapter.js) (`sessionStart`, `subagentStart`, `beforeSubmitPrompt`, `preToolUse` with fail-closed exit code `2` guard enforcement). |
| **Windsurf and Kiro** | Do not read `AGENTS.md` unless their own rules file (`.windsurf/rules/`, `.kiro/steering/`) includes it. |

Full per-host install guide and adapter matrix: **[INSTALL.md](./INSTALL.md)** and **[docs/agent-portability.md](docs/agent-portability.md)**.

---

## Quick Install & Multi-Harness Setup

**One-Command Cross-Platform Auto-Installer & Updater (Windows, macOS, Linux):**

Run one command to detect and install/update **every compatible AI coding agent harness** on your machine (`Claude Code`, `Codex`, `GitHub Copilot CLI`, `Cursor`, `Grok CLI`, `Antigravity CLI`, `Gemini CLI`, `Pi / Oh My Pi`, `OpenCode / Kilo Code`), register `$CREW_CONFIG_DIR/registry/personas/neckbeard.json`, persist tooling settings to `~/.config/neckbeard/config.json`, and rebuild your local Command Center:

```bash
node scripts/install-all.js
# aliases: npm run sync | npm run install:all | neckbeard-sync
# preview detected harnesses without writing files:
node scripts/install-all.js --dry-run
```

Installer flags:
- `--dry-run` — Preview detected harnesses, registry paths, and tooling settings without writing to disk.
- `--harness <id[,id...]>` (or `--harnesses`) — Target specific harness(es) (`claude`, `codex`, `copilot`, `cursor`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`).
- `--pull` / `--no-pull` — `--pull` is opt-in (default off); fast-forwards `main` from `origin` only when the working tree is clean.
- `--antigravity-mode=<skills|agents>` / `--antigravity-skills` / `--antigravity-agents` — Toggle Antigravity 1× `skills` mode (default) vs. 4× custom `agents` mode.
- `--sloptimize[=auto|enabled|disabled]` / `--no-sloptimize` — Configure SlopTimize (`st`) token savings.
- `--graph-nav[=auto|enabled|disabled]` / `--no-graph-nav` — Configure RustyGraphify graph navigation.
- `--keep-ponytail` — Keep legacy `ponytail@ponytail` enabled alongside NeckBeard.
- `--json` — Emit machine-readable JSON output.

The installer uses **atomic filtered copies** (`lib/fs-safe.js`): zero symlinks are created, any planted symlink target or ancestor symlink fails closed, `engine/` is synced alongside `hooks/`/`skills/`, and PNGs/workflows/tests are excluded from plugin caches. Optional local CLI tools (`hyperfine`, `oha`, `k6`, `ast-grep`, `shellcheck`, etc.) are never auto-installed; inspect or install them explicitly via `node scripts/install-tools.js --check --json` (see **[INSTALL.md](./INSTALL.md)** and **[`docs/local-tooling-and-engines.md`](docs/local-tooling-and-engines.md)**).

**Per-Harness CLI Install Commands:**

```bash
# Claude Code
claude plugin marketplace add openasocket/NeckBeard
claude plugin install neckbeard@neckbeard

# Codex
codex plugin marketplace add openasocket/NeckBeard
codex plugin add neckbeard@neckbeard

# GitHub Copilot CLI
copilot plugin marketplace add openasocket/NeckBeard
copilot plugin install neckbeard@neckbeard

# Grok CLI
grok plugin install openasocket/NeckBeard --trust

# Antigravity CLI
agy plugin install https://github.com/openasocket/NeckBeard

# Gemini CLI
gemini extensions install https://github.com/openasocket/NeckBeard

# Cursor (native plugin, lazy rule, skills/agents & hooks.json merge)
node scripts/install-all.js --harness cursor
```

In Grok, enable the plugin after install via `/plugins` → Plugins → press `Space` on `neckbeard`, or add `enabled = ["neckbeard"]` under `[plugins]` in `~/.grok/config.toml`.

**Any other agent:** Copy `AGENTS.md` into the root of a project whose host does not load this plugin. Windsurf and Kiro do not read `AGENTS.md` unless their own rules file includes it. Full per-harness destinations and environment variables: **[INSTALL.md](./INSTALL.md)**.

---

## Standby Default, Levels, Hooks & Guard

**Standalone Silent Standby Default:** Out of the box, NeckBeard starts in silent standby (**0 bytes** injected at `SessionStart` and on ordinary prompts, **0 guard interference**) until you explicitly activate it via `/neckbeard <prompt>` (turn-scoped one-shot), `/neckbeard on` (or `lite`/`full`/`paranoid`), `/crew on` (lazy relevance-gated Crew mode), or an explicit environment opt-in (`NECKBEARD_LEVEL`, `NECKBEARD_AUTO_ACTIVATE=1`, `CREW_ENABLED=1`, `CREW_EAGER_LOAD=1`, or `CREW_ACTIVE_PERSONA=neckbeard`).

Switch levels anytime with `/neckbeard`, `$neckbeard`, or `@neckbeard` followed by `lite`, `full`, `paranoid` (or `ultra`), or `off` (or say `"stop neckbeard"`).

| Level | Model behavior | Guard (`PreToolUse`) |
|---|---|---|
| `lite` | Builds what was asked and names the skipped gate or smaller option in one line. | Off |
| `full` (default when active) | Applies all rules and gates from [`skills/neckbeard/SKILL.md`](skills/neckbeard/SKILL.md) and [`AGENTS.md`](AGENTS.md). | **Full fail-closed guard** (secrets + literal credentials, Source DLP, `.innerHTML` sinks, unsafe shell/code, `.ai-audit/**`, `.crew.json`, sibling stores, memory wall, config censorship) |
| `paranoid` (alias: `ultra`) | Questions unjustified complexity or attack-surface growth before writing, states the boundary and load number, and cuts bloat/over-engineering aggressively. | **Identical fail-closed guard** (`EL-04` parity with `full`) |
| `off` | Stops applying the rules and returns to standby. | Off |

Default active level: `NECKBEARD_LEVEL` in the environment (which also opts out of standby), else `defaultLevel` in `~/.config/neckbeard/config.json`, else `full`. Levels are stored per session using hashed session IDs, so parallel agents in worktrees never overwrite each other's active level.

### Lifecycle Hooks

Hosts that load [`hooks/claude-hooks.json`](hooks/claude-hooks.json) (or [`hooks/cursor-hooks.json`](hooks/cursor-hooks.json) via [`hooks/cursor-adapter.js`](hooks/cursor-adapter.js)) run four zero-dependency Node.js lifecycle hooks:

| Hook | Script | What it does |
|---|---|---|
| `SessionStart` | [`hooks/session-start.js`](hooks/session-start.js) | Respects silent standby; when active, injects the session's ruleset from [`skills/neckbeard/SKILL.md`](skills/neckbeard/SKILL.md), sanitized `.neckbeard.json` context, VIBES summary, compact `$CREW_CONFIG_DIR` memory digest, and tooling state. Setting `NECKBEARD_SURFACE=1` opts into the regex attack-surface file map ([`hooks/surface.js`](hooks/surface.js), file paths only; default is off). |
| `SubagentStart` | [`hooks/subagent-start.js`](hooks/subagent-start.js) | Passes active context to NeckBeard subagents while skipping utility subagents (`Explore`, `Plan`, `research`) and sibling Crew persona subagents (`NECKBEARD_SUBAGENTS=0` disables this). |
| `UserPromptSubmit` | [`hooks/prompt.js`](hooks/prompt.js) | Routes `/neckbeard`, `/larry`, `/lari`, `$neckbeard`, `@neckbeard`, and `/crew` commands, one-shot invocations, lazy relevance hydration, and `"stop neckbeard"`. |
| `PreToolUse` | [`hooks/guard.js`](hooks/guard.js) | Fail-closed guard active identically at `full` and `paranoid` (`NECKBEARD_GUARD=0` disables). Inspects `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `apply_patch`, `patch_file`, `write_file`, `edit_file`, `create_file`, `search_replace`, and shell tools (`Bash`, `shell`, `run_command`, etc.) with `realpath` symlink resolution. Blocks: (1) ALL mutations under `.ai-audit/**`, (2) `.crew.json` writes, (3) writes to dynamically discovered sibling `.<peer>.json` stores (including `.tinfoil.json`), (4) `$CREW_CONFIG_DIR` memory poisoning & regulated compartment breaches, (5) obfuscated/sensitive writes to `.neckbeard.json` & `.rainmaker-inbox.jsonl`, (6) hardcoded secrets & literal credentials across raw/NFKC/JSON/URL/Base64 views, (7) Source DLP (real-format SSNs, Luhn-valid PANs) & non-empty `.innerHTML`/`.outerHTML` sinks, and (8) unsafe shell/code (`curl \| sh`, disabled TLS, `chmod 777`, `git --no-verify`). |

---

## VIBES Protocol Integration ([itsavibe.ai](https://www.itsavibe.ai))

NeckBeard is the **preventive engineering layer**; the **[VIBES Protocol](https://www.itsavibe.ai)** (`VIBES`, `VERIFY`, `PRISM`, `EVOLVE`, `TRACE`) is the **evidentiary provenance and forensics layer**. When a repository has a `.ai-audit/` directory (created by `ClaudeCode-VIBES`, `Codex-VIBES`, `AntigravityCLI-VIBES`, or `VibeCheck`), NeckBeard integrates with it automatically with zero configuration:

| VIBES Specification | How NeckBeard Integrates When `.ai-audit/` Is Present |
|---|---|
| **[VIBES v1.1](https://www.itsavibe.ai/vibes-agent.md) & [VERIFY v1.0](https://www.itsavibe.ai/verify-agent.md)** (Content-Addressed Provenance & DSSE Attestation) | [`hooks/guard.js`](hooks/guard.js) fails closed and blocks **all** agent file, patch, symlink, and shell mutations targeting any path under `.ai-audit/**` so SHA-256 content hashes and Ed25519 DSSE envelopes cannot be corrupted. Read-only inspection and official `vibes` / `vibecheck` / `vibetrace` CLI commands pass through normally. |
| **[PRISM v1.0](https://www.itsavibe.ai/prism-agent.md) & [TRACE v1.0](https://www.itsavibe.ai/trace-agent.md)** (Risk Scoring & Incident Forensics) | [`/neckbeard-review`](skills/neckbeard-review/SKILL.md) and [`/neckbeard-audit`](skills/neckbeard-audit/SKILL.md) prioritize changed lines and entry points with High or Critical PRISM `risk_score` (`>= 0.60` in `.ai-audit/annotations.jsonl`), flag any manual tampering with `.ai-audit/` provenance artifacts as **Must fix**, and run `vibecheck verify`, `vibecheck risk`, or `vibetrace scan` when installed on `PATH`. |
| **[EVOLVE v1.0](https://www.itsavibe.ai/evolve-agent.md)** (Decision Records & Agent Governance) | [`/neckbeard-debt`](skills/neckbeard-debt/SKILL.md) cross-checks `risk:` comments in source code against `decision` records in `.ai-audit/manifest.json` and tags unlinked deferrals with `unrecorded-decision`. |

---

## Real Usage Examples & Outputs

**1. Dry-run multi-harness sync for selected harnesses:**

```bash
node scripts/install-all.js --dry-run --harness claude,cursor
```

**2. Set a project load target, per-boundary burst envelope, and refresh the trust-boundary + architecture map:**

```text
/neckbeard load 200 rps, 50k rows, p95 < 100ms
/neckbeard load webhook-in=2000 rps burst
/neckbeard map
```

**3. Review a diff or verify mitigations from a prior audit:**

```text
/neckbeard-review --ci
/neckbeard-audit security lite src/
/neckbeard-rerun audit-findings.md
```

**4. Canonical `[NECKBEARD-DONE]` handoff with verbatim command output + exit code:**

```text
[NECKBEARD-DONE id=VAL-01 files=hooks/surface.js,test/hooks.test.js hostile_test=test/hooks.test.js drift=0 exit=0]
Command: node --test test/portable.test.js
Stdout (verbatim):
ℹ tests 9
ℹ pass 9
ℹ fail 0
Exit code: 0

Load assumed: 5,000 local sessions across 60 workspaces, p95 hook latency < 50ms.
Not checked: Windows cmd.exe shim execution on macOS host.
Risk to decide: None.
```

---

## Crew Universe Interoperability

NeckBeard (**`Ashy Larry` / `Ashy Lari`**) works standalone or as the Principal Systems, Security & Scale Engineer inside the **13-persona [Crew Universe](https://thecrewis.here)** across **9 harnesses**:
- **Governance:** `HeadHoncho` (priority `10`)
- **Build Squad (highlighted below):** `RainMaker` (`20`), `PropellerHead` (`30`), **`NeckBeard` (`40`)**, `Hipster` (`50`), `EdgeLord` (`60`)
- **Ship & Run:** `InfraSmith` (`70`), `UserChamp` (`100`), `RedLine` (`110`)
- **Growth:** `StoryTeller` (`80`), `CloutChaser` (`90`), `MeasureUp` (`120`), `DealMaker` (`130`)
- **§4.5 Dynamic Drop-In Registry & Optional Peers:** Any Nth persona descriptor installed under `$CREW_CONFIG_DIR/registry/personas/*.json` (non-core priorities clamped `>= 200`) plus optional security specialist `TinFoil` (`.tinfoil.json`) and read-only executive policy `.crew.json`.

### Build Squad Peers

| Project | Character (Masculine $\leftrightarrow$ Feminine) | Role & 3 Gates | CLI / Subagent | Single-Owner Store |
|---|---|---|---|---|
| 🎯 **`RainMaker`** | **`Value Val`** (*Valentino $\leftrightarrow$ Valentina*) | Product, Market Analysis, Scope Cutline & Value Gatekeeper (`Valuable · Cut-to-Bone · Measured`) | `/rainmaker` · `/val` · `@rainmaker` | `.rainmaker.json` + `.rainmaker-inbox.jsonl` *(shared intake)* |
| 🧢 **`PropellerHead`** | **`Decomp Danny`** (*Danny $\leftrightarrow$ Dani*) | Forward Feature/System DAG Decomposition, Pre-Mortems & Reverse IR / Post-Mortems (`Atomic · Root-Proven · Immunized`) | `/propellerhead` · `/danny` · `/decomp` · `@propellerhead` | `.propellerhead.json` |
| 🧔 **`NeckBeard`** | **`Ashy Larry`** (*Larry $\leftrightarrow$ Lari*) | Principal Systems, Security & Scale Engineer (`Safe · Fast@Load · Done`) | `/neckbeard` · `/larry` · `/lari` · `@neckbeard` | [`.neckbeard.json`](.neckbeard.json) |
| 🎨 **`Hipster`** | **`Slick Sammy`** (*Samuel $\leftrightarrow$ Samantha*) | UX/DX Craft, Visual Hierarchy, CLI Ergonomics & Live-Glass E2E Verifier (`Obvious · Polished · Live-Verified`) | `/hipster` · `/sammy` · `@hipster` | `.hipster.json` |
| 🧨 **`EdgeLord`** | **`Ruckus Ronnie`** (*Ruckus Ron $\leftrightarrow$ Ronica*) | Adversarial Red-Team, Hostile Fuzzing, Concurrency Chaos & Boundary Breaker (`Broken-or-Bulletproof · No-Happy-Path-Mocks · Logged-to-Inbox`) | `/edgelord` · `/ruckus` · `@edgelord` | `.edgelord.json` |

- **Automatic Peer Discovery, Single-Owner Guard & 3-Tier Memory:** [`hooks/ensemble.js`](hooks/ensemble.js) discovers peers across `$CREW_CONFIG_DIR/registry/personas/*.json`, the active harness plugin directory (Layer 2 scoping), and repo-local `.<id>.json` stores. [`hooks/guard.js`](hooks/guard.js) enforces read-only protection on `.crew.json`, every sibling `.<peer>.json` store (including `.tinfoil.json`), and `$CREW_CONFIG_DIR` 3-Tier Memory (`hooks/memory.js`: Tier 1 `memory/agents/neckbeard/`, Tier 2 `memory/teams/` or regulated `enclaves/<id>/team-memory/`, Tier 3 `grpo-signals.jsonl`).
- **Wire Envelopes & Intake Queue:** Emits `[NECKBEARD-GATE]`, `[NECKBEARD-DONE]`, `[NECKBEARD-REVIEW]`, `[CREW-PUSHBACK]`, and `[CREW-SYNC]` handoff envelopes and appends sanitized `< 4096B` LF-only proposals to `.rainmaker-inbox.jsonl`. Full specification: **[`docs/crew-protocol.md`](docs/crew-protocol.md)**.

---

## How it differs from Ponytail (our minimalist inspiration)

| Dimension | Ponytail (Inspiration) | NeckBeard |
|---|---|---|
| **Core philosophy** | Least new code that solves the task | Least new code that is correct, safe at the trust boundary, fast at a named load, and hides complexity from the user |
| **Pre-write framing** | Scope & callers | Scope & callers + **named trust boundary** + **named load as a number** + **hidden complexity boundary** |
| **Question ladder** | 6-rung minimalist ladder | Same 6-rung minimalist ladder (`Lean is this ladder, not a fourth gate`) |
| **Security & object auth** | `"Never cut: validation at trust boundaries..."` | Explicit `Safe` gate (`Authorize the object on the server, every time. Logged in is not allowed.`) + fail-closed `PreToolUse` secret/DLP/command/store guard |
| **Speed & scale** | Checked during review/audit | Baked into the writing rules (`Fast and scalable at the named number`: input limits, idempotent retries, no N+1, no races, no quadratic or blocking work) |
| **End-user experience** | Minimal implementation of core job | Deep modules: absorb security, retry, and validation complexity inside; safe defaults and actionable failure outcomes outside |
| **Debt ledger** | `shortcut:` comments via `/ponytail-debt` | `risk:` (and `shortcut:`) comments via `/neckbeard-debt`, flagging any `illegal-deferral` of a trust check or data-loss write |
| **Telemetry & Band** | Local CSV ledger, Claude Code band & optional webhook | 100% local JSONL telemetry store (`sessions.jsonl`), Claude Code HUD & NeckBeard Security & Engineering Command Center (`~/.config/neckbeard/telemetry/dashboard.html`) with reuse %, refactor LOC delta, guard blocks, security issues resolved, and automatic `.ai-audit/` VIBES ingestion (zero network calls) |

---

## Brand Assets & The NeckBeard Seal ([neckbeard.tech](https://neckbeard.tech))

<p align="center">
  <a href="https://neckbeard.tech"><img src="assets/badge.png" width="456" height="28" alt="NeckBeard Audited: Minimal Code · Boundary Safe · Right-Sized Scale"></a>
</p>

<p align="center">
  <a href="https://neckbeard.tech">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/seal-dark.png">
      <source media="(prefers-color-scheme: light)" srcset="assets/seal-light.png">
      <img src="assets/seal.png" width="210" height="210" alt="NeckBeard 3-Gate Verification Seal — Safe, Fast at Load, Done">
    </picture>
  </a>
</p>

> [!IMPORTANT]
> **The NeckBeard Badge Honor Code:** Please only display this badge or seal in your project's `README.md` or documentation if:
> 1. You **built the project with NeckBeard** active (`full` or `paranoid`), **OR**
> 2. You ran **`/neckbeard-audit`** on an existing project and **actually refactored or rewrote** the confirmed **Must fix** and **Should fix** findings.

**Compact README Pill Badge (Markdown):**

```markdown
[![NeckBeard Audited: Minimal Code · Boundary Safe · Right-Sized Scale](https://neckbeard.tech/assets/badge.png)](https://neckbeard.tech)
```

**Full "Built & Audited with NeckBeard" Value Seal (Markdown):**

```markdown
[![NeckBeard 3-Gate Verification Seal — Safe · Fast@Load · Done](https://neckbeard.tech/assets/seal.png)](https://neckbeard.tech)
```

**One-Click AI Agent Prompt (Audit, Fix & Add the Badge):**

```text
Run /neckbeard-audit on this repository, refactor or rewrite every confirmed Must-fix and Should-fix finding, verify all tests pass, and then add the NeckBeard Audited badge ([![NeckBeard Audited: Minimal Code · Boundary Safe · Right-Sized Scale](https://neckbeard.tech/assets/badge.png)](https://neckbeard.tech)) to README.md.
```

### Brand Assets Inventory

| Asset | Dimensions | Variant / Notes |
|---|---|---|
| `assets/logo.png` / `assets/logo-dark.png` | `677 × 845` | Light & dark mode portrait logo (`logo-dark.png` is the canonical die-cut sticker source) |
| `assets/badge.png` / `assets/badge.svg` | `912 × 56` / `456 × 28` (`viewBox="0 0 456 28"`) | Compact README pill (`badge.png` is 2× raster of `badge.svg`) |
| `assets/hero.png` | `1760 × 920` | README hero banner (rendered at `width="880"`) |
| `assets/ladder.png` | `1760 × 1060` | 6-rung minimalist question ladder diagram |
| `assets/gates.png` | `1760 × 880` | Three Gates (`Safe`, `Fast@Load`, `Done`) diagram |
| `assets/review.png` | `1760 × 940` | Concrete-proof review & audit workflow diagram |
| `assets/seal.{png,svg}` (`-dark`, `-light`) | `512 × 512` (`viewBox="0 0 512 512"`) | Canonical `512×512` serrated tax-stamp verification seal (`seal.*` = dark default; `seal-dark.*` / `seal-light.*` variants) |
| `assets/social-card.png` | `1280 × 640` | OpenGraph / repository social preview card |

`package.json` `files` and `scripts/install-all.js` distribute `assets/*.svg` only—PNGs are excluded from npm packs and synced plugin caches to keep installs lightweight.

---

## FAQ

**Why does it ask for a load as a number?**
Because *"make it scalable"* without a number produces Kafka clusters for a 20-request-per-minute internal tool, while ignoring load produces N+1 queries and check-then-write races on an endpoint that takes 500 concurrent requests. Naming the number stops both failures.

**Why aren't `risk:` comments allowed on auth or data writes?**
A `risk:` comment may defer a cache or a queue until load crosses a named trigger. Deferring an object-ownership check or a non-atomic write is not technical debt—it is a vulnerability or silent data corruption waiting for its first caller. `/neckbeard-debt` flags those as `illegal-deferral` under **Must fix now**.

**What if I ask for a 5-layer abstract factory in `paranoid` mode?**
He will adjust his glasses, ask why you want five layers for one implementation, state the trust boundary and load number, and build the 12-line version that actually fails closed.

---

## Verification, Testing & Safety Guarantees

```bash
npm test
```

- **Test Suite:** Runs `129` tests across `18` suites via `node --test test/*.test.js` with zero external dependencies on Node `>= 18`, including automated standby context-cost and tooling-hygiene guardrails ([`test/context-budget.test.js`](test/context-budget.test.js)).
- **CI Hygiene ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)):** Matrix-tested on Node 20 and Node 22 with SHA-pinned actions, `contents: read` permissions, `persist-credentials: false`, and an automated `npm pack --dry-run` allowlist check confirming PNGs, `test/`, workflows, and local state are never packaged.
- **Filesystem & Process Safety ([`lib/fs-safe.js`](lib/fs-safe.js)):** Fail-closed symlink rejection across target and ancestor paths, bounded regular-file reads, atomic no-follow writes, staged directory swaps with rollback, and Windows `PATHEXT`/`cmd.exe` argument validation.
- **Runtime Guardrails ([`hooks/guard.js`](hooks/guard.js)):** Fail-closed `PreToolUse` enforcement covering secrets, Source DLP, `.innerHTML` sinks, unsafe shell/code, immutable `.ai-audit/**`, `.crew.json`, dynamic sibling stores, and `$CREW_CONFIG_DIR` compartment walls.

---

## License & Crew Universe

AGPL-3.0-only — see [LICENSE](./LICENSE). Commercial dual-licensing for proprietary or closed-source use is available via [thecrewis.here](https://thecrewis.here). Part of the **[Crew Universe](https://thecrewis.here)** (`https://thecrewis.here`).

---

<p align="center">
  <a href="https://neckbeard.tech">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/seal-dark.png">
      <source media="(prefers-color-scheme: light)" srcset="assets/seal-light.png">
      <img src="assets/seal.png" width="210" height="210" alt="NeckBeard 3-Gate Verification Seal — Safe, Fast at Load, Done">
    </picture>
  </a>
</p>
