# Install

<p align="left">
  <a href="https://neckbeard.tech"><img src="assets/badge.png" width="456" height="28" alt="NeckBeard Audited: Minimal Code · Boundary Safe · Right-Sized Scale"></a>
</p>

Pick your agent below. Not listed? Most agents read [`AGENTS.md`](AGENTS.md): copy it into your project root, or point your agent at [`skills/neckbeard/SKILL.md`](skills/neckbeard/SKILL.md). For the full host-to-manifest matrix, see [Agent Portability](docs/agent-portability.md).

The Claude Code and Cursor plugins run lightweight Node.js lifecycle hooks (`node >= 18`, zero dependencies), so `node` should be on your non-interactive shell `PATH`.

## One-Command Cross-Platform Multi-Harness Installer & Updater (Windows, macOS, Linux)

To automatically detect every compatible AI coding agent installed on your system (`Claude Code`, `Codex`, `GitHub Copilot CLI`, `Cursor`, `Grok CLI`, `Antigravity CLI`, `Gemini CLI`, `Pi / Oh My Pi`, `OpenCode / Kilo Code`), update their plugin caches to the current NeckBeard release using atomic filtered copies (zero symlinks; fail-closed symlink rejection), register NeckBeard in the **Crew Registry** (`$CREW_CONFIG_DIR/registry/personas/neckbeard.json` and `$CREW_CONFIG_DIR/registry/presence.jsonl`), persist tooling config to `~/.config/neckbeard/config.json`, disable legacy `ponytail@ponytail` collisions, and defer dashboards, graphs & CLI status/config bars to **`CrewFlashMob`** (`crew-flashmob dashboard`, standalone without Crew Desktop):

```bash
node scripts/install-all.js
# aliases: npm run sync | npm run install:all | neckbeard-sync
```

Standalone skill sync behavior:
- The installer does **not** create an unrequested standalone `~/.claude/skills` mirror.
- **Cursor** syncs skills into `~/.cursor/skills/<skill>` using safe stage-and-swap pruning of stale files (alongside `~/.cursor/plugins/neckbeard`, `~/.cursor/agents/`, `~/.cursor/rules/neckbeard.mdc`, and `~/.cursor/hooks.json`).
- All other harnesses install via their native plugin cache / marketplace / extension directories (`copilot` and `pi`/`omp` delegate to their CLIs on `PATH`; other harnesses use atomic filtered copies that exclude PNGs, workflows, and test files).

Flags:
- `node scripts/install-all.js --harness <id[,id...]>` / `--harnesses <id[,id...]>` — Target only selected harness(es) (`claude`, `codex`, `copilot`, `cursor`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`; repeatable and comma-separated).
- `node scripts/install-all.js --pull` / `--no-pull` — `--pull` is opt-in: by default the installer skips `git pull` unless `--pull` is passed, and only fast-forwards on `main` when `origin` is configured and the working tree is clean (`--no-pull` explicitly disables pulling).
- `node scripts/install-all.js --antigravity-mode=<skills|agents>` — Configure Antigravity CLI `skills` (1x quota, default) vs `agents` (4x custom agents) mode (falls back to `CREW_ANTIGRAVITY_MODE` or `skills`).
- `node scripts/install-all.js --antigravity-skills` — Shorthand for `--antigravity-mode=skills` (1x quota mode).
- `node scripts/install-all.js --antigravity-agents` — Shorthand for `--antigravity-mode=agents` (restore 4x native custom plugin agents).
- `node scripts/install-all.js --dry-run` — Inspect which agent harnesses are detected on your system without making changes.
- `node scripts/install-all.js --keep-ponytail` — Keep `ponytail@ponytail` enabled alongside NeckBeard if both are installed.
- `node scripts/install-all.js --sloptimize[=auto|enabled|disabled]` / `--no-sloptimize` — Configure SlopTimize (`st`) token savings (defaults to `CREW_SLOPTIMIZE_MODE` or `auto`, persisted to `~/.config/neckbeard/config.json`).
- `node scripts/install-all.js --graph-nav[=auto|enabled|disabled]` / `--no-graph-nav` — Configure CrewGraph (`crew-graph`) graph navigation (defaults to `CREW_GRAPH_NAVIGATION_MODE` or `auto`, persisted to `~/.config/neckbeard/config.json`).
- `node scripts/install-all.js --json` — Emit machine-readable JSON output.
- `node scripts/install-all.js -h` / `--help` — Show CLI usage and flag reference.

## Claude Code

From the command line:

```bash
claude plugin marketplace add openasocket/NeckBeard
claude plugin install neckbeard@neckbeard
```

Or inside an interactive Claude Code session, as two separate prompts:

```text
/plugin marketplace add openasocket/NeckBeard
```
```text
/plugin install neckbeard@neckbeard
```

Claude Code loads [`.claude-plugin/plugin.json`](.claude-plugin/plugin.json) and [`hooks/claude-hooks.json`](hooks/claude-hooks.json), which activates:
- **Standalone Silent Standby Default (`hooks/activation.js`):** By default, NeckBeard injects **0 bytes** at `SessionStart` and on ordinary prompts and does not interfere with tool calls until you run `/neckbeard <prompt>` (one-shot), `/neckbeard on` (or `lite`/`full`/`paranoid`/`ultra`), `/crew on` (lazy relevance-gated Crew mode), or opt in via environment variables (`NECKBEARD_LEVEL`, `NECKBEARD_AUTO_ACTIVATE=1`, `CREW_ENABLED=1`, `CREW_EAGER_LOAD=1`, `CREW_ACTIVE_PERSONA=neckbeard`).
- **`SessionStart` & `SubagentStart`:** when active, injects the session's ruleset from [`skills/neckbeard/SKILL.md`](skills/neckbeard/SKILL.md), the persisted project load default and concise internal/external trust-boundary + architecture map from `.neckbeard.json` (plus the regex surface map when `NECKBEARD_SURFACE=1`), the `.ai-audit/` VIBES summary (when present), a compact `$CREW_CONFIG_DIR` memory digest, and tooling status. `SubagentStart` skips utility subagents (`Explore`, `Plan`, `research`) and sibling Crew persona subagents.
- **`UserPromptSubmit`:** handles `/neckbeard`, `/larry`, `/lari`, `$neckbeard`, `@neckbeard`, and `/crew` commands: one-shot tasks (`/neckbeard <prompt>` or `/neckbeard <level> <prompt>`), session toggles and levels (`on|off|status|lite|full|paranoid|ultra`, plus `"stop neckbeard"`), global and per-boundary load defaults (`load [val|sink=val]`), map refreshes (`map [--uncapped]`), Git sharing toggles (`share [on|off]`), Crew peer status (`crew`), 3-Tier Memory management (`memory [inspect|pin|unpin|edit|forget|reset ...]`), prior-audit mitigation checks (`rerun [args]`), CrewFlashMob handoff notice (`band`), and whole-Crew toggles (`/crew on|off|status`).
- **Fail-Closed `PreToolUse` Guard (`hooks/guard.js`):** enforced identically across **`full` and `paranoid`** (`EL-04` parity; off at `lite`/`off` or `NECKBEARD_GUARD=0`). Covers `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `apply_patch`, `patch_file`, `write_file`, `edit_file`, `create_file`, `search_replace`, and shell tools (`Bash`, `shell`, `run_command`, etc.) with `realpath` symlink resolution. Blocks: hardcoded secrets & literal credentials across raw/NFKC/JSON/URL/Base64 views; Source DLP (real-format SSNs, Luhn-valid payment card PANs); non-empty `.innerHTML`/`.outerHTML` DOM XSS sinks; unsafe shell/code (`curl … | sh`, disabled TLS verification, `chmod 777`, `git --no-verify`); **all** agent mutations under `.ai-audit/**`; mutations to read-only `.crew.json` and dynamically discovered sibling `.<peer>.json` stores (including optional `.tinfoil.json`); `$CREW_CONFIG_DIR` memory poisoning & regulated compartment breaches; and obfuscated/unsanitized writes to `.neckbeard.json` or `.rainmaker-inbox.jsonl`. Every guard block also emits a zero-token verifiable `crew.verifiable-wins.v1` record into `$CREW_CONFIG_DIR/telemetry/wins.jsonl` (default `~/.config/crew/telemetry/wins.jsonl`).
- **Dashboards, Graphs & CLI Status/Config Bars (Migrated to `CrewFlashMob`):** Only users who install **`CrewFlashMob` (`crew-flashmob`)** get the standalone HTML dashboard, graphs, metrics, and unified Claude / Codex / Antigravity CLI status & config bars (`crew-flashmob dashboard`) — works **100% standalone with zero dependency on NeckBeard or Crew Desktop**. NeckBeard never rebuilds `~/.config/neckbeard/telemetry/dashboard.html` or installs competing bars; it automatically feeds zero-token SHA-256-proof-backed Wins & VVUs into `~/.config/crew/telemetry/wins.jsonl` via [`hooks/wins.js`](hooks/wins.js). Legacy `hooks/claude-band.json`, `hooks/band/register.tsx`, `hooks/band/dashboard.ts`, `hooks/band-import.js`, and `hooks/statusline.sh` remain only as non-crashing handoff shims.

## Project Config (`.neckbeard.json`) & Git Sharing

By default, when NeckBeard saves your project's load parameters or trust-boundary map, **sharing is enabled (`"shared": true`)** and stored in `.neckbeard.json` at the repository root:
- **What sharing means:** `.neckbeard.json` is designed to be committed to Git so teammates, subagents, git worktrees, and CI workflows share the same load target and concise internal/external trust-boundary map. It is automatically censored so only numeric load targets and repo-relative file paths with closed sink tags (`http-in`, `cli-in`, `webhook-in`, `http-out`, `ci`, `auth`, `sql`, `fs`, `proc`, `serde`, `crypto`, `env`, `ai`) can ever be stored.
- **How to disable sharing (`/neckbeard share off`):** Moves the configuration to `~/.config/neckbeard/projects/<repo>-<hash>.json` (or `$XDG_CONFIG_HOME/neckbeard/projects/<repo>-<hash>.json`), removes `.neckbeard.json` from the repository (and runs `git rm --cached`), and adds `.neckbeard.json` to `.git/info/exclude` so it is never committed.
- **How to re-enable sharing (`/neckbeard share on`):** Writes the sanitized `.neckbeard.json` back to the repository root and removes it from `.git/info/exclude`.

## Codex

```bash
codex plugin marketplace add openasocket/NeckBeard
codex plugin add neckbeard@neckbeard
```

Codex loads [`.codex-plugin/plugin.json`](.codex-plugin/plugin.json) and registers every skill under `skills/` (`"skills": "./skills/"`, without Claude lifecycle hooks). For always-on workspace rules, keep [`AGENTS.md`](AGENTS.md) in your project root. `scripts/install-all.js` also runs `scripts/codex-config.js` to migrate/merge `[marketplaces.neckbeard]` and `[plugins."neckbeard@neckbeard"]` in `$CODEX_HOME/config.toml` (default `~/.codex/config.toml`).

## GitHub Copilot CLI

```bash
copilot plugin marketplace add openasocket/NeckBeard
copilot plugin install neckbeard@neckbeard
```

Copilot CLI loads [`.github/plugin/plugin.json`](.github/plugin/plugin.json) (which registers every skill in `skills/` without hooks) and reads [`AGENTS.md`](AGENTS.md) / [`.github/copilot-instructions.md`](.github/copilot-instructions.md). `scripts/install-all.js` syncs Copilot via the `copilot` CLI on `PATH`.

## Antigravity CLI & Antigravity IDE

```bash
agy plugin install https://github.com/openasocket/NeckBeard
```

- **Antigravity CLI:** reads the root [`plugin.json`](plugin.json) and loads every skill under `skills/` without hooks. By default, `scripts/install-all.js` installs Antigravity into `~/.gemini/config/plugins/neckbeard` in **`skills` (1x quota) mode**, which renames installed `agents/` to `agents.disabled/`, strips `"agents"` from the installed `plugin.json` and `.cursor-plugin/plugin.json`, and writes a reversible fenced 1x rule block in `~/.gemini/GEMINI.md` so custom plugin agents do not incur the 4x Antigravity multiplier. Pass `--antigravity-mode=agents` / `--antigravity-agents` (or set `CREW_ANTIGRAVITY_MODE=agents`) to switch to **`agents` (4x) mode** and restore native custom plugin agents.
- **Antigravity IDE & GitHub Copilot Editor:** automatically read [`AGENTS.md`](AGENTS.md) (and [`.github/copilot-instructions.md`](.github/copilot-instructions.md)) from the open project root.

## Grok CLI / Grok Build

```bash
grok plugin install openasocket/NeckBeard --trust
```

Plugins in Grok are disabled by default after installation. Enable `neckbeard` interactively via `/plugins` → **Plugins** → press `Space` on `neckbeard`, or enable it in `~/.grok/config.toml`:

```toml
[plugins]
enabled = ["neckbeard"]
```

Start a new session (or reload plugins) and verify with `grok inspect`. Grok loads [`.grok-plugin/marketplace.json`](.grok-plugin/marketplace.json) (`"source": "./"`), registering `/neckbeard`, `/neckbeard-review`, `/neckbeard-audit`, `/neckbeard-rerun`, `/neckbeard-debt`, `/neckbeard-gain`, `/neckbeard-map`, and `/neckbeard-memory`. For always-on workspace rules without explicit skill invocation, copy [`AGENTS.md`](AGENTS.md) into your project root.

## Pi (`pi`) & Oh My Pi (`omp`)

Pi and Oh My Pi read the `"pi"` entry in [`package.json`](package.json) ([`pi-extension/index.js`](pi-extension/index.js)), which renders a live TUI status bar (`● 🧔 neckbeard: FULL` when busy / `○ 🧔 neckbeard: FULL` when idle; appends `🛡️ N blocked` only when guard blocks > 0 and `⚠ +N boundary` on drift), injects the active ruleset + `.neckbeard.json` load/boundary map + `.ai-audit/` VIBES summary on every turn, and registers `/neckbeard`, `/neckbeard-review`, `/neckbeard-audit`, `/neckbeard-rerun`, `/neckbeard-debt`, `/neckbeard-gain`, `/neckbeard-map`, and `/neckbeard-memory`. Note: `scripts/install-all.js` requires the `pi` or `omp` binary on `PATH` to run `pi install`.

## OpenCode & Kilo Code

`scripts/install-all.js` automatically copies [`.opencode/plugins/neckbeard.mjs`](.opencode/plugins/neckbeard.mjs) to `~/.config/opencode/plugins/neckbeard.mjs` when `opencode`, `kilo`, or `~/.config/opencode` is detected. You can also reference `.opencode/plugins/neckbeard.mjs` directly in your `opencode.json` or `kilo.jsonc` `plugins` array to inject the active ruleset, load target, and trust-boundary map every turn and register every skill under `skills/`.

## Gemini CLI

```bash
gemini extensions install https://github.com/openasocket/NeckBeard
```

Loads [`gemini-extension.json`](gemini-extension.json) (synced by `scripts/install-all.js` to `~/.gemini/extensions/neckbeard`), which sets `contextFileName` to [`AGENTS.md`](AGENTS.md) and discovers `skills/` without auto-loading Claude/Codex hooks (`hooks/hooks.json` is intentionally absent).

## Cursor

```bash
node scripts/install-all.js --harness cursor
```

Loads [`.cursor-plugin/plugin.json`](.cursor-plugin/plugin.json) and [`.cursor-plugin/marketplace.json`](.cursor-plugin/marketplace.json), installs the lazy rule [`rules/neckbeard.mdc`](rules/neckbeard.mdc) (`alwaysApply: false`), syncs `skills/` into `~/.cursor/skills/<skill>` (with safe stage-and-swap pruning of stale files) and `agents/` into `~/.cursor/agents/`, and merges [`hooks/cursor-hooks.json`](hooks/cursor-hooks.json) into `~/.cursor/hooks.json` via [`hooks/cursor-adapter.js`](hooks/cursor-adapter.js) (`sessionStart`, `subagentStart`, `beforeSubmitPrompt`, `preToolUse` with fail-closed exit code `2`).

## Any Other Host (Windsurf, Kiro, Cline, Zed, Amp, Droid)

Copy `AGENTS.md` into the root of a project whose host does not load this plugin. Windsurf and Kiro do not read `AGENTS.md` unless their own rules file includes it (for example, reference `@AGENTS.md` from `.windsurf/rules/` or `.kiro/steering/`).

## Optional Local CLI Tools, Engines & Offline Datasets

`scripts/install-all.js` syncs `engine/` to every supported harness but **never** auto-installs third-party CLI binaries. To inspect or install optional local tools (`bench`: `hyperfine`, `oha`, `k6`; `lint`: `ast-grep`, `shellcheck`, `biome`, `ruff`; `rust`: `cargo-mutants`, `cargo-audit`, `cargo-deny`; `profile`: `samply`, `inferno`; `graph`: `crew-graph`, which automatically yields to `crew-flashmob` when `$CREW_CONFIG_DIR/graph-owner.json` claims ownership), run [`scripts/install-tools.js`](scripts/install-tools.js) explicitly:

```bash
# Check installed vs. missing tools without mutating anything (alias: npm run check:tools)
node scripts/install-tools.js --check --json

# Preview exact cross-platform install commands without executing them
node scripts/install-tools.js --dry-run --category all --json

# Install selected categories interactively (use --no-sudo on Linux to skip root managers)
node scripts/install-tools.js --category bench,lint
node scripts/install-tools.js --category lint,rust --no-sudo

# Check Crew Foundry allowlist & offline dataset readiness (alias: npm run tools:doctor)
node engine/foundry-bridge.js --doctor --json
```

For offline/enclave CVE & exploit-priority checks (`node engine/sarif-osv.js --cve . --json`), populate SHA-256-verified datasets under `$CREW_CONFIG_DIR/datasets/` while online:

```bash
crew datasets sync --dataset osv-rustsec
crew datasets sync --dataset cisa-kev-epss
```

Full reference for all 6 engines (`perf-bench.js`, `risk-diff.js`, `sarif-osv.js`, `foundry-bridge.js`, `gate-scan.js`, `mcp-adapter.js`), `crew-persona.json` `"tooling"` metadata, and standby context-cost budgets: **[Local Tooling, Deterministic Engines & Offline Datasets](docs/local-tooling-and-engines.md)**.

## Configuration & Environment Variables

No configuration file is required. Optional environment variables and user config:

| Setting | Default | What it does |
|---|---|---|
| `NECKBEARD_LEVEL` | unset (standby; `full` when active) | Sets the session level (`lite`, `full`, `paranoid` / `ultra`, `off`). Setting a non-`off` value also **opts out of standalone silent standby**. Overrides `~/.config/neckbeard/config.json`. |
| `~/.config/neckbeard/config.json` | `{"defaultLevel":"full"}` | Persistent default level (when active and `NECKBEARD_LEVEL` is unset) and persisted `tooling` settings (`sloptimize`, `graphNavigation`). |
| `NECKBEARD_AUTO_ACTIVATE` | unset (`0`) | Set to `1` / `true` / `yes` / `on` to opt out of standalone silent standby immediately using the default level. |
| `NECKBEARD_STATE_DIR` | `$TMPDIR/neckbeard-<uid>` | Overrides the directory storing hashed per-session level files, `.neckbeard-active`, and `guard-stats.json`. |
| `NECKBEARD_SURFACE=1` | `0` (off) | Opts into the regex attack-surface file map on `SessionStart`. |
| `NECKBEARD_SURFACE_CHARS` | `1500` | Character budget for the optional `hooks/surface.js` regex attack-surface map. |
| `NECKBEARD_MAP_CHARS` | `1200` | Character budget for `formatProjectContext` (load target, trust-boundary map, architecture map, drift, and Crew peers summary). |
| `NECKBEARD_MAP_MAX_AGE_HOURS` | `24` | Hours before `ensureFreshBoundaryMap` refreshes a persisted `.neckbeard.json` boundary/architecture map. |
| `NECKBEARD_UNCAPPED` | unset (`0`) | Set to `1` / `true` / `yes` to lift the `20,000`-file scan cap in `hooks/surface.js`, `hooks/audit-plan.js`, and `engine/risk-diff.js`. |
| `CREW_WINS_DISABLE` | unset (`0`) | Set to `1` to suppress automatic `crew.verifiable-wins.v1` emission to `$CREW_CONFIG_DIR/telemetry/wins.jsonl` from hooks and local engines. |
| `NECKBEARD_SUBAGENTS=0` | `1` (on) | Disables injecting context into subagents on `SubagentStart`. |
| `NECKBEARD_GUARD=0` | `1` (on) | Disables the `PreToolUse` fail-closed guard. |
| `CREW_ENABLED=1` | unset (`0`) | Enables lazy relevance-gated Crew Universe mode immediately on `SessionStart`. |
| `CREW_EAGER_LOAD=1` | unset (`0`) | Loads all active Crew personas upfront at `SessionStart` instead of lazy on-demand hydration. |
| `CREW_ACTIVE_PERSONA` / `CREW_SOLO_PERSONA` | unset | Activates only the named persona (`neckbeard`); `CREW_SOLO_PERSONA=neckbeard` also disables multi-peer ensemble detection. |
| `CREW_SESSION_STATE_DIR` | `$CREW_CONFIG_DIR/session-state` or `$TMPDIR/crew-sessions-<uid>` | Overrides the directory storing shared Crew session activation state (`hooks/activation.js`). |
| `CREW_HARNESS` | auto-detected | Explicitly scopes Layer 2 harness detection in `hooks/ensemble.js` (`claude`, `codex`, `copilot`, `cursor`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`, `crew`). |
| `CREW_CONFIG_DIR` | `~/.config/crew` | Overrides the Crew Registry, 3-Tier Memory, and offline dataset root (`registry/personas/neckbeard.json`, `registry/presence.jsonl`, `memory/`, `enclaves/`, `datasets/osv-rustsec/`, `datasets/cisa-kev-epss/`). |
| `CREW_ENCLAVE` | unset (`0`) | Set to `1` to enforce enclave mode across local engines: blocks non-loopback benchmark URLs (`engine/perf-bench.js`, `engine/foundry-bridge.js`), remote `semgrep` configs, and all external MCP connectors (`engine/mcp-adapter.js`). |
| `CREW_ANTIGRAVITY_MODE` | `skills` | Antigravity CLI plugin mode (`skills` for 1x quota mode disabling installed `agents/`, or `agents` for 4x custom plugin agents). |
| `CREW_SLOPTIMIZE_MODE` | `auto` | Tri-state SlopTimize (`st`) policy (`auto`, `enabled`, `disabled`); inherited by `scripts/install-all.js` and standalone hooks. |
| `CREW_SLOPTIMIZE_PROMPT` | unset | Optional absolute path to a `.md` SlopTimize prompt guide for lazy-loading when `st` is active. |
| `ST_DISABLED=1` | unset | Forces clean SlopTimize opt-out (ordinary shell commands, zero `st` prefixing). |
| `CREW_GRAPH_NAVIGATION_MODE` | `auto` | Tri-state CrewGraph (`crew-graph`, with read-only legacy fallback) graph-navigation policy (`auto`, `enabled`, `disabled`); inherited by `scripts/install-all.js` and standalone hooks. |
| `CREW_GRAPH_NAVIGATION_PROMPT` | unset | Optional absolute path to a `.md` graph-navigation prompt guide for lazy-loading when active. |
| `CREW_GIT_TRAILERS=0` | enabled | Agent-ruleset convention in `AGENTS.md` / `skills/neckbeard/SKILL.md` (not read by Node hooks); disables appending the `Crew: NeckBeard ...` trailer on git commits created with NeckBeard. |
| `CLAUDE_CONFIG_DIR` | `~/.claude` | Overrides the Claude Code config/plugins root synced by `scripts/install-all.js` and scanned by `hooks/ensemble.js`. |
| `CODEX_HOME` | `~/.codex` | Overrides the Codex config/plugins root (`config.toml`, `plugins/cache/`). |
| `COPILOT_HOME` | `~/.copilot` | Overrides the GitHub Copilot CLI config root scanned by `hooks/ensemble.js`. |
| `CURSOR_CONFIG_DIR` | `~/.cursor` | Overrides the Cursor config directory synced by `scripts/install-all.js` (`plugins/`, `skills/`, `agents/`, `rules/`, `hooks.json`). |
| `XDG_CONFIG_HOME` | `~/.config` | Overrides the XDG config base directory for `neckbeard/config.json`, `neckbeard/projects/`, `neckbeard/telemetry/`, and `opencode/plugins/` (ensemble peer discovery; `scripts/install-all.js` writes `~/.config/opencode/plugins/`). |
