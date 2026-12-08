# Agent Portability

<p align="left">
  <a href="https://neckbeard.tech"><img src="../assets/badge.png" width="456" height="28" alt="NeckBeard Audited: Minimal Code · Boundary Safe · Right-Sized Scale"></a>
</p>

NeckBeard is a host-portable principal-engineer skillset. The writing rules and gates live in one place—[`skills/neckbeard/SKILL.md`](../skills/neckbeard/SKILL.md) and [`AGENTS.md`](../AGENTS.md)—and host-specific manifests are thin pointers that never fork or restate those gates.

## Host Matrix

| Host | Manifest / Files | Behavior |
|---|---|---|
| **Claude Code** | [`.claude-plugin/plugin.json`](../.claude-plugin/plugin.json), [`.claude-plugin/marketplace.json`](../.claude-plugin/marketplace.json), [`hooks/claude-hooks.json`](../hooks/claude-hooks.json), `skills/` | Loads every skill under `skills/` and all four lifecycle hooks (`SessionStart`, `SubagentStart`, `UserPromptSubmit`, and the fail-closed `PreToolUse` guard). Standalone HTML dashboards, graphs, metrics, and CLI status/config bars live in **`CrewFlashMob`** (`crew-flashmob dashboard`, no Crew Desktop required); NeckBeard feeds zero-token verifiable `crew.verifiable-wins.v1` records into `$CREW_CONFIG_DIR/telemetry/wins.jsonl`. |
| **Codex** | [`.codex-plugin/plugin.json`](../.codex-plugin/plugin.json), `skills/` | Loads every skill under `skills/` (`"skills": "./skills/"`) without Claude lifecycle hooks; reads [`AGENTS.md`](../AGENTS.md) for always-on workspace rules. |
| **GitHub Copilot CLI** | [`.github/plugin/plugin.json`](../.github/plugin/plugin.json), [`AGENTS.md`](../AGENTS.md), [`.github/copilot-instructions.md`](../.github/copilot-instructions.md), `skills/` | Loads every skill under `skills/` without hooks and reads [`AGENTS.md`](../AGENTS.md) / [`.github/copilot-instructions.md`](../.github/copilot-instructions.md) for always-on coding rules. |
| **GitHub Copilot Editor & Antigravity IDE** | [`AGENTS.md`](../AGENTS.md), [`.github/copilot-instructions.md`](../.github/copilot-instructions.md) | Read [`AGENTS.md`](../AGENTS.md) from the open repository root as always-on workspace instructions. |
| **Antigravity CLI** | [`plugin.json`](../plugin.json), `skills/` | Loads every skill under `skills/` without hooks. Default `skills` (1× quota) mode renames installed `agents/` → `agents.disabled/`, strips `"agents"` from installed `plugin.json` and `.cursor-plugin/plugin.json`, and writes a reversible fenced 1× rule block in `~/.gemini/GEMINI.md`; switch to 4× custom plugin agents via `--antigravity-mode=agents`, `--antigravity-agents`, or `CREW_ANTIGRAVITY_MODE=agents`. |
| **Grok Build** | [`.grok-plugin/marketplace.json`](../.grok-plugin/marketplace.json), `skills/` | Loads every skill under `skills/` from `./` without hooks. |
| **Pi (`pi`) & Oh My Pi (`omp`)** | [`package.json`](../package.json) (`"pi"`), [`pi-extension/index.js`](../pi-extension/index.js), `skills/` | Renders a live TUI status bar (`ctx.ui.setStatus`), injects the active ruleset + `.neckbeard.json` load/boundary map + VIBES summary on `before_agent_start`, and registers `/neckbeard*` commands. |
| **OpenCode & Kilo Code** | [`.opencode/plugins/neckbeard.mjs`](../.opencode/plugins/neckbeard.mjs), `skills/` | Server plugin (V1 & V2) injecting the ruleset, `.neckbeard.json` load/boundary map, and VIBES summary on every turn (`context` and `compaction`) and registering every skill under `skills/`. |
| **Gemini CLI** | [`gemini-extension.json`](../gemini-extension.json), [`AGENTS.md`](../AGENTS.md), `skills/` | Loads [`AGENTS.md`](../AGENTS.md) via `contextFileName` and discovers `skills/`. Because `hooks/hooks.json` does not exist, Gemini CLI never collides with Claude hook event names. |
| **Cursor** | [`.cursor-plugin/plugin.json`](../.cursor-plugin/plugin.json), [`.cursor-plugin/marketplace.json`](../.cursor-plugin/marketplace.json), [`rules/neckbeard.mdc`](../rules/neckbeard.mdc), [`hooks/cursor-hooks.json`](../hooks/cursor-hooks.json), [`hooks/cursor-adapter.js`](../hooks/cursor-adapter.js), `skills/`, `agents/` | Native Cursor plugin: lazy `.mdc` rule (`alwaysApply: false`), skill & subagent discovery, and Cursor v1 lifecycle hooks (`sessionStart`, `subagentStart`, `beforeSubmitPrompt`, `preToolUse` with fail-closed exit code `2` guard blocking). Keeps `hooks/hooks.json` strictly absent so Claude/Copilot/Gemini never collide. |
| **Windsurf, Kiro** | [`AGENTS.md`](../AGENTS.md) | Do not read `AGENTS.md` unless their own rules file (`.windsurf/rules/`, `.kiro/steering/`) includes it. |
| **Any other agent** | [`AGENTS.md`](../AGENTS.md) | Copy `AGENTS.md` into the root of the project. |

## Cross-Platform Multi-Harness Auto-Discovery & Sync (`scripts/install-all.js`)

Running `node scripts/install-all.js` (or `npm run sync` / `npm run install:all` / `neckbeard-sync`) on Windows, macOS, or Linux detects all 9 harnesses from the matrix above (or a subset selected via `--harness <id[,id...]>`):
- **CLI-managed harnesses (`copilot`, `pi`/`omp`):** Require the `copilot` or `pi`/`omp` binary on `PATH` and invoke their native plugin/extension install commands with `spawnSync` argument arrays (`shell: false`).
- **Filtered direct-copy harnesses (`claude`, `codex`, `grok`, `antigravity`, `gemini`, `opencode`, `cursor`):** Sync local plugin caches (`~/.claude/plugins`, `~/.codex/plugins`, `~/.grok/installed-plugins`, `~/.gemini/config/plugins`, `~/.gemini/extensions`, `~/.config/opencode/plugins/neckbeard.mjs`, `~/.cursor/{plugins,skills,agents,rules,hooks.json}`) using atomic filtered copies via [`lib/fs-safe.js`](../lib/fs-safe.js) (**zero symlinks created**, fail-closed symlink rejection across targets and ancestors, PNGs/workflows/tests excluded), plus optional CLI updates when the harness binary is on `PATH`.
- **Config, Crew Registry & Telemetry:** Runs Codex TOML migration ([`scripts/codex-config.js`](../scripts/codex-config.js)), disables legacy `ponytail@ponytail` collisions (unless `--keep-ponytail`), atomically registers `$CREW_CONFIG_DIR/registry/personas/neckbeard.json` and appends `$CREW_CONFIG_DIR/registry/presence.jsonl`, persists tooling policy (`sloptimize`, `graphNavigation`) to `~/.config/neckbeard/config.json`, and hands off dashboards, graphs, metrics, and CLI status/config bars to **`CrewFlashMob`** (`crew-flashmob dashboard`, standalone without Crew Desktop).

## Adapter Invariants (Enforced by `npm test`)

1. **Single source of truth:** The body of [`skills/neckbeard/SKILL.md`](../skills/neckbeard/SKILL.md) after YAML frontmatter and [`AGENTS.md`](../AGENTS.md) are byte-for-byte identical.
2. **Standby-safe skills:** All 8 skills under `skills/*/SKILL.md` declare `disable-model-invocation: true` so harnesses never eagerly invoke them without user intent.
3. **No auto-discovered Claude hook collisions:** `hooks/hooks.json` must never exist; only `.claude-plugin/plugin.json` references [`hooks/claude-hooks.json`](../hooks/claude-hooks.json), and only `.cursor-plugin/plugin.json` references [`hooks/cursor-hooks.json`](../hooks/cursor-hooks.json).
4. **9-harness `crew-persona.json` parity:** `crew-persona.json` `installerTargets.harnesses` matches `SUPPORTED_HARNESSES` in `scripts/install-all.js` and `skills` matches the actual `skills/*/SKILL.md` directories.
5. **Strict `package.json` `files` allowlist:** Verified by `npm test` and `.github/workflows/ci.yml` (`npm pack --dry-run`) to ship `assets/*.svg` only and exclude `*.png`, `test/`, `.github/workflows/`, `.neckbeard.json`, and local workspace state.
6. **Report skills reference the gates instead of copying them:** [`skills/neckbeard-review/SKILL.md`](../skills/neckbeard-review/SKILL.md), [`skills/neckbeard-audit/SKILL.md`](../skills/neckbeard-audit/SKILL.md), [`skills/neckbeard-rerun/SKILL.md`](../skills/neckbeard-rerun/SKILL.md), and [`skills/neckbeard-debt/SKILL.md`](../skills/neckbeard-debt/SKILL.md) point at [`skills/neckbeard/SKILL.md`](../skills/neckbeard/SKILL.md).
