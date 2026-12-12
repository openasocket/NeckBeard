# NeckBeard — Engineering Specification (`SPEC.md`)

## 1. Goal & Scope

Build and maintain **`NeckBeard`** (`openasocket/NeckBeard`), a standalone, zero-dependency, 9-harness AI agent plugin framework starring **`Ashy Larry`** ↔ **`Ashy Lari`** (`Lawrence` ↔ `Lauren`), Principal Systems, Security & Scale Engineer of the Crew Universe Build Squad (`pipelinePriority: 40`).

NeckBeard enforces three non-negotiable engineering gates (**`Safe`**, **`Fast@Load`**, **`Done`**) atop a 6-rung minimalist question ladder while integrating cleanly with the Crew Universe dynamic self-describing persona protocol (§4.5), 3-Tier Memory (`$CREW_CONFIG_DIR`), VIBES `.ai-audit/` provenance, and **Crew Spark (`✦`)** automations.

---

## 2. Repository Layout

```text
NeckBeard/
├── crew-persona.json                  # §4.5 self-describing persona manifest (schemaVersion: 1, 9 harnesses, optional tooling metadata)
├── AGENTS.md                          # <= 110 line core ruleset (byte-identical to skills/neckbeard/SKILL.md body)
├── SPEC.md                            # This engineering specification
├── README.md                          # Product documentation, gates, badges, brand assets, install guide
├── INSTALL.md                         # Per-harness installation guide & env var reference
├── LICENSE                            # GNU AGPL-3.0-only license
├── package.json                       # Zero-dependency Node >= 18 package ("name": "neckbeard", strict files allowlist)
├── plugin.json                        # Antigravity CLI root manifest
├── gemini-extension.json              # Gemini CLI extension manifest
├── .neckbeard.json                    # Shared sanitized project load, trust-boundary & architecture map
├── .crew/
│   └── sparks.example.yaml            # Crew Spark (✦) starter automation recipes
├── .claude-plugin/                    # Claude Code plugin & marketplace manifests
├── .codex-plugin/                     # OpenAI Codex plugin manifest (skills only, no hooks)
├── .cursor-plugin/                    # Cursor native plugin & marketplace manifests
├── .github/
│   ├── copilot-instructions.md        # Copilot pointer to AGENTS.md
│   ├── plugin/plugin.json             # GitHub Copilot CLI plugin manifest
│   └── workflows/
│       ├── ci.yml                     # Node 20/22 matrix, npm test, npm pack --dry-run allowlist check
│       └── test.yml                   # Test workflow
├── .grok-plugin/                      # Grok CLI marketplace manifest
├── .opencode/plugins/neckbeard.mjs    # OpenCode & Kilo Code adapter
├── pi-extension/                      # Pi / Oh My Pi TUI status strip, slash commands & package.json
├── rules/
│   └── neckbeard.mdc                  # Cursor lazy rule (alwaysApply: false)
├── agents/                            # Subagent definitions (neckbeard.md, neckbeard-reviewer.md)
├── assets/                            # Brand SVGs (badge.svg, seal.svg — packaged) & PNGs (repo docs only)
├── docs/                              # crew-protocol.md, agent-portability.md & local-tooling-and-engines.md
├── engine/
│   ├── perf-bench.js                  # Local hyperfine/oha/k6 benchmarks, .neckbeard.json baselines & .local/ profiles (<= 8 KiB stdout)
│   ├── risk-diff.js                   # Deterministic /neckbeard-debt deferral scanner & /neckbeard-review boundary-diff / INV-LLM-06 gate
│   ├── sarif-osv.js                   # Zero-network TinFoil SARIF v2.1.0 bridge & offline SHA-256 OSV/RustSec + CISA KEV/EPSS checker
│   ├── foundry-bridge.js              # Crew Foundry 6-tool static allowlist bridge + local PATH fallback & --doctor probe
│   ├── gate-scan.js                   # Structural Safe / Fast@Load gate & --variant scanner (ast-grep/shellcheck or pure-Node fallback)
│   └── mcp-adapter.js                 # Optional read-only MCP templates, INV-16 validator, untrusted data fencer & safe CDP argv helper
├── lib/
│   ├── auto-update.js                 # Solo-mode daily (24h) auto-updater (defers to CrewFlashMob 8h updater when installed)
│   └── fs-safe.js                     # Fail-closed symlink rejection, bounded reads, atomic no-follow writes, Win cmd safety
├── skills/
│   ├── neckbeard/SKILL.md             # Core question ladder & 3 Gates (Safe, Fast@Load, Done)
│   ├── neckbeard-review/SKILL.md      # Diff/PR 3-gate review with concrete exploits & variant search
│   ├── neckbeard-audit/SKILL.md       # Repo audit (lite / complete / security) with E_patch vs E_rewrite math
│   ├── neckbeard-rerun/SKILL.md       # Mitigation coverage & compliance vs a prior audit (not a re-audit)
│   ├── neckbeard-debt/SKILL.md        # risk: / shortcut: ledger & load-trigger expiry checks
│   ├── neckbeard-map/SKILL.md         # Trust-boundary & inter-module architecture map builder
│   ├── neckbeard-gain/SKILL.md        # Local telemetry, VIBES scoreboard & verifiable Wins/VVUs (CrewFlashMob HQ)
│   └── neckbeard-memory/SKILL.md      # Unified $CREW_CONFIG_DIR 3-Tier Memory Inspector
├── hooks/
│   ├── claude-hooks.json              # Claude Code SessionStart, SubagentStart, UserPromptSubmit, PreToolUse
│   ├── claude-band.json               # Deprecated handoff shim (CLI bars & dashboard moved to CrewFlashMob)
│   ├── cursor-hooks.json              # Cursor v1 lifecycle hooks manifest
│   ├── cursor-adapter.js              # Cursor v1 hook payload/exit-code adapter (exit 2 deny)
│   ├── statusline.sh                  # Deprecated handoff shim (CLI status bars moved to CrewFlashMob)
│   ├── activation.js                  # Standalone silent standby, one-shot & /crew on|off coordinator
│   ├── audit-plan.js                  # Tracked-file chunking, --security focus & playbook emitter for /neckbeard-audit
│   ├── ensemble.js                    # §4.5 dynamic drop-in peer discovery, Layer 2 harness scoping, anti-hijack & leader election
│   ├── lib.js                         # Levels, hashed per-session state, $CREW_CONFIG_DIR & hook I/O
│   ├── surface.js                     # .neckbeard.json, trust/arch maps, multi-view censorship, inbox writer
│   ├── memory.js                      # Unified $CREW_CONFIG_DIR 3-Tier Memory, compartment wall & GRPO
│   ├── guard.js                       # Fail-closed PreToolUse guard (EL-04 full/paranoid parity)
│   ├── prompt.js                      # UserPromptSubmit command router (/neckbeard, /larry, /lari, /crew, memory, rerun)
│   ├── rerun-plan.js                  # Prior-audit mitigation coverage scorer (/neckbeard-rerun)
│   ├── session-start.js               # Token-budgeted SessionStart context (<= 1100t solo empty; 0B in standby)
│   ├── subagent-start.js              # Scoped SubagentStart context propagation
│   ├── tooling.js                     # Tri-state SlopTimize (st) & CrewGraph (crew-graph) runtime policy + ownership handoff
│   ├── vibes.js                       # Read-only .ai-audit/ VIBES 5-pillar reader
│   ├── wins.js                        # Zero-token symlink-safe crew.verifiable-wins.v1 Wins & VVU emitter (for CrewFlashMob HQ)
│   ├── band-import.js                 # Local telemetry summary & CrewFlashMob (`crew-flashmob dashboard`) handoff shim
│   └── band/                          # Deprecated Claude Code HUD/dashboard handoff shims (migrated to CrewFlashMob)
├── scripts/
│   ├── install-all.js                 # 9-harness installer + atomic §4.5 drop-in presence registration (syncs engine/, never auto-installs CLIs)
│   ├── install-tools.js               # Opt-in macOS/Linux/Windows safe CLI installer (13 tools across bench/lint/rust/profile/graph, <= 8 KiB JSON)
│   ├── antigravity-mode.js            # Reversible Antigravity 1x skills vs 4x agents mode & ~/.gemini/GEMINI.md rule sync
│   ├── codex-config.js                # Codex TOML config migration helper
│   └── cursor-sync.js                 # Cursor plugin, staged skill swap, agents, rules & hooks.json sync
└── test/
    ├── activation.test.js             # Standalone standby, one-shot, /crew on|off & subagent scoping tests
    ├── antigravity-mode.test.js       # Antigravity 1x skills vs 4x agents mode & GEMINI.md rule tests
    ├── audit-plan.test.js             # Audit chunking, coverage verification & --security focus tests
    ├── auto-update.test.js            # Solo 24h cadence, CrewFlashMob deferral, enclave/desktop/dirty-worktree & CLI/hook tests
    ├── context-budget.test.js         # Standby context-cost (<= 140B desc, <= 24 KiB cap, 0B hooks) & tooling-hygiene guardrails
    ├── cursor.test.js                 # Cursor manifest, hook adapter & sync hardening tests
    ├── foundry-mcp.test.js            # Crew Foundry allowlist, enclave blocks, INV-16 MCP validation, fencing & safe CDP args tests
    ├── fs-safe.test.js                # Symlink rejection, bounded reads, atomic writes & Win cmd safety tests
    ├── gate-scan.test.js              # Structural Safe / Fast@Load rules & --variant search tests
    ├── harness-targeting.test.js      # --harness filtering & SUPPORTED_HARNESSES parity tests
    ├── hooks.test.js                  # Hermetic unit & hostile-vector security tests
    ├── install-tools.test.js          # Cross-platform --check/--dry-run/--no-sudo, env scrubbing & security tests
    ├── installer-hardening.test.js    # Installer symlink rejection, TOML merge & filtered copy tests
    ├── perf-bench.test.js             # Benchmark parsing, .neckbeard.json baselines, regression gates & enclave loopback tests
    ├── portable.test.js               # Manifest parity, schema, ruleset, SVG XML, allowlist & doc hygiene tests
    ├── rerun-plan.test.js             # Prior-audit mitigation scoring & receipt tests
    ├── risk-diff.test.js              # Debt marker classification, boundary-diff & INV-LLM-06 filesOutOfScope tests
    ├── sarif-osv.test.js              # SARIF v2.1.0 bridge, SHA-256 dataset verification & offline KEV/EPSS CVE tests
    └── tooling.test.js                # SlopTimize, CrewGraph & ownership handoff tri-state policy tests
```

---

## 3. Mandatory Architectural & Security Contracts

### 3.1 Dynamic Self-Describing Persona & Drop-In Registry (§4.5)
- **`crew-persona.json`** declares `schemaVersion: 1`, `id: "neckbeard"`, `handle: "NeckBeard"`, `kind: "universal"`, `squad: "build"`, `pipelinePriority: 40`, `storeFile: ".neckbeard.json"`, `wireEnvelope: "[NECKBEARD-DONE]"`, `themePosture: "dark-only"`, `gates: ["Safe","Fast@Load","Done"]`, `memoryNamespace: "memory/agents/neckbeard"`, `enclaveAware: true`, `installerScript: "scripts/install-all.js"`, `installerTargets` (`schemaVersion: 1`, `flag: "--harness"`, `format: "csv"`, 9-harness allowlist matching `SUPPORTED_HARNESSES`), and optional `tooling` auto-discovery metadata (`engine[]`, `toolInstaller`, `datasets[]`, `foundryBuiltins[]` — validated fail-closed by `validatePersonaDescriptor` in `hooks/ensemble.js` for repo-relative forward-slash paths, bounded arrays `<= 32`, strict lowercase slugs, and prototype-pollution rejection).
- **`scripts/install-all.js`** validates `crew-persona.json`, strips `installerTargets` before writing drop-in JSON (so strict Rust `#[serde(deny_unknown_fields)]` consumers accept it cleanly), and unless `--dry-run`, atomically writes (tmp + rename via `lib/fs-safe.js`) ONLY `$CREW_CONFIG_DIR/registry/personas/neckbeard.json` and appends one `< 4096B` LF-only presence event to `$CREW_CONFIG_DIR/registry/presence.jsonl`. On `--dry-run`, logs the target path without touching disk.
- **`hooks/ensemble.js`** reads valid `*.json` descriptors from `$CREW_CONFIG_DIR/registry/personas/` merged with the built-in 13-persona fallback (`headhoncho:10 .. dealmaker:130`), scopes plugin-directory scans to the active harness via Layer 2 `detectHarness`, enforces anti-hijack invariants (rejects symlinks, files `> 32768` bytes, invalid JSON, invalid `id` `!/^[a-z][a-z0-9-]{1,47}$/`, `storeFile !== "." + id + ".json"`, and secrets/URLs/local paths; clamps any non-core/unsigned descriptor `pipelinePriority < 200` to `200`), and sorts deterministically by `(pipelinePriority ASC, id ASC)`.

### 3.2 Fail-Closed `PreToolUse` Guard (`hooks/guard.js`)
At **both `full` and `paranoid`** levels (`EL-04` parity; off at `lite`/`off` or `NECKBEARD_GUARD=0`), `hooks/guard.js` inspects extended file/patch tools (`Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `apply_patch`, `patch_file`, `write_file`, `edit_file`, `create_file`, `search_replace`) and shell tools (`Bash`, `shell`, `run_command`, `run_terminal_command`, `terminal`, `exec_command`, `shell_command`) with best-effort `realpath` symlink resolution (`resolveRealPathBestEffort`, including `ln`/`ln -s` source inspection) and enforces:
1. **Immutable VIBES `.ai-audit/**`:** Blocks ALL file, patch, symlink, and mutating shell operations targeting any path under `.ai-audit/**`. Read-only inspection and official `vibes`/`vibecheck`/`vibetrace` CLIs remain allowed.
2. **Read-Only `.crew.json`:** Blocks all file, patch, symlink, and shell mutations targeting `.crew.json`.
3. **Dynamic Sibling Store Protection:** Dynamically collects every OTHER registered persona's `storeFile` from `$CREW_CONFIG_DIR/registry/personas/*.json` merged with the 13-persona fallback plus optional security peer `.tinfoil.json`, and unconditionally blocks writes/edits/patches/shell mutations to every sibling `.<peer>.json` store (Single-Owner Store Rule).
4. **Anti-Memory-Poisoning & Compartment Wall:** Blocks untrusted markers targeting `$CREW_CONFIG_DIR` `preferences.jsonl` or `learned-skills/`, blocks regulated markings (`CUI//`, `ITAR`, `HIPAA-PHI`, `PCI-PAN`) from entering commercial `memory/`, and enforces `< 4096B` LF-only JSONL records.
5. **Multi-View Censorship on `.neckbeard.json` & `.rainmaker-inbox.jsonl`:** Inspects raw, NFKC/invisible-stripped, JSON-unicode/hex-unescaped, URL-decoded, and bounded Base64-decoded views (`ghp_...`, `AKIA...`, etc.) to block obfuscated local paths, URLs, IPs, emails, internal hostnames, and secrets, and blocks destructive shell operations on append-only `.rainmaker-inbox.jsonl`.
6. **Hardcoded Secrets, Source DLP, DOM XSS Sinks & Unsafe Operations (`EL-04` Parity):** Blocks known secret formats (raw + de-obfuscated views) and literal credential assignments (`GENERIC_SECRET`), real-format US SSNs and Luhn-valid payment card PANs (`findSourceDlpViolation`), non-empty `.innerHTML`/`.outerHTML` assignments in code files (`findDynamicInnerHtml`), and unsafe shell/code patterns (`curl|sh`, disabled TLS verification, `chmod 777`, `git --no-verify`).

### 3.3 Standalone Standby, Antigravity 1× Mode, Tooling Policy & Safe I/O
- **Standalone Silent Standby (`hooks/activation.js`):** Emits `0` bytes at `SessionStart` and on ordinary prompts with zero guard interference until explicitly activated via `/neckbeard <prompt>` (one-shot), `/neckbeard on|lite|full|paranoid`, `/crew on`, or env opt-in (`NECKBEARD_LEVEL`, `NECKBEARD_AUTO_ACTIVATE=1`, `CREW_ENABLED=1`, `CREW_EAGER_LOAD=1`, `CREW_ACTIVE_PERSONA`/`CREW_SOLO_PERSONA`).
- **Antigravity 1× Skills Mode (`scripts/antigravity-mode.js`):** Defaults to `skills` (1× quota) mode on Antigravity CLI by renaming installed `agents/` to `agents.disabled/`, stripping `"agents"` from installed `plugin.json` and `.cursor-plugin/plugin.json`, and maintaining a reversible fenced rule block in `~/.gemini/GEMINI.md` (reversible via `--antigravity-mode=agents`, `--antigravity-agents`, or `CREW_ANTIGRAVITY_MODE=agents`).
- **Tri-State Tooling Policy & Graph Ownership (`hooks/tooling.js`):** Pure `< 1 ms` filesystem/`PATH` resolution (`auto | enabled | disabled`) for SlopTimize (`st`) and standalone CrewGraph (`crew-graph`, reading `.crew/graph.json` -> `.propellerhead-graph/graph.json` -> `rustygraphify-out/graph.json` read-only legacy fallback, building solo via `--owner neckbeard --respect-owner` and yielding writes to `crew-flashmob graph refresh` when `$CREW_CONFIG_DIR/graph-owner.json` has `owner: "crew-flashmob"`), respecting env overrides, persisted `~/.config/neckbeard/config.json`, and `$CREW_CONFIG_DIR/registry.json` fail-closed.
- **Fail-Closed Filesystem & Process I/O (`lib/fs-safe.js`):** All installer, config, and state writes reject target and ancestor symlinks (`assertNotSymlinkIfExists`, `assertNoAncestorSymlinks`, `assertNoSymlinksInTree`), bound file reads (`readRegularFileBounded`, `readJsonObjectBounded`), use atomic no-follow writes (`writeAtomicNoFollow`, `appendNoFollow`), stage directory swaps with rollback (`copyTreeSafe`), and validate Windows `PATHEXT` and `cmd.exe` arguments.
- **Solo-Mode Daily Auto-Update (`lib/auto-update.js`):** When installed standalone without CrewFlashMob (or when CrewFlashMob's auto-update / persona updates are disabled), runs a `< 1 ms` non-blocking check on `SessionStart` (`hooks/session-start.js`, emitting `0` extra stdout bytes) and spawns a detached, unref'd background updater once every `24` hours (configurable `1..168h`; disableable via `CREW_AUTO_UPDATE=0`, `NECKBEARD_AUTO_UPDATE=0`, or config) inside supported CLI harnesses only (never inside Crew Desktop `CREW_APP=1`, `NODE_TEST_CONTEXT`, or `CREW_ENCLAVE=1` / `CREW_NO_NETWORK=1`). Defers cleanly (`status: "deferred_to_flashmob"`) whenever `$CREW_CONFIG_DIR/registry/personas/flashmob.json` exists and CrewFlashMob persona auto-updates remain enabled. Persists atomic `0o600` symlink-safe state in `$CREW_CONFIG_DIR/auto-update/neckbeard.json` with an exclusive `wx` lockfile (5m stale guard), queries GitHub Releases over HTTPS-only (`<= 256 KiB`, 5s timeout, strict semver), refuses to overwrite dirty local git worktrees (`update_available`), and shallow-clones standalone releases with hardened git flags (`core.hooksPath=/dev/null`, `core.fsmonitor=false`, `core.symlinks=false`, `protocol.file.allow=never`, `shell: false`) after manifest version verification.

### 3.4 Unified `$CREW_CONFIG_DIR` 3-Tier Memory (`hooks/memory.js`)
- Tier 1 (`memory/agents/neckbeard/`): bounded `preferences.jsonl` (`<= 24`), `insights.jsonl` (`<= 40`), `learned-skills/<slug>.md` (`<= 20`), `dead-ends.jsonl` (`<= 32`).
- Tier 2 (`memory/teams/<team-slug>/` or regulated `enclaves/<enclave-id>/team-memory/`): `canon-truth.json`, `causal-graph.jsonl`.
- Tier 3 (`memory/grpo-signals.jsonl` or regulated `enclaves/<enclave-id>/grpo-signals.jsonl`): passive outcome scoring & Deviation-Driven top-K injection (`<= 1,500–2,500` tok; compact SessionStart digest `<= 800` tok; `0` tok when empty).
- Regulated compartments (`cmmc`, `finsec`, `hipaa`) stay strictly under `$CREW_CONFIG_DIR/enclaves/<enclave-id>/`.
- Inspector CLI & `/neckbeard-memory` skill expose `inspect`, `pin`, `unpin`, `edit`, `forget`, and `reset`.

### 3.5 Token Budget, Execution Discipline & Interop Envelopes
- `AGENTS.md` `<= 110` lines; solo empty `hooks/session-start.js` stdout `<= 1,100` tokens when active (`0` bytes in standby); all 8 skills declare `disable-model-invocation: true`.
- Supports `[NECKBEARD-GATE]`, `[NECKBEARD-DONE]`, `[NECKBEARD-REVIEW]`, `[CREW-PUSHBACK]`, and `[CREW-SYNC]` wire envelopes and `.crew/sparks.yaml` (`crew spark`) with optional `.maestro/cue.yaml` read-fallback note.
- **Verbatim Output Proof (`Pasted, Not Summarized`):** `[NECKBEARD-DONE]` and the `Done` gate require raw verbatim worktree command stdout and exit code; prose summaries alone fail.
- **Worktree Autopilot & Bounded Cross-Family Review (`INV-LLM-06`, `INV-LLM-07`):** Unattended Autopilot runs strictly inside isolated worktrees with dedicated `CREW_PORT_BASE`, `CREW_DB_PATH`, and `CREW_TMP_DIR` allocations while respecting `[PROPELLERHEAD-SPEC]` `filesOutOfScope` fences. Recommend cross-model-family `neckbeard-reviewer` / `EdgeLord` review whenever `>= 2` model families exist and halt builder↔reviewer loops at max 3 rounds for escalation.
- **CrewFlashMob Turn-Budget Alignment (`maxTurns: 500`):** Every subagent definition in `agents/*.md` (`neckbeard.md`, `neckbeard-reviewer.md`) sets `maxTurns: 500` (matching CrewFlashMob v0.8.8 `hardMax = 500`, `>= 500` for primary/worker agents and `>= 350` for read-only auditors/verifiers/reviewers) and skills/agent briefs carry zero soft tool-call caps so static frontmatter never truncates CrewFlashMob's `recommendedMaxTurns`.
- **Git Commits & Releases Policy:** Every git commit requires a clear subject line, a concise bulleted body (changes + verification; never bare 1-line commits), and one single-line `Crew:` trailer (`Crew: NeckBeard <https://thecrewis.here/neckbeard>`, `(<short-skill>)`, or `plan.gitTrailer`; skipped only if `CREW_GIT_TRAILERS=0` or `"gitTrailers": false`). Every tag / GitHub Release requires explicit written Markdown `--notes` / `--notes-file` (`## What's Changed`, highlights, commits, verification, and `**Full Changelog**` compare link); never rely on bare `gh release create --generate-notes`.

### 3.6 On-Demand Local Engines, Offline Datasets & Standby Context-Cost Guardrails
- **Six Deterministic Engines (`engine/*.js`):** `perf-bench.js` (`hyperfine`/`oha`/`k6`, sanitized `.neckbeard.json` `benchmarks` baselines, `.local/` raw profiles, loopback default + enclave refusal), `risk-diff.js` (`--debt` classifier + `--boundary-diff` & `INV-LLM-06` `filesOutOfScope` gate), `sarif-osv.js` (zero-network TinFoil SARIF v2.1.0 bridge + offline SHA-256-verified `$CREW_CONFIG_DIR/datasets/{osv-rustsec,cisa-kev-epss}` checker), `foundry-bridge.js` (6-tool static allowlist `ast-grep`/`sg`, `hyperfine`, `oha`, `shellcheck`, `gitleaks`, `semgrep` + direct `PATH` fallback), `gate-scan.js` (structural `Safe`/`Fast@Load` & `--variant` scanner with pure-Node fallback), and `mcp-adapter.js` (4 read-only templates, `INV-16` env-var-only auth, `<untrusted_external_human_data>` fencer, enclave hard-block, and safe headless Chrome/CDP argv builder with `--use-mock-keychain` and `--password-store=basic`).
- **Opt-In Local CLI Installer (`scripts/install-tools.js`):** Explicit user-run installer (`--check`, `--list`, `--dry-run`, `--category`, `--tools`, `--platform`, `--no-sudo`, `--json`) for 13 optional tools across macOS/Linux/Windows (including `graph: crew-graph` from `openasocket/crew-graph`, which defers cleanly to `crew-flashmob` when `$CREW_CONFIG_DIR/graph-owner.json` claims ownership). Never invoked automatically by hooks, `scripts/install-all.js`, or engines.
- **Standby Context-Cost & Execution Hygiene (`test/context-budget.test.js`):** Every `skills/*/SKILL.md` keeps a single-line `description <= 140` UTF-8 bytes, `disable-model-invocation: true`, and sibling `agents/openai.yaml` (`policy.allow_implicit_invocation: false`); every file in `skills/`, `agents/`, `rules/`, and `AGENTS.md` stays `<= 24 KiB` with zero embedded `> 4 KiB` dataset blobs; standby hooks emit `0` bytes; every engine and `scripts/install-tools.js` caps stdout at `<= 8 KiB` compact JSON, uses `shell: false`, scrubbed child env, zero `curl | sh`/`wget | sh`, and zero hardcoded local paths. Full reference: [`docs/local-tooling-and-engines.md`](docs/local-tooling-and-engines.md).

---

## 4. Verification & Acceptance Criteria

1. `npm test` runs `node --test test/*.test.js` (`129` tests across `18` suites) with zero external dependencies and 100% pass rate on Node `>= 18`.
2. `.github/workflows/ci.yml` passes on Node 20 and Node 22 with SHA-pinned actions and an automated `npm pack --dry-run` allowlist check confirming `engine/` is packaged while PNGs, `test/`, workflows, and local state are excluded.
3. `node scripts/install-all.js --dry-run` and `node scripts/install-tools.js --dry-run --category all --json` exit `0` without writing to disk.
4. Hermetic tests prove `crew-persona.json` 9-harness & `"tooling"` auto-discovery parity, atomic registration + `--dry-run`, 14th synthetic persona discovery & sibling-store blocking (including `.tinfoil.json`), anti-hijack priority clamping & `.crew.json` rejection, standalone silent standby + one-shot activation, standby context-cost & tooling-hygiene invariants (`test/context-budget.test.js`), all 6 local engines (`engine/*.js`), Antigravity 1×/4× mode switching, Cursor v1 hook enforcement, `lib/fs-safe.js` symlink rejection, EL-04 guard parity + hostile guard vectors (`aiM`, `aiU`, `sib`, `uEs`, `b64`, DLP, `.innerHTML`, `apply_patch`), 3-Tier Memory compartment isolation & anti-poisoning, and solo empty `session-start.js` stdout `<= 1,100` tokens.
5. Zero local paths or secrets in any tracked file.
