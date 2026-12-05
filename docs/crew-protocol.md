# The Crew Universe Architecture, Message Protocol & Memory Model

This document defines the inter-agent protocol, single-owner state storage, shared intake queue, message wire envelopes, and unified `$CREW_CONFIG_DIR` 3-Tier Memory architecture for the **13-Persona [Crew Universe](https://thecrewis.here)** across **9 harnesses** (`claude`, `codex`, `copilot`, `cursor`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`), plus the **§4.5 Dynamic Drop-In Registry** for Nth domain specialists and optional security specialist **`TinFoil`** (`.tinfoil.json`):

- **Governance:** `HeadHoncho` (`pipelinePriority: 10`, `.headhoncho.json`) — Executive governance, charter, escalation & read-only `.crew.json` policy
- **Build Squad (5 core engineering peers):**
  1. 🎯 **`RainMaker`** (`20`) — **Value Val** (*Valentino $\leftrightarrow$ Valentina*) — Product Management, Market Analysis, Scope Cutline & Value Gatekeeper (`.rainmaker.json` + `.rainmaker-inbox.jsonl`)
  2. 🧢 **`PropellerHead`** (`30`) — **Decomp Danny** (*Danny $\leftrightarrow$ Dani*) — Forward Systems/Feature Decomposition, Pre-Mortems & Reverse IR / Post-Mortem Forensics (`.propellerhead.json`)
  3. 🧔 **`NeckBeard`** (`40`) — **Ashy Larry** (*Larry $\leftrightarrow$ Lari*) — Principal Systems, Security & Scale Engineer (`Safe · Fast@Load · Done`, `.neckbeard.json`)
  4. 🎨 **`Hipster`** (`50`) — **Slick Sammy** (*Samuel $\leftrightarrow$ Samantha*) — Human Experience (UX/DX), Design Taste, Visual Polish & Live-Glass E2E Verifier (`.hipster.json`)
  5. 🧨 **`EdgeLord`** (`60`) — **Ruckus Ronnie** (*Ruckus Ron $\leftrightarrow$ Ronica*) — Adversarial Red-Team, Hostile Fuzzing, Concurrency Chaos & Boundary-Escape Breaker (`.edgelord.json`)
- **Ship & Run:** `InfraSmith` (`70`), `UserChamp` (`100`), `RedLine` (`110`)
- **Growth:** `StoryTeller` (`80`), `CloutChaser` (`90`), `MeasureUp` (`120`), `DealMaker` (`130`)
- **§4.5 Dynamic Drop-In Personas & Optional Peers:** Any validated `*.json` descriptor in `$CREW_CONFIG_DIR/registry/personas/` (non-core/unsigned `pipelinePriority` clamped `>= 200`), plus optional security peer `TinFoil` (`.tinfoil.json`, read-only to NeckBeard).

---

## 1. Design Principles: Loose Coupling, Single-Owner State & PM Gatekeeping

- **Independent Installation:** Each Crew persona is a standalone 9-harness plugin repository (`openasocket/NeckBeard`, etc.). Any single plugin works on its own with zero errors if peer plugins are not installed, and starts in standalone silent standby (`0` bytes injected) until activated.
- **Automatic Peer Discovery & Context Budget:** [`hooks/ensemble.js`](../hooks/ensemble.js) discovers active peers across `$CREW_CONFIG_DIR/registry/personas/*.json`, the active harness plugin directory (Layer 2 `detectHarness` scoping), and repo-local `.<id>.json` stores, merging with the built-in 13-persona priority map (`headhoncho:10 .. dealmaker:130`, anti-hijack clamping non-core peers `>= 200`). When active, [`formatProjectContext`](../hooks/surface.js) emits the load target, trust-boundary map, architecture map, drift alert, and sanitized `Crew Peers [active]` summary inside a single combined budget of `MAP_BUDGET` (`1200` chars default, configurable via `NECKBEARD_MAP_CHARS`).
- **Single-Owner State Rule (Zero Write Races):**
  - Each persona is the **sole writer** to its own repo-local JSON store (`.<id>.json`). `.crew.json` is strictly read-only to agents.
  - [`hooks/guard.js`](../hooks/guard.js) dynamically gathers every OTHER registered + built-in persona's `storeFile` (plus optional `.tinfoil.json`) and blocks all file, patch, symlink, and shell mutations targeting sibling stores or `.crew.json`.
  - When running in parallel (e.g., **Claude Agent Teams** or multi-worktree swarms), no two personas ever mutate the same JSON file.
- **Shared Lock-Free PM Intake Queue (`.rainmaker-inbox.jsonl`):**
  - Any persona or child subagent can **append** `< 4096B` LF-only sanitized JSON objects (audit findings, sibling bug variants, UX friction, red-team exploits) to `.rainmaker-inbox.jsonl`.
  - **Only `RainMaker` (Value Val)** drains, triages, prioritizes, or rejects items from `.rainmaker-inbox.jsonl` into `.rainmaker.json`. Destructive shell operations (`rm`, `truncate`, `sed -i`, etc.) on `.rainmaker-inbox.jsonl` are blocked by `hooks/guard.js`.
- **Universal Censorship Guard (`PreToolUse`):**
  - Every Crew JSON store and `.rainmaker-inbox.jsonl` is strictly censored across raw, NFKC, JSON-escaped, URL-decoded, and Base64 views against secrets, URLs (`http://`, `https://`), internal hostnames, IPv4/IPv6 addresses, emails, and absolute local filesystem paths.

---

## 2. Unified `$CREW_CONFIG_DIR` 3-Tier Memory vs. Operational & Telemetry Stores

Crew personas separate **long-lived cross-session memory** (`$CREW_CONFIG_DIR`, default `~/.config/crew`) from repo-local operational state, cryptographic provenance, and local telemetry:

### 2.0 Unified `$CREW_CONFIG_DIR` 3-Tier Memory (`hooks/memory.js`)
- **Tier 1 (Agent-Local, bounded buckets under `$CREW_CONFIG_DIR/memory/agents/<id>/`):**
  - `preferences.jsonl` (`<= 24`), `insights.jsonl` (`<= 40`), `learned-skills/<slug>.md` (`<= 20`), `dead-ends.jsonl` (`<= 32`).
- **Tier 2 (Team / Enclave Shared):**
  - Commercial: `$CREW_CONFIG_DIR/memory/teams/<team-slug>/{canon-truth.json, causal-graph.jsonl}`
  - Regulated enclaves (`cmmc`, `finsec`, `hipaa`): `$CREW_CONFIG_DIR/enclaves/<enclave-id>/team-memory/{canon-truth.json, causal-graph.jsonl}`
- **Tier 3 (GRPO Outcome Signals & Deviation-Driven Top-K Injection):**
  - Commercial: `$CREW_CONFIG_DIR/memory/grpo-signals.jsonl`
  - Regulated enclaves: `$CREW_CONFIG_DIR/enclaves/<enclave-id>/grpo-signals.jsonl`
- **Hard Compliance Compartment Wall & Budget:** `hooks/memory.js` and `hooks/guard.js` block untrusted payloads from entering `preferences.jsonl` or `learned-skills/`, block regulated markings (`CUI//`, `ITAR`, `HIPAA-PHI`, `PCI-PAN`) from commercial `memory/`, enforce `< 4096B` LF-only JSONL lines, and cap the `SessionStart` compact digest at `<= 800` tokens (`0` tokens when empty; top-K injection `<= 1,500–2,500` tokens).

### Companion Workspace & Telemetry Stores (Distinct from 3-Tier Memory)
1. **Repo-Local Operational State (`.<id>.json`)** — Committed to Git by default (`shared: true`; `/<persona> share off` moves it to `~/.config/<persona>/projects/<repo>-<hash>.json` and excludes via `.git/info/exclude`).
2. **Cryptographic Turn & Incident Provenance (`.ai-audit/` VIBES Protocol)** — Shared content-addressed audit trail (`manifest.json` EVOLVE decisions, `annotations.jsonl` PRISM risk scores, `incidents/<ID>/incident.json` TRACE forensics); strictly read-only to agents under `hooks/guard.js`.
3. **Cross-Workspace Local Telemetry (`~/.config/<persona>/telemetry/`)** — `sessions.jsonl`, `workspaces-meta.json`, and `dashboard.html` (100% local, zero network calls).

### 2.1 `.rainmaker.json` (Sole Owner: `RainMaker` / Value Val)
```json
{
  "shared": true,
  "persona": "valentino",
  "northStar": "1-command multi-harness engineering & security governance with measurable token ROI",
  "activeOutcome": "Ship 2-realm security vs architecture topology switcher with click-to-expand guidance",
  "targetSegment": "Principal engineers, security leads, and AI-native dev teams",
  "cutline": [
    "No cloud SaaS login or external telemetry upload",
    "No custom PDF report builder before v0.4"
  ],
  "budgetCapUsd": 25.0,
  "approvedBacklog": [
    {
      "id": "VAL-01",
      "title": "Add architecture data-flow quantification to .neckbeard.json",
      "userImpact": 9,
      "urgency": 8,
      "ePatchHours": 0.5,
      "valueScore": 144.0,
      "assignedTo": ["propellerhead", "neckbeard", "hipster", "edgelord"],
      "acceptanceProof": "Unit tests + live dashboard.html vm.Script verification",
      "status": "delivered"
    }
  ],
  "valueLearnings": [
    "Cutting external charting libraries kept dashboard.html 100% offline and zero-dependency"
  ]
}
```

### 2.2 `.rainmaker-inbox.jsonl` (Append: Any Crew Agent/Subagent · Drain/Gatekeep: `RainMaker` Only)
Each line is an atomic `< 4096B` LF-only JSON object appended by a peer persona:
```json
{"id":"nb-m3k9a1","timestampIso":"2026-11-22T22:50:00Z","from":"neckbeard","persona":"Ashy Larry","kind":"audit-finding","boundary":"hooks/band-import.js->proc","ePatch":"15m (12 LOC)","summary":"Enforce argument array in background watcher spawn","status":"pending"}
{"id":"ph-a8f2c0","timestampIso":"2026-11-22T22:51:00Z","from":"propellerhead","persona":"Decomp Danny","kind":"variant-cluster","boundary":"hooks/band/dashboard.ts->serde","ePatch":"10m (6 LOC)","summary":"2 sibling template-literal newline escape variants found across dashboard generators","status":"pending"}
{"id":"hp-u4d1e9","timestampIso":"2026-11-22T22:52:00Z","from":"hipster","persona":"Slick Sammy","kind":"ux-friction","boundary":"hooks/band-import.js->cli-in","ePatch":"20m (18 LOC)","summary":"Session Forensics table truncates prompts without hover/click drawer","status":"approved"}
{"id":"el-r9x7b2","timestampIso":"2026-11-22T22:53:00Z","from":"edgelord","persona":"Ruckus Ron","kind":"redteam-breach","boundary":"hooks/surface.js->fs","ePatch":"10m (4 LOC)","summary":"sanitizeArchitecture allowed self-loop flow hooks->hooks and .env module prefix","status":"resolved"}
```

### 2.3 `.propellerhead.json` (Sole Owner: `PropellerHead` / Decomp Danny & Dani)
Stores **both** Forward Decomposition DAGs (`dagSlices`) and Reverse IR / Post-Mortem causal chains & permanent learned invariants (`invariants`, `causalChains`, `premortems`):
```json
{
  "shared": true,
  "persona": "danny",
  "activeInvariant": "Template literals emitting inline <script> blocks must double-escape newlines (\\\\n) and pass vm.Script compilation",
  "activeSlice": "VAL-01: surface.js buildArchitectureMap -> band-import.js workspaces-meta -> test/hooks.test.js",
  "dagSlices": [
    {
      "sliceId": "SLICE-1",
      "parentTaskId": "VAL-01",
      "owner": "neckbeard",
      "module": "hooks",
      "files": ["hooks/surface.js"],
      "dependsOn": [],
      "contract": "Export buildArchitectureMap(root) and sanitizeArchitecture(raw)"
    },
    {
      "sliceId": "SLICE-2",
      "parentTaskId": "VAL-01",
      "owner": "neckbeard",
      "module": "hooks/band",
      "files": ["hooks/band-import.js", "hooks/band/dashboard.ts"],
      "dependsOn": ["SLICE-1"],
      "contract": "Persist ws.architecture in workspaces-meta.json and render inter-module flows"
    }
  ],
  "premortems": [
    {
      "id": "PRE-01",
      "boundary": "hooks/surface.js->fs",
      "hazard": "MAP_BUDGET truncation slicing off Arch Map line when Trust Map is long",
      "mitigation": "Raise MAP_BUDGET to 1200 chars and assert Arch Map presence in unit test"
    }
  ],
  "causalChains": [
    {
      "id": "IR-01",
      "symptom": "dashboard.html rendered blank metrics in browser",
      "trigger": "Added multi-line hover title tooltip to Session Forensics rows",
      "rootMechanism": "Single-escaped \\n inside JS template literal emitted raw newline inside single-quoted JS string in <script>",
      "symptomTrapRejected": "Do not wrap render() in try/catch to hide syntax errors",
      "variantsFound": ["hooks/band-import.js", "hooks/band/dashboard.ts"],
      "invariantId": "INV-01"
    }
  ],
  "invariants": [
    {
      "id": "INV-01",
      "module": "hooks/band",
      "rule": "Every generated dashboard HTML <script> block must compile cleanly via new vm.Script()",
      "testFile": "test/hooks.test.js"
    }
  ]
}
```

### 2.4 `.neckbeard.json` (Sole Owner: `NeckBeard` / Ashy Larry & Lari)
Stores `shared`, `load`, `boundaryLoad`, `boundaries` (`external` & `internal`), and `architecture` (`fileCount`, `moduleCount`, `boundaryFileCount`, `bridgeCount`, `flowCount`, `modules`, `flows`).

### 2.5 `.hipster.json` (Sole Owner: `Hipster` / Slick Sammy)
Stores UX/DX taste invariants, 5-second comprehension flows, accessibility/contrast gates, and live-glass E2E verification proofs:
```json
{
  "shared": true,
  "persona": "sammy",
  "activeFlow": "Session Forensics row hover preview + 1-click inline prompt drawer + 2-realm topology pills",
  "glassStatus": "verified-live-dom",
  "designInvariants": [
    "Every KPI card benchmarks the selected workspace against All Workspaces",
    "Every truncated table cell expands inline on click with ▸/▾ affordance",
    "Zero configuration flags required on first install (node scripts/install-all.js)"
  ],
  "frictionRemoved": [
    "Removed confusing 'Target load: unset' from Velocity KPI card in favor of Agent Hours vs Wall-Clock Hours"
  ],
  "liveProofs": [
    {
      "flow": "dashboard.html inline script compilation & 4562-session payload render",
      "surface": "browser-dom + vm.Script",
      "status": "passed"
    }
  ]
}
```

### 2.6 `.edgelord.json` (Sole Owner: `EdgeLord` / Ruckus Ron & Ronica)
Stores red-team attack vectors fired, hostile payloads, concurrency stress tests, and surviving breaches vs. verified blocks:
```json
{
  "shared": true,
  "persona": "ron",
  "vectorsFired": 18,
  "openBreaches": 0,
  "blockedByShield": 18,
  "campaigns": [
    {
      "id": "RT-01",
      "targetBoundary": "hooks/surface.js->fs",
      "vector": "Inject .env:gateway(1f,0b) and self-loop hooks->hooks into sanitizeArchitecture",
      "outcome": "blocked",
      "reproducer": "node --test test/hooks.test.js"
    },
    {
      "id": "RT-02",
      "targetBoundary": "hooks/guard.js->fs",
      "vector": "Attempt path-traversal sed -i against .ai-audit/iocs.d/../manifest.json",
      "outcome": "blocked",
      "reproducer": "node --test test/hooks.test.js"
    }
  ]
}
```

---

## 3. Inter-Agent Wire Message Format (Claude Agent Teams, Swarms & Subagents)

When Crew personas communicate via **Claude Agent Teams** (`SendMessage` / shared message board), **Antigravity/Codex subagents** (`invoke_subagent` / `send_message`), or **Maestro playbooks**, every message uses a deterministic **Header Tag** + **Body** + **Character Mandatory Footer** so peer agents can parse handoffs with zero ambiguity:

### 3.1 `RainMaker` (Value Val) $\rightarrow$ Crew Assignment Envelope
```text
[RAINMAKER-TASK id=VAL-01 priority=P0 budget=$2.00 assign=propellerhead,neckbeard,hipster,edgelord]
Outcome: Quantify module architecture and inter-module data flows in .neckbeard.json and dashboard.html.
Cutline (Do NOT Build): Do not add external AST parser dependencies or network calls; use zero-dep regex over tracked files.
Acceptance Proof: Unit test in test/hooks.test.js + regenerated dashboard.html passing vm.Script check.

Value targeted: Instant module topology & data-flow visibility at SessionStart and in the Command Center.
Scope cut: External AST dependencies, third-party graph libraries.
Acceptance proof: npm test 21/21 passing + VALID_JS_OK on dashboard.html.
```

### 3.2 `PropellerHead` (Decomp Danny/Dani) $\rightarrow$ Forward Decomp / Reverse IR Envelope
```text
[PROPELLERHEAD-SPEC id=VAL-01 mode=forward|ir slices=2 invariant=INV-01]
Slice 1 (hooks/surface.js): Add ALLOWED_ARCH_ROLES, buildArchitectureMap, sanitizeArchitecture, and Arch Map context line.
Slice 2 (hooks/band-import.js, hooks/band/dashboard.ts): Persist ws.architecture in workspaces-meta.json and display flows.
Pre-Mortem Hazard: MAP_BUDGET=680 will truncate the new Arch Map line; raise MAP_BUDGET to 1200.

Causal chain / DAG: SLICE-1 (surface.js) -> SLICE-2 (band-import.js & dashboard.ts) -> SLICE-3 (test/hooks.test.js).
Symptom traps rejected: Do not compute flows only in browser JS; persist sanitized flows in .neckbeard.json so SessionStart sees them too.
Invariant required: sanitizeArchitecture must reject .env paths, unknown roles, and self-loop flows (mod->mod).
```

### 3.3 `NeckBeard` (Ashy Larry/Lari) $\rightarrow$ Gate, Implementation, Review & Escalation Envelopes
`[NECKBEARD-DONE]` and the `Done` gate require **raw verbatim test/command stdout and exit code** from the thread's isolated worktree (prose summaries alone fail). Unattended Autopilot executes strictly inside isolated worktrees with dedicated `CREW_PORT_BASE`, `CREW_DB_PATH`, and `CREW_TMP_DIR` allocations while obeying `[PROPELLERHEAD-SPEC]` `filesOutOfScope` fences (`INV-LLM-06`). Prefer cross-model-family `neckbeard-reviewer` / `EdgeLord` review whenever `>= 2` model families are available, and halt builder↔reviewer loops at max 3 rounds for `[CREW-PUSHBACK]` escalation (`INV-LLM-07`).

**Pre-write gate framing (`[NECKBEARD-GATE]`):**
```text
[NECKBEARD-GATE id=VAL-01 boundary=hooks/surface.js->fs load="5000 local sessions, p95 < 50ms" rung=2-reuse]
Reusing listFiles and readHead in hooks/surface.js; rejecting symlinks fail-closed via lib/fs-safe.js.
```

**Completed implementation handoff (`[NECKBEARD-DONE]`):**
```text
[NECKBEARD-DONE id=VAL-01 files=hooks/surface.js,hooks/band-import.js,hooks/band/dashboard.ts,test/hooks.test.js hostile_test=test/hooks.test.js drift=0 exit=0]
Implemented buildArchitectureMap and sanitizeArchitecture using existing listFiles and readHead helpers; added hostile-input test for .env and self-loop flows.
Command: node --test test/hooks.test.js
Stdout (verbatim):
✔ surface map lists file paths by category, never code
ℹ pass 27 | fail 0 (exit 0)

Load assumed: 5,000 local sessions across 60 workspaces, p95 hook latency < 50ms.
Not checked: Python/Go relative package import resolution.
Risk to decide: None.
```

**Independent 3-Gate review verdict (`[NECKBEARD-REVIEW]`):**
```text
[NECKBEARD-REVIEW id=VAL-01 verdict=PASS|BLOCK must_fix=0 should_fix=0 variants_checked=2 round=1]
Verified Safe, Fast@Load, and Done gates against diff and sibling call sites; hostile-input test reproduced and passed (exit 0).
```

**Cross-persona escalation & state sync (`[CREW-PUSHBACK]` & `[CREW-SYNC]`):**
```text
[CREW-PUSHBACK id=VAL-01 from=neckbeard to=headhoncho gate=Safe round=3]
Builder-reviewer loop reached max 3 rounds on unvalidated symlink escape at hooks/surface.js->fs; escalating for executive decision (Safe gate non-overridable).

[CREW-SYNC id=VAL-01 from=neckbeard store=.neckbeard.json peers=propellerhead,hipster,edgelord]
Updated boundaries and architecture in .neckbeard.json; 0 unreviewed boundary drift.
```

### 3.4 `Hipster` (Slick Sammy) $\rightarrow$ UX/DX & Live-Glass Verification Envelope
```text
[HIPSTER-VERIFIED id=VAL-01 surface=dashboard.html+cli status=PASS]
Verified 2-realm topology switcher pills display live file counts, inter-module flow summary renders cleanly in #topo-summary, and inline script compiles with zero syntax errors.

User flow verified: 1-click toggle between 🛡️ Security Trust Boundaries and 🏗️ System Architecture & Flow + row click drawer.
Friction removed: Surfaced directed inter-module flows directly in the topology subtitle without extra clicks.
Glass/CLI proof: vm.Script compilation + 4,562-session payload verified on ~/.config/neckbeard/telemetry/dashboard.html.
```

### 3.5 `EdgeLord` (Ruckus Ron/Ronica) $\rightarrow$ Adversarial Red-Team & Chaos Envelope
```text
[EDGELORD-REPORT id=VAL-01 vectors=4 breaches=0 status=BULLETPROOF]
Fired hostile module names (.env:gateway(1f,0b)), invalid role enums (bad:unknownrole(1f,0b)), self-loop flows (hooks->hooks), and raw newlines in tooltip strings against surface.js and dashboard.ts. All 4 vectors blocked or sanitized.

Vectors fired: 4 (.env module injection, invalid role enum, self-loop flow, unescaped script newline).
Breaches / survivors: 0 surviving breaches (all caught by sanitizeArchitecture and vm.Script gate).
Reproducer command: node --test test/hooks.test.js
```

---

## 4. Git Commits, `Crew:` Trailers & Explicit Release Notes

Every Crew persona/agent governing git commits or releases enforces two fleet-wide rules:

1. **Structured Commit Notes + Single-Line `Crew:` Trailer:**
   - Every git commit MUST have a clear subject line and a concise bulleted body describing what changed and how it was verified (never bare 1-line commits without context).
   - End every commit with **one** single-line `Crew:` trailer: `Crew: NeckBeard <https://thecrewis.here/neckbeard>`, `Crew: NeckBeard (<short-skill>) <https://thecrewis.here/neckbeard>` (strip repeated `neckbeard-` prefix; omit root skill; combine multiple personas on one line linking `https://thecrewis.here`), or `plan.gitTrailer` during a FlashMob run.
   - Skip the trailer ONLY when explicitly opted out via `CREW_GIT_TRAILERS=0` or `"gitTrailers": false` in `.crew.json` / `$CREW_CONFIG_DIR/registry.json`.
2. **Explicit Written Markdown Release Notes (Never Bare `--generate-notes`):**
   - Every tag / GitHub Release MUST pass explicit written Markdown release notes (`gh release create vX.Y.Z --title "vX.Y.Z" --notes "..."` or `--notes-file`) containing `## What's Changed`, highlights, commits included, verification results, and a `**Full Changelog**` compare link.
   - NEVER rely on bare `gh release create --generate-notes` alone (GitHub omits direct-to-main commits and produces empty 1-line changelog links).
