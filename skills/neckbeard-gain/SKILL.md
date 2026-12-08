---
name: neckbeard-gain
description: "Local NeckBeard telemetry, VIBES scoreboard, and verifiable Wins/VVUs for CrewFlashMob via /neckbeard-gain."
argument-hint: "[--open]"
disable-model-invocation: true
---

# Neckbeard Gain

Show the project's local telemetry, VIBES provenance, guard blocks, and zero-token verifiable Wins & VVUs (`crew.verifiable-wins.v1`) consumed by **CrewFlashMob's Crew HQ** dashboard. One-shot report; edits no project source files.

> **CrewFlashMob Handoff:** Dashboards, graphs, metrics, and unified Claude / Codex / Antigravity CLI status & config bars now live exclusively in **`CrewFlashMob` (`crew-flashmob`)**, which works **100% standalone with zero dependency on NeckBeard or Crew Desktop**. Install `crew-flashmob` and run `crew-flashmob dashboard` to open Crew HQ. NeckBeard focuses on engineering rigor, trust boundaries, VIBES, and `PreToolUse` enforcement while emitting zero-token proof-backed Wins & VVUs into `~/.config/crew/telemetry/wins.jsonl`.

## Data Sources (100% Local, Proof-Backed)

1. **Verifiable Wins & VVUs (`$CREW_CONFIG_DIR/telemetry/wins.jsonl`, default `~/.config/crew/telemetry/wins.jsonl`, or repo-local `.crew/wins.jsonl`):** Read `crew.verifiable-wins.v1` records emitted by `hooks/wins.js` (`guard_block`, `boundary_drift`, `security_finding`, `perf_scalability`). Every non-zero VVU requires `verified: true` and a valid 64-hex `proof.contentSha256` digest; `verified: false` is always `0` VVU.
2. **VIBES Protocol (`.ai-audit/manifest.json` & `.ai-audit/annotations.jsonl`):** When `.ai-audit/` is present in the repository, read it for session timelines, file line-range deltas (`created` / `modified` / `deleted`), PRISM `risk_score` distributions, EVOLVE `decision` counts, and TRACE incident/IoC resolution counts.
3. **Project Load & Trust-Boundary Store (`.neckbeard.json` or `~/.config/neckbeard/projects/`):** Read the project's default load target, sharing status (`shared: true` in Git vs. `shared: false` local), and internal/external trust-boundary counts.
4. **Local Guard Counters (`$NECKBEARD_STATE_DIR/guard-stats.json`, default `${TMPDIR:-/tmp}/neckbeard-<uid>/guard-stats.json`):** Read recorded `PreToolUse` guard blocks.

## Execution

- Run `node <neckbeard-root>/hooks/band-import.js --summary` in the target repository root (where `<neckbeard-root>` is the NeckBeard repository or installed plugin directory) to print the local NeckBeard telemetry, VIBES, guard-block, and verifiable Wins/VVU summary.
- To inspect raw verifiable wins JSON directly, run `node <neckbeard-root>/hooks/wins.js --summary --json`.
- To open the visual Crew HQ dashboard & graphs, install `crew-flashmob` and run `crew-flashmob dashboard` (or `node <neckbeard-root>/hooks/band-import.js --open`, which delegates to `crew-flashmob dashboard` when installed).

Present the summary clearly with:
- **Load Target & Sharing Mode** (`.neckbeard.json` shared vs. local)
- **Trust-Boundary Map Summary** (`external` ingress/egress/supply and `internal` auth/data/exec/ai counts)
- **Verifiable Wins & VVUs (`crew.verifiable-wins.v1`)** (verified win count, total VVU, category breakdown, and `$CREW_CONFIG_DIR/telemetry/wins.jsonl` ledger path)
- **Security & VIBES Health** (`PreToolUse` blocks, security/TRACE findings identified vs. resolved, PRISM max risk score, VIBES LOC delta)
- **CrewFlashMob Dashboard Command** (`crew-flashmob dashboard`)

## On-Demand Performance Baselines (Optional)

- Record or compare `p50`/`p95`/`p99` latency and RSS baselines in `.neckbeard.json` via `node <neckbeard-root>/engine/perf-bench.js --tool <hyperfine|oha|k6> --target <slug> --record` / `--compare` (raw profiles stay in `.local/neckbeard-bench/`).
