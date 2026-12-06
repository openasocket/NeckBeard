---
name: neckbeard-gain
description: "Local NeckBeard telemetry and VIBES scoreboard for tokens, cost, reuse %, refactor deltas, and guard blocks via /neckbeard-gain."
argument-hint: "[--open]"
disable-model-invocation: true
---

# Neckbeard Gain

Show the project's local telemetry and security scoreboard. One-shot report; edits no project source files.

## Data Sources (100% Local, VIBES-First)

1. **VIBES Protocol (`.ai-audit/manifest.json` & `.ai-audit/annotations.jsonl`):** When `.ai-audit/` is present in the repository, default to reading it first for session timelines, file line-range deltas (`created` / `modified` / `deleted`), PRISM `risk_score` distributions, EVOLVE `decision` counts, and TRACE incident/IoC resolution counts.
2. **Project Load & Trust-Boundary Store (`.neckbeard.json` or `~/.config/neckbeard/projects/`):** Read the project's default load target, sharing status (`shared: true` in Git vs. `shared: false` local), and internal/external trust-boundary counts.
3. **Local Telemetry Store & Guard Counters (`~/.config/neckbeard/telemetry/sessions.jsonl` & `$NECKBEARD_STATE_DIR/guard-stats.json`, default `${TMPDIR:-/tmp}/neckbeard-<uid>/guard-stats.json`):** Read recorded session cost (`$`), token totals, active agent time, definition reuse %, net refactor line deltas, and `PreToolUse` guard blocks.

## Execution

Run `node <neckbeard-root>/hooks/band-import.js --summary` in the target repository root (where `<neckbeard-root>` is the NeckBeard repository or installed plugin directory) to aggregate `.ai-audit/` VIBES records, session transcripts, and guard counters and regenerate `~/.config/neckbeard/telemetry/dashboard.html`. If the user asks to open the visual board, run `node <neckbeard-root>/hooks/band-import.js --open` in the target repository root (or `/neckbeard band board`).

Present the summary clearly with:
- **Load Target & Sharing Mode** (`.neckbeard.json` shared vs. local)
- **Trust-Boundary Map Summary** (`external` ingress/egress/supply and `internal` auth/data/exec/ai counts)
- **Tokens, Cost & Agent vs. Wall-Clock Time** (total API spend, prompt-cache dollar savings & hit rate, cumulative Agent Compute Hours vs. merged Human Wall-Clock Time & parallel concurrency multiplier)
- **Refactor & Code Reuse** (reused vs. new definitions, net lines added/removed)
- **Security & VIBES Health** (`PreToolUse` blocks, security/TRACE findings identified vs. resolved, PRISM max risk score)
- **Local Command Center Path** (`~/.config/neckbeard/telemetry/dashboard.html`)

## On-Demand Performance Baselines (Optional)

- Record or compare `p50`/`p95`/`p99` latency and RSS baselines in `.neckbeard.json` via `node <neckbeard-root>/engine/perf-bench.js --tool <hyperfine|oha|k6> --target <slug> --record` / `--compare` (raw profiles stay in `.local/neckbeard-bench/`).
