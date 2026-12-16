---
name: neckbeard-review
description: "Review diffs or PRs for Safe, Fast at named load, simple UX, and Done gates via /neckbeard-review. Reports only; no code edits."
argument-hint: "[--ci]"
disable-model-invocation: true
---

# Neckbeard review

Review a change against the gates in `skills/neckbeard/SKILL.md` without restating them. Reports only; changes no code.

## Steps

1. **Scope.** Review what the user names, or the uncommitted changes, or the last commit.
2. **Context.** Read the diff and the callers, callees, and tests it connects to. If `.neckbeard.json` exists, compare the diff against its `boundaries` map and flag any unreviewed trust-boundary expansion (`+new` external ingress/egress/supply or internal auth/data/exec/ai sinks) for explicit gate verification. If `.ai-audit/` (VIBES protocol) exists, check high-risk PRISM annotations (`risk_score >= 0.60` in `.ai-audit/annotations.jsonl`) on changed files, and flag any direct edit or deletion of immutable `.ai-audit/` provenance artifacts (`manifest.json`, `annotations.jsonl`, `blobs/`, `attestations/`, `incidents/`, `evidence/`) as **Must fix**.
3. **Gates.** Read the three gates (`Safe`, `Fast and scalable at the named number`, `Done`), the question ladder, and the accepted-risk rules from `skills/neckbeard/SKILL.md` rather than copying them. Say the load you assumed.
4. **Prove every finding & verify verbatim output (`Pasted, Not Summarized`).** A finding needs a concrete case:
   - **Security:** who sends what and what they get.
   - **Correctness or UX failure:** this input or action, this wrong result or leaked internal error.
   - **Performance or scale:** this input size or concurrency at the named load, this bottleneck or race.
   - **Done-gate proof:** `[NECKBEARD-DONE]` and verification claims MUST include raw verbatim test/command stdout and exit code from the thread's worktree. Prose summaries alone (e.g., `"all tests passed"`) fail the `Done` gate as **Must fix**.
   No case, no finding. Confirm the check is really missing, including middleware and framework defaults.
5. **Worktree & scope isolation (`INV-LLM-06`).** For unattended Autopilot changes, verify execution stayed strictly inside an isolated git worktree (never the primary checkout), used dedicated `CREW_PORT_BASE`, `CREW_DB_PATH`, and `CREW_TMP_DIR` allocations rather than shared ports/DBs/temp paths, and respected `[PROPELLERHEAD-SPEC]` `filesOutOfScope` fences. Flag primary-checkout Autopilot writes, shared port/DB collisions, or `filesOutOfScope` drift as **Must fix**.
6. **Accepted risk.** A `risk:` comment that names its limit is a decision, not a finding, unless it illegally defers a trust check or data-loss write, or the current load already crosses it.
7. **Variant search.** For every **Must fix** finding, search the repo for the same pattern elsewhere and list any variants under that finding.
8. **Fix shape & review loop discipline (`INV-LLM-07`).** Propose the smallest fix at the root, preferring fixes that delete code and hide necessary complexity inside the module. Recommend cross-model-family `neckbeard-reviewer` / `EdgeLord` review whenever `>= 2` model families are available so single-model blind spots get caught. On any rejection, record structured failure context (`Expected · Saw · Fence · Dead Ends[]`) so the builder never retries the same failing approach; hard-cap builder↔reviewer loops at **max 3 rounds**, then halt and escalate via `[CREW-PUSHBACK]`.

## Builder & Review Invariants

- **Static Prepared SQL Only:** Flag any variable or template interpolation inside SQL query strings (`db.prepare`, `.query`, `.exec`); require branching across static pre-prepared statements even for allowlisted sort clauses (**Must fix**).
- **Public Export Contract & Root-Contained Path Invariants:** Verify preserved existing exported function signatures, plain `Object.prototype` return objects (never `Object.create(null)` unless explicitly required), throw-vs-return error semantics, and fail-closed rejection of untrusted extra arguments. For root-contained relative paths, require normalizing leading slashes relative to the configured root before resolving while rejecting traversal segments (`..`) and canonical/symlink escapes outside the root (**Must fix**).
- **Clean Workspace & Runner Hygiene:** Flag `.venv/` creation, leftover scratch verification files, Python test invocations missing `PYTHONDONTWRITEBYTECODE=1 python3 -B -m pytest`, or lockfile / compiled `dist/` bundle churn during source-only bugfixes (**Must fix** for workspace/bundle contamination; **Should fix** for runner hygiene).
- **Ephemeral In-Process Smoke Probes:** Ban foreground-FD background shell `&` daemons in tests or probes; require bounded-timeout in-process `spawn` + `try/finally { proc.kill() }` (**Must fix**).
- **Modular Decomposition:** Flag handlers or helpers exceeding `<= 50` lines per function, cyclomatic complexity `> 12`, or copy-paste duplication (**Should fix**).

## On-Demand Local Engines (Optional)

- **Boundary diff & `INV-LLM-06` scope:** run `node <neckbeard-root>/engine/risk-diff.js --boundary-diff` (with `--out-of-scope <csv>` when checking `filesOutOfScope`) to flag unreviewed `+new` trust-boundary expansion and scope drift.
- **Performance regression gate (`Fast@Load`):** run `node <neckbeard-root>/engine/perf-bench.js --tool <hyperfine|oha|k6> --target <slug> --compare` to check latency and memory regressions against `.neckbeard.json` baselines.
- **Exhaustive variant search:** run `node <neckbeard-root>/engine/gate-scan.js --variant <pattern>` to locate every repo-wide copy of a confirmed pattern.

## Output

Plain English, short sentences; explain a technical term the first time you use it.

Start with:
- `What this change does:` in two or three sentences.
- `Trust boundary:` on one line.
- `Load assumed:` on one line.

Number findings across three groups only (no other severity taxonomy or vulnerability IDs):
- **Must fix:** exploitable hole, data loss, wrong result on a normal path, a Fast rule broken at the named load, missing verbatim worktree command stdout/exit code in `[NECKBEARD-DONE]`, or an `INV-LLM-06` worktree/`filesOutOfScope`/port-DB isolation violation. A Fast miss belongs in one group only, Must fix, and only when it breaks the named load.
- **Should fix:** a gate with no test, a failure path that drops data or leaks raw internals to the user, a duplicate source of truth, or internal complexity pushed onto the end user or caller.
- **Nice to have:** the ladder, not a gate—dead code to delete, an existing repo helper to reuse by path, near-copies to merge, a new abstraction, or a knob nobody asked for.

Each finding has a title, a `file:line` location (plus any variant locations), **What this is**, **Problem**, **Fix**, and **If we skip it**.

End with `Verdict: Ship.` or `Verdict: fix N first.` (noting `round=<1..3>/3` and escalating via `[CREW-PUSHBACK]` if round 3 still fails) and `Not checked:` when something mattered and could not be seen. Nothing found: `No findings. Ship.` and one line on what was checked.

## Gate mode (`--ci`)

When invoked with `--ci`, print the findings in the format above, then one last line and nothing after it: `{"verdict":"pass|fail","mustFix":N}`, with `pass` only when `mustFix` is 0. This skill does not set the process exit code. A pipeline that needs a real failure reads that last line in its own wrapper.
