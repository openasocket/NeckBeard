---
name: neckbeard-audit
description: "Audit a repo for Safe, Fast@Load, and Done gates (or security-only Safe gate; lite/complete) via /neckbeard-audit."
argument-hint: "[security] [lite|complete] [path]"
disable-model-invocation: true
---

# Neckbeard audit

Audit a repository or folder against the gates in `skills/neckbeard/SKILL.md` without restating them. One-shot report; changes no code.

## Modes: `lite` (default) vs. `complete`, plus `security` focus

- **`security` focus (`/neckbeard-audit security [lite|complete] [path]`):** Engineering-only security audit focused strictly on the **`Safe` gate** (trust boundaries, auth/authz, injection, path/symlink safety, secrets/DLP, CI/supply-chain permissions, VIBES `.ai-audit/` integrity, and AI/prompt-injection boundaries). Skips `Fast@Load` (no load-target prompt needed), `Done` UX/cleanup items, `Nice to have` lean nits, and `E_patch` vs. `E_rewrite` math (unless an unpatchable systemic security flaw forces a rewrite). Pass `--security` to `hooks/audit-plan.js` in `complete` mode. When `.tinfoil.json` exists, prioritize files with open verified TinFoil findings without duplicating scanner runs. Keep the exact `Audit commit`/`Audit tree`/`Audit dirty` + `Must fix`/`Should fix` format so `/neckbeard-rerun` works directly. For formal AppSec artifacts (SARIF 2.1.0, threat models, HTML/PDF reports, and SAST/DAST scanner execution), use **TinFoil** (`/tinfoil-audit`).
- **`lite` (default, or `/neckbeard-audit lite`):** Targeted, selective, yet thorough audit of execution flows and major boundaries for data flow, data access, and data use. Start from `.neckbeard.json` (internal and external trust-boundary map), `.tinfoil.json` (if present, read-only open verified security findings), entry points, auth/ownership gates, data stores, external egress, CI/build configs, dependency manifests, and top-level docs (`README.md`, `AGENTS.md`, `CLAUDE.md`, Copilot instructions). Trace the main execution and data paths end to end without reading every peripheral file. List unread files/modules in `Not checked:`.
- **`complete` (`/neckbeard-audit complete`, or when asked for a complete/exhaustive audit):** Every little thing—audit **every single tracked code, configuration, script, workflow, and documentation file** in the repository (or named folder).
  - **Plan & mandatory upfront warning:** First run `node <neckbeard-root>/hooks/audit-plan.js [repo-root] [--scope <path>] [--security]` (pass `--uncapped` or `NECKBEARD_UNCAPPED=1` if the repo exceeds the 20,000-file default cap). Immediately warn the user that an exhaustive audit of every code, config, and documentation file in the repo may take a long time, consume a large number of tokens, and require many tool calls—stating exact tracked, in-scope, binary (`Not read:`), and vendored (`Not checked:`) file and byte totals from `audit-plan.js`.
  - **Tiered execution ladder (auto-selected from in-scope totals; zero extra user knobs):**
    - **Small (`<= 80` files and `<= 1 MB`):** Single-pass direct read of every in-scope file.
    - **Medium (`81–500` files or `1–6 MB`):** Use `audit-plan.js` risk-ordered disjoint chunks (`[ext] -> [int]` bridges from `.neckbeard.json` and `.ai-audit/` PRISM `risk_score >= 0.60` first) and fan out read-only `neckbeard-reviewer` subagents over chunks. Enforce the **chunk guardrail**: workers audit only their chunk's files and skip redundant per-chunk README, lockfile, and Refactor-vs-Rewrite boilerplate (deferred to one repo-wide pass), listing every audited file path verbatim in their chunk report. Run `node <neckbeard-root>/hooks/audit-plan.js --check-coverage <reports-dir>` to prove 0 missing files, then run one repo-wide verification pass, `architecture.flows` variant search, `E_patch` vs. `E_rewrite` math, and consolidated `REPORT.md`.
    - **Massive (`> 500` files or `> 6 MB`):** Use `audit-plan.js` with disk-persisted per-chunk reports (resumable checkpoints) or `node <neckbeard-root>/hooks/audit-plan.js --emit-playbook` for crash-resumable Maestro Auto Run execution, then run `--check-coverage <reports-dir>` to prove 0 missing files before final repo-wide synthesis and `REPORT.md`.

## 1. Map first

- Determine the mode (`lite` unless `complete` was requested) and scope (what the user names, or the whole repo).
- Read the README, docs, agent instruction files (`AGENTS.md`, `CLAUDE.md`, Copilot instructions), `.neckbeard.json`, deploy and build config, CI workflows, dependency manifests and lockfiles, and entry points (routes, handlers, jobs, CLI, webhooks, tool handlers).
- In `lite`, trace the main execution flows and major internal/external data-access and trust boundaries end to end; in `complete`, read every remaining code, config, and documentation file in the scope.
- Go deep where a mistake costs the most: auth, money, personal data, file and shell access, input from the network, hot paths under load, user-facing failure states, least-privilege scopes (credentials, CI tokens, containers, MCP/tool grants), and anything that feeds a model or lets a model act.
- Say what you did not read. Say the load you assumed.

## 2. Look for

Look for breaks in the three gates from `skills/neckbeard/SKILL.md`: Safe, Fast and scalable at the named number, Done. Also check:

- **Broken doc promises and stale agent instructions:** when a doc promises a security property, check, or guarantee the code lacks, report the code gap as a finding (never edit the doc to describe the bug); when an agent instruction file (`AGENTS.md`, `CLAUDE.md`, Copilot instructions) points at missing commands, wrong paths, or unsafe rules, report it.
- **Permissions, CI, privacy, and AI boundaries:** credentials, cloud roles, or MCP tools granted broader permissions than they use; CI workflows running untrusted pull-request code with secrets; personal data in logs, URLs, or error reports; untrusted content or retrieved data reaching a model's context or tools without separation.
- **Supply chain:** no lockfile, an install script, or a dependency nothing imports. Do not add a package-reputation investigation. Run an ecosystem audit command only when that command is already installed. Never install a tool to audit.
- **VIBES provenance (`.ai-audit/`, when present):** prioritize files with High/Critical PRISM `risk_score` (`>= 0.60` in `.ai-audit/annotations.jsonl`), verify immutable `.ai-audit/` artifacts (`manifest.json`, `annotations.jsonl`, `blobs/`, `attestations/`, `incidents/`, `evidence/`) were not hand-edited, and run `vibecheck verify`, `vibecheck risk`, or `vibetrace scan` only when already installed on `PATH` (never install a tool to audit).
- **Lean is the ladder, not a fourth gate:** dead code, an unused dependency, a new abstraction, or a knob nobody asked for goes under Nice to have. A Fast miss is Must fix only when it breaks the named load.

## 3. Prove it and search for variants (No Artificial Cap)

Use the same proof rule, plain-English style, and finding shape as `skills/neckbeard-review/SKILL.md`:
- Every finding needs a concrete case (who sends what and what they get, what input causes what wrong result or leaked internal error, or what load triggers what bottleneck or race). Confirm the check is really missing, including middleware and framework defaults.
- A `risk:` comment that names its limit is a decision, not a finding, unless it illegally defers a trust check or data-loss write, or the current load already crosses it.
- **Exhaustive variant search:** for every **Must fix** and **Should fix** finding, search the repository for all copies of that pattern and list every variant location (`file:line`) under that finding so fixing the root closes the entire bug class.
- **Never cap or hide findings:** do not stop at an arbitrary number of findings. Report every confirmed **Must fix** and **Should fix** finding in full. If total findings exceed 25 and you condense low-severity **Nice to have** items to keep the response readable, state the exact total found and explicitly prompt the user asking if they want every remaining item expanded in full detail or written to a remediation plan.

## 4. Output & Math-Backed Refactor vs. Rewrite Assessment

Start with `Audit mode: lite | complete (N files audited, M total findings)`, `What this repo does:`, `Attack surface:`, and `Load assumed:` in a few lines. On the next lines stamp the tree you actually audited, from `git rev-parse HEAD` and `git rev-parse 'HEAD^{tree}'` run when you write the report: `Audit commit: <40-hex>`, `Audit tree: <40-hex>`, `Audit dirty: yes|no`. Re-run those two commands if the tree moved during the audit. `/neckbeard-rerun` uses that commit to notice other changes that landed before the mitigations.

Number all findings across **Must fix**, **Should fix**, and **Nice to have** (no other severity taxonomy or vulnerability IDs). Each finding has a title, a `file:line` location (plus any variant locations), **What this is**, **Problem**, **Fix** (smallest root fix), and **If we skip it**.

End with:
- `Verdict:` and `Not checked:`.
- **Math-backed Refactor vs. Rewrite calculation:** evaluate `keep`, `targeted refactor`, or `rewrite from scratch` by explicitly doing the effort/time math: compare **`E_patch`** (`root fixes × affected LOC/callers + hostile-input test time`) against **`E_rewrite`** (`clean minimal LOC to pass all 3 gates + caller migration + full test parity × regression risk`). State that **a rewrite from scratch is exceedingly rare** and only recommend one when the math proves `E_patch > E_rewrite` (e.g., systemic boundary, auth, or concurrency flaws span `> 60%` of the module's LOC or patching cannot close a Must-fix finding). Show the numbers (`affected LOC %`, `estimated refactor effort vs. rewrite effort`).
- **Inherited-repo remediation offer:** offer a draft `SPEC.md` for all confirmed findings or draft Maestro Auto Run playbooks in `.maestro/playbooks/`. Write nothing unless the user asks. Call a workstream approved only after the user approves it in a later reply.
- **Not a rerun:** scoring whether later mitigations closed these findings is `/neckbeard-rerun`. Running this command again, including `complete`, re-reads the tree and is not that check.

## On-Demand Local Engines (Optional, Zero Auto-Install)

- **Offline CVE & TinFoil SARIF bridge:** run `node <neckbeard-root>/engine/sarif-osv.js --cve [repo-root]` (offline `$CREW_CONFIG_DIR/datasets/osv-rustsec/` + `cisa-kev-epss/`, zero network I/O) or `--sarif <tinfoil.sarif>` to cross-rank findings on `.neckbeard.json` bridges.
- **Structural gate & variant scan:** run `node <neckbeard-root>/engine/gate-scan.js` for structural `Safe`/`Fast@Load` checks or `--variant <pattern>` for repo-wide variant search.
- **Tooling availability check:** run `node <neckbeard-root>/engine/foundry-bridge.js --doctor --json` to inspect installed CLIs and dataset sync state; never auto-install tools.
