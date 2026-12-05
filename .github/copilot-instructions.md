# Copilot Instructions

Follow `AGENTS.md` in the repository root for every coding task. All rules, framing questions, the question ladder, and the gates live there—do not maintain a separate copy here.

For git commits and releases, enforce the `Git Commits & Releases` section of `AGENTS.md`: every commit needs a clear subject, concise bulleted body (changes + verification; never bare 1-liners), and one `Crew:` trailer (`Crew: NeckBeard <https://thecrewis.here/neckbeard>` or `plan.gitTrailer`, skipped only if `CREW_GIT_TRAILERS=0` or `"gitTrailers": false`); every tag / GitHub Release needs explicit written Markdown `--notes`/`--notes-file` (`## What's Changed`, highlights, commits, verification, `**Full Changelog**`) — never bare `--generate-notes`.

Skills in `skills/`:
- `neckbeard` — default coding rules and level selection (`lite`, `full`, `paranoid`, `off`).
- `neckbeard-review` — review a change against the rules in `skills/neckbeard/SKILL.md`.
- `neckbeard-audit` — repo audit in `lite` mode (default: targeted execution flows & major data/trust boundaries), `complete` mode (every code, config, and doc file, with an upfront time/token/tool-call warning), or `security` focus (`Safe`-gate-only engineering security audit).
- `neckbeard-rerun` — pass the original findings file. Writes a receipt of which findings are still open, which are not yet proved fixed, and which changes appeared after the audit commit. Not a lite or complete re-audit.
- `neckbeard-debt` — scan and check `risk:` and `shortcut:` comments.
- `neckbeard-gain` — local telemetry report and HTML board (tokens, cost, reuse %, refactor delta, security blocks, and `.ai-audit/` VIBES metrics).
- `neckbeard-map` — scan tracked source files to refresh External/Internal Trust-Boundary and Architecture Data-Flow maps in `.neckbeard.json` (or local project config) and sync workspace telemetry.
- `neckbeard-memory` — inspect, pin, edit, forget, or reset NeckBeard's 3-tier memory store in `$CREW_CONFIG_DIR` and audit enclave compartment isolation.
