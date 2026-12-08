---
name: neckbeard-map
description: "Scan and refresh External/Internal Trust-Boundary and Architecture Data-Flow maps in .neckbeard.json via /neckbeard-map."
argument-hint: "[--uncapped]"
disable-model-invocation: true
---

# Neckbeard Map

Scan the repository's tracked production source files and refresh both `"boundaries"` and `"architecture"` in `.neckbeard.json` (or `~/.config/neckbeard/projects/<repo>-<hash>.json` with a 16-char SHA-256 path hash when `shared: false`).

## Execution

1. Run `node <neckbeard-root>/hooks/surface.js --map` in the target repository root (where `<neckbeard-root>` is the repository root or installed plugin directory such as `~/.claude/plugins/marketplaces/neckbeard` or `~/.gemini/config/plugins/neckbeard`). The default cap is `20,000` source files; if exceeded, `surface.js` emits an explicit cap notice showing the exact file count vs. cap rather than silently truncating—re-run with `--uncapped` (or `NECKBEARD_UNCAPPED=1`, or `/neckbeard-map --uncapped`) for massive repos exceeding `20,000` files.
2. Optional: run `node <neckbeard-root>/hooks/band-import.js --summary` in the target repository root to display the updated boundary count alongside local VIBES, guard-block, and verifiable Wins/VVU totals (install `crew-flashmob` and run `crew-flashmob dashboard` for the standalone Crew HQ visual dashboard).

## Report Format

Present the refreshed map concisely:
- **Storage & Load Target:** Whether `.neckbeard.json` is shared in Git (`shared: true`) or local (`shared: false`), plus the active load target and any per-boundary load overrides (`boundaryLoad`).
- **Security Trust Boundaries (`boundaries`):**
  - **External Perimeter (`[ext]`):** `ingress` (`http-in`, `cli-in`, `webhook-in`), `egress` (`http-out`), and `supply` (`ci`).
  - **Internal Privileged Sinks (`[int]`):** `auth` (`auth`), `data` (`sql`, `fs`, `serde`), `exec` (`proc`, `crypto`, `env`), and `ai` (`ai`).
  - **Cross-Boundary Bridges (`[ext] ➔ [int]`):** Source files that accept external input and directly reach internal privileged sinks.
- **System Architecture & Inter-Module Data Flow (`architecture`):**
  - **Subsystems & Roles (`moduleCount` modules, `fileCount` tracked files):** Each module's classified role (`gateway`, `interface`, `service`, `persistence`, `security`, `runtime`, `pipeline`, `core`), file count, and bridge count (`<module>:<role>(<files>f,<bridges>b)`).
  - **Directed Inter-Module Data Flows (`flowCount` edges):** `<fromModule>-><toModule>` dependency and data-flow edges.
