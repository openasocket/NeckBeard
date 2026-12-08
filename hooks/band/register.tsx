// DEPRECATED / MIGRATED TO CREWFLASHMOB:
// NeckBeard's standalone Claude Code `AbovePrompt` HUD and HTML Command Center have been
// handed off to CrewFlashMob (`crew-flashmob dashboard`), which works 100% standalone
// without requiring NeckBeard or Crew Desktop.
//
// This module is intentionally a no-op so NeckBeard never competes over Claude Code's
// `AbovePrompt` / `statusLine` surfaces or rebuilds a duplicate standalone dashboard.html.
// NeckBeard emits zero-token verifiable `crew.verifiable-wins.v1` records to ~/.config/crew/telemetry/wins.jsonl.

import type { Register } from 'claude-code'

export const CREW_HQ_HANDOFF_NOTICE =
  'NeckBeard AbovePrompt HUD and Command Center dashboard have moved to CrewFlashMob (`crew-flashmob dashboard`; works standalone without Crew Desktop).'

const register: Register = () => {
  // Intentionally no-op: CrewFlashMob owns unified CLI status/config bars and Crew HQ dashboard rendering.
}

export default register
