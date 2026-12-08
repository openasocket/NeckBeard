// DEPRECATED / MIGRATED TO CREWFLASHMOB:
// NeckBeard's standalone HTML Command Center (~/.config/neckbeard/telemetry/dashboard.html)
// has been retired and handed off to CrewFlashMob (`crew-flashmob dashboard`), which works
// 100% standalone without requiring NeckBeard or Crew Desktop.
// NeckBeard now emits zero-token verifiable `crew.verifiable-wins.v1` records into
// ~/.config/crew/telemetry/wins.jsonl so CrewFlashMob's Crew HQ dashboard displays NeckBeard's VVUs & Wins.

import type { TelemetrySessionRecord } from './types'

export const CREW_HQ_MIGRATION_NOTICE =
  'NeckBeard Command Center, graphs, metrics, and CLI status/config bars have migrated to CrewFlashMob. Run `crew-flashmob dashboard` (standalone; no Crew Desktop required).'

export function parseJsonlRecords(rawJsonl: string): TelemetrySessionRecord[] {
  const out: TelemetrySessionRecord[] = []
  for (const line of String(rawJsonl || '').split('\n')) {
    const trimmed = line.trim()
    if (!trimmed.startsWith('{')) continue
    try {
      const parsed = JSON.parse(trimmed) as TelemetrySessionRecord
      if (parsed && typeof parsed.recordId === 'string') out.push(parsed)
    } catch {
      continue
    }
  }
  return out
}

export function renderDashboardHtml(
  _records: TelemetrySessionRecord[] = [],
  _workspacesMeta: Record<string, unknown> = {},
  _generatedAtMs: number = Date.now()
): string {
  return [
    '<!doctype html>',
    '<html lang="en">',
    '<head>',
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width,initial-scale=1">',
    '<title>NeckBeard Dashboard Moved to CrewFlashMob</title>',
    '<style>body{background:#060908;color:#e7f3ec;font-family:system-ui,-apple-system,sans-serif;padding:3rem;max-width:44rem;margin:0 auto;line-height:1.6}code{background:#101814;border:1px solid #1d2b23;border-radius:4px;padding:.15rem .4rem;color:#66e3a4}</style>',
    '</head>',
    '<body>',
    '<h1>NeckBeard Command Center Moved to CrewFlashMob</h1>',
    '<p>The standalone HTML dashboard, graphs, metrics, and CLI status/config bars have been handed off to <strong>CrewFlashMob</strong> (<code>crew-flashmob</code>), which works 100% standalone with zero dependency on NeckBeard or Crew Desktop.</p>',
    '<p>Install <code>crew-flashmob</code> and run <code>crew-flashmob dashboard</code> to open Crew HQ. NeckBeard feeds zero-token verifiable Wins and VVUs (<code>crew.verifiable-wins.v1</code>) into <code>~/.config/crew/telemetry/wins.jsonl</code>.</p>',
    '</body>',
    '</html>',
  ].join('\n')
}
