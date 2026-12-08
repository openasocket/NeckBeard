#!/usr/bin/env node
'use strict';
// DEPRECATED / MIGRATED TO CREWFLASHMOB:
// NeckBeard's standalone HTML Command Center (~/.config/neckbeard/telemetry/dashboard.html),
// graphs, metrics, and CLI status/config bars have been retired and handed off to
// CrewFlashMob (`crew-flashmob dashboard`), which works 100% standalone without requiring
// NeckBeard or Crew Desktop.
//
// This CLI entrypoint is retained for backward compatibility:
// - `--summary` outputs NeckBeard's local project telemetry (load, trust-boundary map,
//   VIBES `.ai-audit/` counts, PreToolUse guard blocks, and verifiable Wins/VVUs)
//   WITHOUT rebuilding a duplicate standalone dashboard.html.
// - `--open` delegates to `crew-flashmob dashboard` when `crew-flashmob` is on PATH,
//   or prints a clear migration notice without crashing.
// - Default / `--watch-heal` prints a clear migration notice and exits cleanly (0).

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { filterWindowsPathext, getHomeDir, resolveCrewConfigDir } = require('../lib/fs-safe');
const { readGuardStats } = require('./lib');
const { readVibesTelemetry, extractCleanTextSummary } = require('./vibes');
const { readProjectConfig, flattenBoundaries } = require('./surface');
const { summarizeVerifiableWins } = require('./wins');

const MIGRATION_NOTICE =
  'NeckBeard standalone dashboard, graphs, metrics, and CLI status/config bars have moved to CrewFlashMob (`crew-flashmob`). ' +
  'Run `crew-flashmob dashboard` for Crew HQ (works 100% standalone — no Crew Desktop required). ' +
  'NeckBeard feeds zero-token verifiable `crew.verifiable-wins.v1` wins into ~/.config/crew/telemetry/wins.jsonl.';

const STALE_TITLE_RE = /^(?:#\s*(?:Context|Instructions|Overview|Task|Tasks|Prior Conversation)|Interactive coding session$)/i;

const MODEL_RATES_PER_M = Object.freeze({
  'claude-opus-5-5': { in: 4, out: 20, cacheRead: 0.2, cacheWrite: 5 },
  'claude-opus-5': { in: 5, out: 25, cacheRead: 0.5, cacheWrite: 6.25 },
  'claude-opus-4-6': { in: 5, out: 25, cacheRead: 0.5, cacheWrite: 6.25 },
  'claude-opus-4-5': { in: 5, out: 25, cacheRead: 0.5, cacheWrite: 6.25 },
  'claude-sonnet-5-5': { in: 2, out: 10, cacheRead: 0.1, cacheWrite: 2.5 },
  'claude-sonnet-5': { in: 2, out: 10, cacheRead: 0.2, cacheWrite: 2.5 },
  'claude-sonnet-4-6': { in: 3, out: 15, cacheRead: 0.3, cacheWrite: 3.75 },
  'claude-sonnet-4-5': { in: 3, out: 15, cacheRead: 0.3, cacheWrite: 3.75 },
  'claude-haiku-5-5': { in: 0.1, out: 0.5, cacheRead: 0.01, cacheWrite: 0.125 },
  'claude-haiku-4-5': { in: 1, out: 5, cacheRead: 0.1, cacheWrite: 1.25 },
});

function normalizeModelKey(rawModel) {
  let s = String(rawModel || '');
  if (s.endsWith(']')) {
    const openIdx = s.lastIndexOf('[');
    if (openIdx >= 0) s = s.slice(0, openIdx);
  }
  return s.replace(/-\d{8}$/, '');
}

function computeMessageCostUsd(rawModel, usage) {
  if (!usage || typeof usage !== 'object') return null;
  const rates = MODEL_RATES_PER_M[normalizeModelKey(rawModel)];
  if (!rates || usage.speed === 'fast') return null;
  const promptTok = Number(usage.input_tokens || 0);
  const compTok = Number(usage.output_tokens || 0);
  const cRead = Number(usage.cache_read_input_tokens || 0);
  const cWrite = Number(
    (usage.cache_creation && usage.cache_creation.ephemeral_5m_input_tokens) ||
    usage.cache_creation_input_tokens ||
    0
  );
  return (promptTok * rates.in + compTok * rates.out + cRead * rates.cacheRead + cWrite * rates.cacheWrite) / 1e6;
}

function extractSessionTaskTitle(sessionTitle, firstUserText, lastAssistantText) {
  if (sessionTitle && !STALE_TITLE_RE.test(sessionTitle)) return sessionTitle;
  const rawUser = String(firstUserText || '').trim();
  const playbookMatch = /Process tasks from this document:\s+([^\s\n]+)/i.exec(rawUser);
  const playbookDoc = playbookMatch ? path.basename(playbookMatch[1], '.md') : '';

  let assistantSynopsis = '';
  if (lastAssistantText) {
    const firstLine = String(lastAssistantText)
      .replace(/^[\s*#`-]+/, '')
      .split('\n')
      .map((l) => l.trim())
      .find((l) => l.length > 8 && !/^(?:What changed|Summary|Overview|Synopsis):?$/i.test(l));
    if (firstLine) {
      assistantSynopsis = firstLine.replace(/`/g, '').split(/\.\s+/)[0].replace(/\.$/, '').slice(0, 72);
    }
  }

  if (playbookDoc && assistantSynopsis) {
    return `[${playbookDoc}] ${assistantSynopsis}`.slice(0, 84);
  }
  if (playbookDoc) {
    const dirName = path.basename(path.dirname(playbookMatch[1]));
    return `Playbook: ${playbookDoc}${dirName && dirName !== 'playbooks' ? ` (${dirName})` : ''}`.slice(0, 84);
  }
  if (rawUser && !STALE_TITLE_RE.test(rawUser.split('\n')[0].trim())) {
    return extractCleanTextSummary(rawUser).slice(0, 76);
  }
  if (assistantSynopsis) {
    return assistantSynopsis.slice(0, 76);
  }
  if (rawUser) {
    return extractCleanTextSummary(rawUser).slice(0, 76) || 'Interactive coding session';
  }
  return 'Interactive coding session';
}

function findCrewFlashMobBinary(env = process.env) {
  const isWin = process.platform === 'win32';
  const sep = isWin ? ';' : ':';
  const home = getHomeDir(env);
  const pathDirs = String((env && env.PATH) || '').split(sep).filter(Boolean);
  const extraDirs = isWin
    ? [path.join(home, 'AppData', 'Roaming', 'npm')]
    : [path.join(home, '.local', 'bin'), '/opt/homebrew/bin', '/usr/local/bin'];
  const searchDirs = [...new Set([...pathDirs, ...extraDirs])];
  const exts = isWin ? filterWindowsPathext(env && env.PATHEXT) : [''];

  for (const dir of searchDirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, isWin ? `crew-flashmob${ext}` : 'crew-flashmob');
      try {
        const st = fs.statSync(candidate);
        if (!st.isFile()) continue;
        if (!isWin) fs.accessSync(candidate, fs.constants.X_OK);
        return candidate;
      } catch {
        continue;
      }
    }
  }
  return null;
}

function detectCrewDashboard(env = process.env) {
  const fmBin = findCrewFlashMobBinary(env);
  const crewDir = resolveCrewConfigDir(env);
  const home = getHomeDir(env);
  let hasFmInstall = false;
  for (const probe of [
    path.join(crewDir, 'registry', 'personas', 'crew-flashmob.json'),
    path.join(home, '.config', 'crew-flashmob'),
  ]) {
    try {
      fs.lstatSync(probe);
      hasFmInstall = true;
      break;
    } catch { /* absent */ }
  }
  return {
    migratedTo: 'crew-flashmob',
    crewFlashMobInstalled: Boolean(fmBin || hasFmInstall),
    crewFlashMobBinary: fmBin,
    command: 'crew-flashmob dashboard',
    winsLogPath: path.join(crewDir, 'telemetry', 'wins.jsonl'),
    notice: MIGRATION_NOTICE,
  };
}

function generateCommandCenterHtml() {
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
    '<p>The standalone HTML dashboard, graphs, metrics, and CLI status/config bars have moved to <strong>CrewFlashMob</strong> (<code>crew-flashmob</code>), which works 100% standalone with zero dependency on NeckBeard or Crew Desktop.</p>',
    '<p>Run <code>crew-flashmob dashboard</code> to open Crew HQ. NeckBeard feeds zero-token verifiable Wins/VVUs (<code>crew.verifiable-wins.v1</code>) into <code>~/.config/crew/telemetry/wins.jsonl</code>.</p>',
    '</body>',
    '</html>',
  ].join('\n');
}

function run(cwd = process.cwd(), env = process.env) {
  const handoff = detectCrewDashboard(env);
  const project = path.basename(path.resolve(cwd));
  let winsSummary = { totalUnique: 0, verifiedCount: 0, unverifiedCount: 0, totalVvu: 0, byCategory: {}, path: handoff.winsLogPath };
  try {
    winsSummary = summarizeVerifiableWins({ env, project });
  } catch { /* best-effort read */ }
  return {
    ...handoff,
    sessions: 0,
    added: 0,
    boardFile: '',
    tasks: [],
    winsSummary,
  };
}

function formatSummary(cwd = process.cwd(), env = process.env) {
  const project = path.basename(path.resolve(cwd));
  const cfg = readProjectConfig(cwd, env);
  const vibes = readVibesTelemetry(cwd);
  const guardStats = readGuardStats(env);
  const handoff = detectCrewDashboard(env);
  let winsSummary = { verifiedCount: 0, unverifiedCount: 0, totalVvu: 0, path: handoff.winsLogPath };
  try {
    winsSummary = summarizeVerifiableWins({ env, project });
  } catch { /* symlink or read error stays non-fatal in summary display */ }

  const boundsCount = cfg && cfg.boundaries ? flattenBoundaries(cfg.boundaries).length : 0;
  const blocks = Number(guardStats && guardStats.total) || 0;
  const secFound = vibes ? (vibes.highRiskCount + vibes.traceIncidents) : 0;
  const secFixed = vibes ? vibes.traceResolved : 0;
  const added = vibes ? (vibes.linesAdded || 0) : 0;
  const removed = vibes ? (vibes.linesRemoved || 0) : 0;

  return [
    `NeckBeard Local Telemetry (${project})`,
    `  Load target       : ${cfg && cfg.load ? `${cfg.load} (${cfg.shared === false ? 'local' : 'shared in .neckbeard.json'})` : 'unset (/neckbeard load <value>)'}`,
    `  Trust boundaries  : ${boundsCount} mapped sink(s)`,
    `  VIBES (.ai-audit) : ${vibes ? `active (${vibes.annotationsCount} annotations · PRISM max risk ${vibes.maxPrismRisk.toFixed(2)} · ${vibes.decisions} decisions)` : 'not detected'}`,
    `  VIBES LOC delta   : +${added} / -${removed} lines`,
    `  Security & Guard  : ${blocks} PreToolUse blocks · ${secFixed}/${secFound} security/TRACE issues resolved`,
    `  Verifiable Wins   : ${winsSummary.verifiedCount} verified (${winsSummary.totalVvu} VVU) -> ${winsSummary.path}`,
    `  CrewFlashMob HQ   : managed by CrewFlashMob (${handoff.crewFlashMobInstalled ? 'run `crew-flashmob dashboard`' : 'install `crew-flashmob` and run `crew-flashmob dashboard`'} — no Crew Desktop required)`,
  ].join('\n');
}

if (require.main === module) {
  const args = process.argv.slice(2);
  if (args.includes('--summary')) {
    process.stdout.write(formatSummary(process.cwd(), process.env) + '\n');
  } else if (args.includes('--open')) {
    const handoff = detectCrewDashboard(process.env);
    if (handoff.crewFlashMobBinary && process.env.NECKBEARD_NO_DELEGATE !== '1') {
      const delegated = spawnSync(handoff.crewFlashMobBinary, ['dashboard'], {
        stdio: 'inherit',
        shell: false,
      });
      if (delegated.status === 0) {
        process.exit(0);
      }
    }
    process.stdout.write(`${MIGRATION_NOTICE}\n`);
  } else {
    process.stdout.write(`${MIGRATION_NOTICE}\n`);
  }
}

module.exports = {
  MIGRATION_NOTICE,
  MODEL_RATES_PER_M,
  computeMessageCostUsd,
  extractSessionTaskTitle,
  detectCrewDashboard,
  generateCommandCenterHtml,
  formatSummary,
  run,
};
