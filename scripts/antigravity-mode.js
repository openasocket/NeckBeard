'use strict';
// Zero-dependency helper for reversible Antigravity CLI 1x skills mode vs 4x custom-agents mode.
// Keeps repo agents/*.md intact; toggles ONLY the installed Antigravity plugin dir and ~/.gemini/GEMINI.md.

const fs = require('fs');
const path = require('path');
const {
  assertNotSymlinkIfExists,
  assertNoAncestorSymlinks,
  assertNoSymlinksInTree,
  readRegularFileBounded,
  readJsonObjectBounded,
  writeAtomicNoFollow,
  copyTreeSafe,
} = require('../lib/fs-safe');

const CONTROL_CHAR_RE = /[\0\r\n]/;
const MAX_GEMINI_MD_BYTES = 1024 * 1024;
const MAX_MANIFEST_BYTES = 256 * 1024;
const RULE_START = '<!-- crew-antigravity-1x:start -->';
const RULE_END = '<!-- crew-antigravity-1x:end -->';

const SKILLS_ALIASES = new Set(['skills', 'skill', '1x', 'off', 'disabled', 'false', '0']);
const AGENTS_ALIASES = new Set(['agents', 'agent', 'custom', '4x', 'on', 'enabled', 'true', '1']);

const ANTIGRAVITY_1X_RULE_BLOCK = [
  RULE_START,
  '# Antigravity 1x Quota Mode (Crew / NeckBeard)',
  '',
  '- **Never use `define_subagent` or custom plugin agents on Antigravity** (Antigravity CLI >= 1.5.17 applies a 4x quota multiplier to custom agents).',
  '- Run persona workflows **inline via skills**, or delegate with built-in `research` / `self` subagents instructed to read `~/.gemini/config/plugins/<persona>/agents.disabled/<role>.md` or `skills/<skill>/SKILL.md`.',
  '- Reversible anytime: re-run `node scripts/install-all.js --antigravity-mode=agents` (or set `CREW_ANTIGRAVITY_MODE=agents`) to restore native custom plugin agents.',
  RULE_END,
].join('\n');

function assertValidPathArg(targetPath, label) {
  if (typeof targetPath !== 'string' || !targetPath.trim() || CONTROL_CHAR_RE.test(targetPath)) {
    throw new Error(`Invalid ${label}: expected a valid filesystem path`);
  }
}

function normalizeAntigravityMode(raw, flagName = '--antigravity-mode', opts = {}) {
  const empty = raw === undefined || raw === null || String(raw).trim() === '';
  if (empty) {
    if (opts && opts.requireValue) {
      throw new Error(`Invalid ${flagName}: expected skills or agents`);
    }
    return 'skills';
  }
  const normalized = String(raw).trim().toLowerCase();
  if (SKILLS_ALIASES.has(normalized)) return 'skills';
  if (AGENTS_ALIASES.has(normalized)) return 'agents';
  throw new Error(`Invalid ${flagName}: expected skills or agents`);
}

function resolveAntigravityMode(options = {}, env = process.env) {
  const safeOptions = options && typeof options === 'object' ? options : {};
  const safeEnv = env && typeof env === 'object' ? env : {};

  if (safeOptions.antigravityMode !== undefined) {
    return normalizeAntigravityMode(safeOptions.antigravityMode, '--antigravity-mode', { requireValue: true });
  }
  if (safeEnv.CREW_ANTIGRAVITY_MODE !== undefined && String(safeEnv.CREW_ANTIGRAVITY_MODE).trim() !== '') {
    return normalizeAntigravityMode(safeEnv.CREW_ANTIGRAVITY_MODE, 'CREW_ANTIGRAVITY_MODE', { requireValue: true });
  }
  return 'skills';
}

function reconcilePluginManifests(pluginDir, mode, hasActiveAgents, dryRun = false) {
  const manifestPaths = [
    path.join(pluginDir, 'plugin.json'),
    path.join(pluginDir, '.cursor-plugin', 'plugin.json'),
  ];
  const manifestsUpdated = [];

  for (const manifestPath of manifestPaths) {
    assertNoAncestorSymlinks(manifestPath, 'plugin manifest', pluginDir);
    const manifestStat = assertNotSymlinkIfExists(manifestPath, 'plugin manifest');
    if (!manifestStat) continue;

    const manifest = readJsonObjectBounded(manifestPath, MAX_MANIFEST_BYTES, 'plugin manifest', pluginDir);
    let dirty = false;

    if (mode === 'skills' && !hasActiveAgents) {
      if (Object.prototype.hasOwnProperty.call(manifest, 'agents')) {
        delete manifest.agents;
        dirty = true;
      }
    } else if (mode === 'agents' && hasActiveAgents) {
      if (manifest.agents !== './agents') {
        manifest.agents = './agents';
        dirty = true;
      }
    }

    if (dirty) {
      manifestsUpdated.push(manifestPath);
      if (!dryRun) {
        writeAtomicNoFollow(
          manifestPath,
          JSON.stringify(manifest, null, 2) + '\n',
          'plugin manifest',
          0o644,
          pluginDir
        );
      }
    }
  }

  return manifestsUpdated;
}

function applyAntigravityPluginMode(pluginDir, mode = 'skills', opts = {}) {
  assertValidPathArg(pluginDir, 'pluginDir');
  const normalizedMode = mode === undefined
    ? 'skills'
    : normalizeAntigravityMode(mode, 'mode', { requireValue: true });
  const dryRun = Boolean(opts && opts.dryRun);

  assertNoAncestorSymlinks(pluginDir, 'pluginDir');
  const pluginStat = assertNotSymlinkIfExists(pluginDir, 'pluginDir');
  if (!pluginStat) {
    return {
      mode: normalizedMode,
      changed: false,
      state: 'missing',
      action: 'missing',
      pluginDir,
      manifestsUpdated: [],
    };
  }
  if (!pluginStat.isDirectory()) {
    throw new Error(`Expected directory at ${pluginDir}`);
  }

  const agentsDir = path.join(pluginDir, 'agents');
  const disabledDir = path.join(pluginDir, 'agents.disabled');

  const agentsStat = assertNotSymlinkIfExists(agentsDir, 'agents directory');
  const disabledStat = assertNotSymlinkIfExists(disabledDir, 'agents.disabled directory');

  if (agentsStat && !agentsStat.isDirectory()) {
    throw new Error(`Expected directory at ${agentsDir}`);
  }
  if (disabledStat && !disabledStat.isDirectory()) {
    throw new Error(`Expected directory at ${disabledDir}`);
  }

  // Fail closed on any nested symlink in either source or destination tree before copying or swapping.
  assertNoSymlinksInTree(agentsDir, 'agents directory');
  assertNoSymlinksInTree(disabledDir, 'agents.disabled directory');

  let dirChanged = false;
  let state;
  let hasActiveAgents;

  if (normalizedMode === 'skills') {
    if (agentsStat) {
      if (!dryRun) {
        copyTreeSafe(agentsDir, disabledDir, {
          label: 'agents.disabled directory',
          stopDir: pluginDir,
        });
        fs.rmSync(agentsDir, { recursive: true, force: true });
      }
      dirChanged = true;
      state = 'disabled';
    } else {
      state = disabledStat ? 'disabled' : 'none';
    }
    hasActiveAgents = false;
  } else {
    if (disabledStat) {
      if (!dryRun) {
        copyTreeSafe(disabledDir, agentsDir, {
          label: 'agents directory',
          stopDir: pluginDir,
        });
        fs.rmSync(disabledDir, { recursive: true, force: true });
      }
      dirChanged = true;
      state = 'enabled';
    } else {
      state = agentsStat ? 'enabled' : 'none';
    }
    hasActiveAgents = Boolean(disabledStat || agentsStat);
  }

  const manifestsUpdated = reconcilePluginManifests(pluginDir, normalizedMode, hasActiveAgents, dryRun);
  const manifestChanged = manifestsUpdated.length > 0;
  const changed = dirChanged || manifestChanged;

  return {
    mode: normalizedMode,
    changed,
    state,
    action: state,
    pluginDir,
    agentsDir,
    disabledDir,
    manifestsUpdated,
  };
}

function writeFileAtomicSameDir(_dirPath, targetPath, content, mode = 0o644) {
  return writeAtomicNoFollow(targetPath, content, path.basename(targetPath) || 'file', mode);
}

function trimTrailingBlankLines(str) {
  let end = str.length;
  while (end > 0) {
    let i = end;
    while (i > 0 && (str[i - 1] === ' ' || str[i - 1] === '\t')) i -= 1;
    if (i > 0 && str[i - 1] === '\n') {
      i -= 1;
      if (i > 0 && str[i - 1] === '\r') i -= 1;
      end = i;
    } else {
      break;
    }
  }
  return str.slice(0, end);
}

function upsertFencedBlock(existing, block) {
  const startIdx = existing.indexOf(RULE_START);
  const endIdx = startIdx !== -1 ? existing.indexOf(RULE_END, startIdx + RULE_START.length) : -1;
  if (startIdx !== -1 && endIdx !== -1) {
    return existing.slice(0, startIdx) + block + existing.slice(endIdx + RULE_END.length);
  }
  if (!existing) {
    return block + '\n';
  }
  const trimmedEnd = existing.trimEnd();
  return (trimmedEnd ? trimmedEnd + '\n\n' : '') + block + '\n';
}

function removeFencedBlock(existing) {
  const startIdx = existing.indexOf(RULE_START);
  const endIdx = startIdx !== -1 ? existing.indexOf(RULE_END, startIdx + RULE_START.length) : -1;
  if (startIdx === -1 || endIdx === -1) {
    return existing;
  }
  const beforeClean = trimTrailingBlankLines(existing.slice(0, startIdx));
  const afterClean = existing.slice(endIdx + RULE_END.length).replace(/^(?:[ \t]*\r?\n)+/, '');
  if (!beforeClean && !afterClean) return '';
  if (!beforeClean) return afterClean;
  if (!afterClean) return beforeClean + '\n';
  return beforeClean + '\n\n' + afterClean;
}

function syncAntigravityGlobalRule(home, mode = 'skills') {
  assertValidPathArg(home, 'home');
  const normalizedMode = mode === undefined
    ? 'skills'
    : normalizeAntigravityMode(mode, 'mode', { requireValue: true });

  const geminiDir = path.join(home, '.gemini');
  const geminiMd = path.join(geminiDir, 'GEMINI.md');

  assertNoAncestorSymlinks(geminiDir, 'Antigravity config dir');
  const dirStat = assertNotSymlinkIfExists(geminiDir, 'Antigravity config dir');
  if (dirStat && !dirStat.isDirectory()) {
    throw new Error(`Expected directory at ${geminiDir}`);
  }
  assertNoAncestorSymlinks(geminiMd, 'GEMINI.md');
  const fileStat = assertNotSymlinkIfExists(geminiMd, 'GEMINI.md');
  if (fileStat && !fileStat.isFile()) {
    throw new Error(`Expected regular file at ${geminiMd}`);
  }

  if (normalizedMode === 'skills') {
    fs.mkdirSync(geminiDir, { recursive: true });
    const existing = fileStat ? readRegularFileBounded(geminiMd, MAX_GEMINI_MD_BYTES, 'GEMINI.md') : '';
    const next = upsertFencedBlock(existing, ANTIGRAVITY_1X_RULE_BLOCK);
    if (fileStat && existing === next) {
      return { mode: 'skills', changed: false, path: geminiMd };
    }
    const fileMode = fileStat ? fileStat.mode & 0o777 : 0o644;
    writeFileAtomicSameDir(geminiDir, geminiMd, next, fileMode);
    return { mode: 'skills', changed: true, path: geminiMd };
  }

  if (!fileStat) {
    return { mode: 'agents', changed: false, path: geminiMd };
  }
  const existing = readRegularFileBounded(geminiMd, MAX_GEMINI_MD_BYTES, 'GEMINI.md');
  const next = removeFencedBlock(existing);
  if (existing === next) {
    return { mode: 'agents', changed: false, path: geminiMd };
  }
  writeFileAtomicSameDir(geminiDir, geminiMd, next, fileStat.mode & 0o777);
  return { mode: 'agents', changed: true, path: geminiMd };
}

module.exports = {
  RULE_START,
  RULE_END,
  ANTIGRAVITY_1X_RULE_BLOCK,
  normalizeAntigravityMode,
  resolveAntigravityMode,
  applyAntigravityPluginMode,
  syncAntigravityGlobalRule,
};
