'use strict';
// Zero-dependency helper for reversible Antigravity CLI 1x skills mode vs 4x custom-agents mode.
// Keeps repo agents/*.md intact; toggles ONLY the installed Antigravity plugin dir and ~/.gemini/GEMINI.md.

const fs = require('fs');
const path = require('path');

const CONTROL_CHAR_RE = /[\0\r\n]/;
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

function inspectPathNoSymlink(targetPath) {
  try {
    const st = fs.lstatSync(targetPath);
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing symlink target: ${targetPath}`);
    }
    return st;
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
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

function applyAntigravityPluginMode(pluginDir, mode = 'skills') {
  assertValidPathArg(pluginDir, 'pluginDir');
  const normalizedMode = mode === undefined
    ? 'skills'
    : normalizeAntigravityMode(mode, 'mode', { requireValue: true });

  const pluginStat = inspectPathNoSymlink(pluginDir);
  if (!pluginStat) {
    return { mode: normalizedMode, changed: false, state: 'missing', pluginDir };
  }
  if (!pluginStat.isDirectory()) {
    throw new Error(`Expected directory at ${pluginDir}`);
  }

  const agentsDir = path.join(pluginDir, 'agents');
  const disabledDir = path.join(pluginDir, 'agents.disabled');

  const agentsStat = inspectPathNoSymlink(agentsDir);
  const disabledStat = inspectPathNoSymlink(disabledDir);

  if (agentsStat && !agentsStat.isDirectory()) {
    throw new Error(`Expected directory at ${agentsDir}`);
  }
  if (disabledStat && !disabledStat.isDirectory()) {
    throw new Error(`Expected directory at ${disabledDir}`);
  }

  if (normalizedMode === 'skills') {
    if (agentsStat) {
      fs.cpSync(agentsDir, disabledDir, { recursive: true, force: true, dereference: false });
      fs.rmSync(agentsDir, { recursive: true, force: true });
      return { mode: 'skills', changed: true, state: 'disabled', pluginDir, agentsDir, disabledDir };
    }
    return {
      mode: 'skills',
      changed: false,
      state: disabledStat ? 'disabled' : 'none',
      pluginDir,
      agentsDir,
      disabledDir,
    };
  }

  if (disabledStat) {
    fs.cpSync(disabledDir, agentsDir, { recursive: true, force: true, dereference: false });
    fs.rmSync(disabledDir, { recursive: true, force: true });
    return { mode: 'agents', changed: true, state: 'enabled', pluginDir, agentsDir, disabledDir };
  }
  return {
    mode: 'agents',
    changed: false,
    state: agentsStat ? 'enabled' : 'none',
    pluginDir,
    agentsDir,
    disabledDir,
  };
}

function writeFileAtomicSameDir(dirPath, targetPath, content, mode = 0o644) {
  const tmpFile = path.join(
    dirPath,
    `.${path.basename(targetPath)}.${process.pid}.${Date.now().toString(36)}.${Math.random().toString(36).slice(2, 8)}.tmp`
  );
  try {
    fs.writeFileSync(tmpFile, content, { encoding: 'utf8', mode });
    fs.renameSync(tmpFile, targetPath);
  } catch (err) {
    try {
      fs.rmSync(tmpFile, { force: true });
    } catch {}
    throw err;
  }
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
  const trimmedEnd = existing.replace(/\s+$/, '');
  return (trimmedEnd ? trimmedEnd + '\n\n' : '') + block + '\n';
}

function removeFencedBlock(existing) {
  const startIdx = existing.indexOf(RULE_START);
  const endIdx = startIdx !== -1 ? existing.indexOf(RULE_END, startIdx + RULE_START.length) : -1;
  if (startIdx === -1 || endIdx === -1) {
    return existing;
  }
  const beforeClean = existing.slice(0, startIdx).replace(/(?:\r?\n[ \t]*)+$/, '');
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

  const dirStat = inspectPathNoSymlink(geminiDir);
  if (dirStat && !dirStat.isDirectory()) {
    throw new Error(`Expected directory at ${geminiDir}`);
  }
  const fileStat = inspectPathNoSymlink(geminiMd);
  if (fileStat && !fileStat.isFile()) {
    throw new Error(`Expected regular file at ${geminiMd}`);
  }

  if (normalizedMode === 'skills') {
    fs.mkdirSync(geminiDir, { recursive: true });
    const existing = fileStat ? fs.readFileSync(geminiMd, 'utf8') : '';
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
  const existing = fs.readFileSync(geminiMd, 'utf8');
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
