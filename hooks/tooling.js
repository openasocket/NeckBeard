'use strict';
// Configurable tri-state tooling policy (auto | enabled | disabled) for SlopTimize (`st`)
// and RustyGraphify graph navigation in standalone NeckBeard sessions.
// Pure filesystem / PATH checks (< 1 ms), zero network, zero shell execution, fail-closed validation.

const fs = require('fs');
const path = require('path');
const { getHomeDir, getCrewConfigDir } = require('./ensemble');

const VALID_TOOLING_MODES = new Set(['auto', 'enabled', 'disabled']);
const SAFE_BINARY_NAME_RE = /^[A-Za-z0-9._-]+$/;
const CONTROL_CHAR_RE = /[\0\r\n]/;
const MAX_CONFIG_BYTES = 32 * 1024;
const MAX_REGISTRY_BYTES = 256 * 1024;
const MAX_PROMPT_BYTES = 256 * 1024;
const MAX_PATH_ENTRIES = 128;

function normalizeToolingMode(raw, flagName = 'tooling mode', opts = {}) {
  const empty = raw === undefined || raw === null || String(raw).trim() === '';
  if (empty) {
    if (opts.requireValue) {
      throw new Error(`Invalid ${flagName}: expected auto, enabled, or disabled`);
    }
    return 'auto';
  }
  const normalized = String(raw).trim().toLowerCase();
  if (normalized === 'true' || normalized === 'on' || normalized === '1' || normalized === 'yes') {
    return 'enabled';
  }
  if (normalized === 'false' || normalized === 'off' || normalized === '0' || normalized === 'no') {
    return 'disabled';
  }
  if (!VALID_TOOLING_MODES.has(normalized)) {
    throw new Error(`Invalid ${flagName}: expected auto, enabled, or disabled`);
  }
  return normalized;
}

function getConfigBaseDir(env = process.env) {
  const safeEnv = env || process.env;
  const xdg = safeEnv.XDG_CONFIG_HOME && String(safeEnv.XDG_CONFIG_HOME).trim();
  return xdg || path.join(getHomeDir(safeEnv), '.config');
}

function getNeckbeardConfigPath(env = process.env) {
  return path.join(getConfigBaseDir(env), 'neckbeard', 'config.json');
}

function readJsonSafeNoSymlink(filePath, maxBytes) {
  if (!filePath || typeof filePath !== 'string' || CONTROL_CHAR_RE.test(filePath)) return null;
  try {
    const parentStat = fs.lstatSync(path.dirname(filePath));
    if (parentStat.isSymbolicLink() || !parentStat.isDirectory()) return null;
    const st = fs.lstatSync(filePath);
    if (st.isSymbolicLink() || !st.isFile() || st.size > maxBytes) return null;
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function validatePromptFilePath(candidate) {
  if (typeof candidate !== 'string') return null;
  const trimmed = candidate.trim();
  if (!trimmed || CONTROL_CHAR_RE.test(trimmed) || !path.isAbsolute(trimmed)) return null;
  if (!/\.md$/i.test(trimmed)) return null;
  try {
    const st = fs.lstatSync(trimmed);
    if (st.isSymbolicLink() || !st.isFile() || st.size > MAX_PROMPT_BYTES) return null;
    return trimmed;
  } catch {
    return null;
  }
}

// Pure filesystem executable probe strictly respecting env.PATH (mirrors `command -v <bin>`).
function findExecutableOnPath(binaryName, env = process.env) {
  if (typeof binaryName !== 'string' || !SAFE_BINARY_NAME_RE.test(binaryName)) return null;
  const safeEnv = env || process.env;
  const rawPath = String(safeEnv.PATH || '');
  if (!rawPath) return null;

  const isWin = process.platform === 'win32';
  const dirs = [...new Set(rawPath.split(path.delimiter).filter(Boolean))].slice(0, MAX_PATH_ENTRIES);
  const exts = isWin
    ? (safeEnv.PATHEXT ? String(safeEnv.PATHEXT).split(';').filter(Boolean) : ['.exe', '.cmd', '.bat'])
    : [''];

  for (const dir of dirs) {
    if (CONTROL_CHAR_RE.test(dir)) continue;
    for (const ext of exts) {
      const candidate = path.join(dir, isWin ? `${binaryName}${ext}` : binaryName);
      try {
        const st = fs.statSync(candidate);
        if (!st.isFile()) continue;
        if (!isWin && (st.mode & 0o111) === 0) continue;
        return candidate;
      } catch {
        continue;
      }
    }
  }
  return null;
}

function safeModeOrNull(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === '') return null;
  try {
    return normalizeToolingMode(raw);
  } catch {
    return null;
  }
}

function readPersistedToolingConfig(env = process.env) {
  const cfg = readJsonSafeNoSymlink(getNeckbeardConfigPath(env), MAX_CONFIG_BYTES);
  const tooling = cfg && cfg.tooling && typeof cfg.tooling === 'object' ? cfg.tooling : null;
  if (!tooling) {
    return {
      sloptimize: null,
      graphNavigation: null,
      sloptimizePromptPath: null,
      graphNavigationPromptPath: null,
    };
  }
  return {
    sloptimize: safeModeOrNull(tooling.sloptimize),
    graphNavigation: safeModeOrNull(tooling.graphNavigation),
    sloptimizePromptPath: validatePromptFilePath(tooling.sloptimizePromptPath),
    graphNavigationPromptPath: validatePromptFilePath(tooling.graphNavigationPromptPath),
  };
}

function readCrewRegistryTooling(env = process.env) {
  const regPath = path.join(getCrewConfigDir(env), 'registry.json');
  const reg = readJsonSafeNoSymlink(regPath, MAX_REGISTRY_BYTES);
  const execModel = reg && reg.executiveModel && typeof reg.executiveModel === 'object' ? reg.executiveModel : null;
  const ti = execModel && execModel.toolingIntegration && typeof execModel.toolingIntegration === 'object'
    ? execModel.toolingIntegration
    : null;
  return {
    sloptimize: safeModeOrNull(ti && ti.sloptimize),
    graphNavigation: safeModeOrNull(ti && ti.graphNavigation),
    sloptimizePromptPath: validatePromptFilePath(
      (execModel && execModel.sloptimizePromptPath) || (ti && ti.sloptimizePromptPath)
    ),
    graphNavigationPromptPath: validatePromptFilePath(
      (execModel && execModel.graphNavigationPromptPath) || (ti && ti.graphNavigationPromptPath)
    ),
  };
}

function resolveToolingInstallOptions(options = {}, env = process.env) {
  const safeEnv = env || process.env;
  const stDisabledEnv = String(safeEnv.ST_DISABLED || '').trim() === '1';

  let sloptimize;
  if (options.sloptimizeMode !== undefined) {
    sloptimize = normalizeToolingMode(options.sloptimizeMode, '--sloptimize', { requireValue: true });
  } else if (safeEnv.CREW_SLOPTIMIZE_MODE !== undefined && String(safeEnv.CREW_SLOPTIMIZE_MODE).trim() !== '') {
    sloptimize = normalizeToolingMode(safeEnv.CREW_SLOPTIMIZE_MODE, 'CREW_SLOPTIMIZE_MODE');
  } else if (stDisabledEnv) {
    sloptimize = 'disabled';
  } else {
    sloptimize = 'auto';
  }

  let graphNavigation;
  if (options.graphNavigationMode !== undefined) {
    graphNavigation = normalizeToolingMode(options.graphNavigationMode, '--graph-nav', { requireValue: true });
  } else if (safeEnv.CREW_GRAPH_NAVIGATION_MODE !== undefined && String(safeEnv.CREW_GRAPH_NAVIGATION_MODE).trim() !== '') {
    graphNavigation = normalizeToolingMode(safeEnv.CREW_GRAPH_NAVIGATION_MODE, 'CREW_GRAPH_NAVIGATION_MODE');
  } else {
    graphNavigation = 'auto';
  }

  const registry = readCrewRegistryTooling(safeEnv);
  const sloptimizePromptPath = sloptimize === 'disabled'
    ? null
    : (validatePromptFilePath(safeEnv.CREW_SLOPTIMIZE_PROMPT) || registry.sloptimizePromptPath || null);
  const graphNavigationPromptPath = graphNavigation === 'disabled'
    ? null
    : (validatePromptFilePath(safeEnv.CREW_GRAPH_NAVIGATION_PROMPT) || registry.graphNavigationPromptPath || null);

  return {
    sloptimize,
    graphNavigation,
    sloptimizePromptPath,
    graphNavigationPromptPath,
  };
}

function persistToolingConfig(tooling, env = process.env, opts = {}) {
  const safeEnv = env || process.env;
  const dryRun = Boolean(opts.dryRun);
  const sloptimize = normalizeToolingMode(tooling && tooling.sloptimize, '--sloptimize');
  const graphNavigation = normalizeToolingMode(tooling && tooling.graphNavigation, '--graph-nav');
  const configBase = getConfigBaseDir(safeEnv);
  const nbDir = path.join(configBase, 'neckbeard');
  const configPath = path.join(nbDir, 'config.json');

  const nextTooling = { sloptimize, graphNavigation };
  if (sloptimize !== 'disabled') {
    const validPrompt = validatePromptFilePath(tooling && tooling.sloptimizePromptPath);
    if (validPrompt) nextTooling.sloptimizePromptPath = validPrompt;
  }
  if (graphNavigation !== 'disabled') {
    const validPrompt = validatePromptFilePath(tooling && tooling.graphNavigationPromptPath);
    if (validPrompt) nextTooling.graphNavigationPromptPath = validPrompt;
  }

  if (dryRun) {
    return {
      persisted: false,
      dryRun: true,
      configPath,
      tooling: nextTooling,
      action: `would persist to ${configPath}`,
    };
  }

  for (const checkPath of [configBase, nbDir, configPath]) {
    try {
      const st = fs.lstatSync(checkPath);
      if (st.isSymbolicLink()) {
        throw new Error(`Refusing symlink target in NeckBeard config: ${checkPath}`);
      }
    } catch (err) {
      if (err && /Refusing symlink/.test(err.message)) throw err;
    }
  }

  const existing = readJsonSafeNoSymlink(configPath, MAX_CONFIG_BYTES) || {};
  const merged = { ...existing, tooling: nextTooling };

  fs.mkdirSync(nbDir, { recursive: true, mode: 0o700 });
  const suffix = `${process.pid}.${Date.now().toString(36)}.${Math.random().toString(36).slice(2, 8)}`;
  const tmpFile = `${configPath}.${suffix}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(merged, null, 2) + '\n', { mode: 0o600 });
  fs.renameSync(tmpFile, configPath);

  return {
    persisted: true,
    dryRun: false,
    configPath,
    tooling: nextTooling,
    action: `saved to ${configPath}`,
  };
}

function resolveRuntimeMode(envValue, persistedValue, registryValue) {
  if (envValue !== undefined && String(envValue).trim() !== '') {
    const parsed = safeModeOrNull(envValue);
    // Fail closed on unrecognized runtime env mode rather than enabling unintended prefixing.
    return parsed || 'disabled';
  }
  if (persistedValue) return persistedValue;
  if (registryValue) return registryValue;
  return 'auto';
}

function hasRegularNonSymlinkFile(filePath) {
  try {
    const st = fs.lstatSync(filePath);
    return !st.isSymbolicLink() && st.isFile();
  } catch {
    return false;
  }
}

function resolveToolingRuntime(cwd = process.cwd(), env = process.env) {
  const safeEnv = env || process.env;
  const safeCwd = cwd || process.cwd();
  const persisted = readPersistedToolingConfig(safeEnv);
  const registry = readCrewRegistryTooling(safeEnv);

  const sloptimizeMode = resolveRuntimeMode(
    safeEnv.CREW_SLOPTIMIZE_MODE,
    persisted.sloptimize,
    registry.sloptimize
  );
  const graphNavigationMode = resolveRuntimeMode(
    safeEnv.CREW_GRAPH_NAVIGATION_MODE,
    persisted.graphNavigation,
    registry.graphNavigation
  );

  const stBinary = findExecutableOnPath('st', safeEnv);
  const rustygraphifyBinary = findExecutableOnPath('rustygraphify', safeEnv);

  const graphFile = path.join(safeCwd, 'rustygraphify-out', 'graph.json');
  const hasLocalGraph = hasRegularNonSymlinkFile(graphFile);
  let hasSlopConfig = Boolean(safeEnv.SLOP_SERVER_URL && String(safeEnv.SLOP_SERVER_URL).trim());
  if (!hasSlopConfig) {
    try {
      const st = fs.lstatSync(path.join(safeCwd, '.sloptimize'));
      hasSlopConfig = !st.isSymbolicLink();
    } catch {
      hasSlopConfig = false;
    }
  }

  const stDisabledEnv = String(safeEnv.ST_DISABLED || '').trim() === '1';
  const stDisabledFlag = String(safeEnv.CREW_SLOPTIMIZE_ENABLED || '').trim() === '0';
  const stForcedEnabled = String(safeEnv.CREW_SLOPTIMIZE_ENABLED || '').trim() === '1';
  const sloptimizeDisabled = sloptimizeMode === 'disabled' || stDisabledEnv || stDisabledFlag;
  const sloptimizeVerified = Boolean(stBinary) || stForcedEnabled;
  const sloptimizeActive = !sloptimizeDisabled && sloptimizeVerified;
  const sloptimizeReason = stDisabledEnv
    ? 'st_disabled_env'
    : sloptimizeDisabled
      ? 'disabled'
      : sloptimizeActive
        ? 'verified'
        : 'st_absent';
  const sloptimizePromptPath = sloptimizeActive
    ? (validatePromptFilePath(safeEnv.CREW_SLOPTIMIZE_PROMPT) || registry.sloptimizePromptPath || persisted.sloptimizePromptPath || null)
    : null;

  const graphDisabledFlag = String(safeEnv.CREW_GRAPH_NAVIGATION_ENABLED || '').trim() === '0';
  const graphForcedEnabled = String(safeEnv.CREW_GRAPH_NAVIGATION_ENABLED || '').trim() === '1';
  const graphDisabled = graphNavigationMode === 'disabled' || graphDisabledFlag;
  const hasGraphTool = Boolean(stBinary || rustygraphifyBinary);
  const hasRepoGraph = hasLocalGraph || hasSlopConfig;
  const graphVerified = (hasGraphTool && hasRepoGraph) || graphForcedEnabled;
  const graphActive = !graphDisabled && graphVerified;
  const graphReason = graphDisabled
    ? 'disabled'
    : graphActive
      ? 'verified'
      : !hasGraphTool
        ? 'tools_absent'
        : 'repo_unconfigured';
  const graphPromptPath = graphActive
    ? (validatePromptFilePath(safeEnv.CREW_GRAPH_NAVIGATION_PROMPT) || registry.graphNavigationPromptPath || persisted.graphNavigationPromptPath || null)
    : null;

  return {
    sloptimize: {
      mode: sloptimizeMode,
      active: sloptimizeActive,
      disabled: sloptimizeDisabled,
      reason: sloptimizeReason,
      binary: stBinary,
      promptPath: sloptimizePromptPath,
    },
    graphNavigation: {
      mode: graphNavigationMode,
      active: graphActive,
      disabled: graphDisabled,
      reason: graphReason,
      stBinary,
      rustygraphifyBinary,
      hasLocalGraph,
      promptPath: graphPromptPath,
    },
  };
}

function formatToolingContext(runtime) {
  if (!runtime || typeof runtime !== 'object') return '';
  const parts = [];
  const st = runtime.sloptimize;
  const gn = runtime.graphNavigation;

  if (st) {
    if (st.active) {
      parts.push('st=active (use st; lazy-load $CREW_SLOPTIMIZE_PROMPT / prompts/sloptimize.md)');
    } else if (st.disabled) {
      parts.push('st=disabled (ordinary cmds; zero st prefix)');
    } else if (st.mode === 'enabled') {
      parts.push('st=absent (ordinary cmds; zero st prefix)');
    }
  }

  if (gn) {
    if (gn.active) {
      parts.push('graph-nav=active (lazy-load $CREW_GRAPH_NAVIGATION_PROMPT / prompts/graph-navigation.md)');
    } else if (gn.disabled) {
      parts.push('graph-nav=disabled (ordinary search/reads)');
    }
  }

  return parts.length > 0 ? `Tooling: ${parts.join(' · ')}` : '';
}

module.exports = {
  VALID_TOOLING_MODES,
  normalizeToolingMode,
  getConfigBaseDir,
  getNeckbeardConfigPath,
  validatePromptFilePath,
  findExecutableOnPath,
  readPersistedToolingConfig,
  readCrewRegistryTooling,
  resolveToolingInstallOptions,
  persistToolingConfig,
  resolveToolingRuntime,
  formatToolingContext,
};
