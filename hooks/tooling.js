'use strict';
// Configurable tri-state tooling policy (auto | enabled | disabled) for SlopTimize (`st`)
// and standalone CrewGraph (`crew-graph`, with read-only legacy `propeller-graph` /
// `rustygraphify` fallback) + Option A solo-persona to CrewFlashMob graph ownership handoff.
// Pure filesystem / PATH checks (< 1 ms) at SessionStart, zero network, fail-closed validation.

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { getHomeDir, getCrewConfigDir } = require('./ensemble');
const {
  assertNoAncestorSymlinks,
  assertNotSymlinkIfExists,
  filterWindowsPathext,
  isPlainObject,
  readRegularFileBounded,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');

const VALID_TOOLING_MODES = new Set(['auto', 'enabled', 'disabled']);
const SAFE_BINARY_NAME_RE = /^[A-Za-z0-9._-]+$/;
const CONTROL_CHAR_RE = /[\0\r\n]/;
const OWNER_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const MAX_CONFIG_BYTES = 32 * 1024;
const MAX_REGISTRY_BYTES = 256 * 1024;
const MAX_PROMPT_BYTES = 256 * 1024;
const MAX_OWNER_FILE_BYTES = 16 * 1024;
const MAX_CODE_GRAPH_BYTES = 16 * 1024 * 1024;
const MAX_PATH_ENTRIES = 128;
const DEFAULT_GRAPH_BUILD_TIMEOUT_MS = 60000;

const FLASHMOB_OWNER = 'crew-flashmob';
const NECKBEARD_OWNER = 'neckbeard';
const CREW_GRAPH_BINARY = 'crew-graph';
const CREW_GRAPH_REPO = 'openasocket/crew-graph';
const CREW_GRAPH_REPO_URL = `https://github.com/${CREW_GRAPH_REPO}`;
const CREW_GRAPH_STORE_REL = '.crew/graph.json';
const LEGACY_PROPELLER_STORE_REL = '.propellerhead-graph/graph.json';
const LEGACY_RUSTY_STORE_REL = 'rustygraphify-out/graph.json';

const CODE_GRAPH_CANDIDATES = Object.freeze([
  Object.freeze({ relPath: CREW_GRAPH_STORE_REL, source: 'crew-graph', legacy: false }),
  Object.freeze({ relPath: LEGACY_PROPELLER_STORE_REL, source: 'propeller-graph', legacy: true }),
  Object.freeze({ relPath: LEGACY_RUSTY_STORE_REL, source: 'rustygraphify', legacy: true }),
]);

const GRAPH_SCRUBBED_ENV_KEYS = Object.freeze(new Set([
  'NODE_OPTIONS',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'LD_AUDIT',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'DYLD_FALLBACK_LIBRARY_PATH',
  'DYLD_FRAMEWORK_PATH',
  'BASH_ENV',
  'ENV',
  'PROMPT_COMMAND',
  'GIT_SSH_COMMAND',
  'GIT_EXEC_PATH',
]));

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
    const raw = readRegularFileBounded(filePath, maxBytes, 'tooling config');
    const parsed = JSON.parse(raw);
    return isPlainObject(parsed) ? parsed : null;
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
  const exts = isWin ? filterWindowsPathext(safeEnv.PATHEXT) : [''];

  for (const dir of dirs) {
    if (CONTROL_CHAR_RE.test(dir)) continue;
    for (const ext of exts) {
      const candidate = path.join(dir, isWin ? `${binaryName}${ext}` : binaryName);
      try {
        const st = fs.statSync(candidate);
        if (!st.isFile()) continue;
        if (!isWin) {
          if ((st.mode & 0o111) === 0) continue;
          fs.accessSync(candidate, fs.constants.X_OK);
        }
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

  writeAtomicNoFollow(configPath, JSON.stringify(merged, null, 2) + '\n', 'NeckBeard config', 0o600);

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

function isValidOwnerId(raw) {
  return typeof raw === 'string' && OWNER_ID_RE.test(raw.trim());
}

function scrubGraphChildEnv(env = process.env) {
  const clean = {};
  for (const [k, v] of Object.entries(env || {})) {
    if (typeof v !== 'string') continue;
    if (k.includes('\0') || v.includes('\0')) continue;
    const upper = k.toUpperCase();
    if (GRAPH_SCRUBBED_ENV_KEYS.has(upper)) continue;
    if (upper.startsWith('LD_') || upper.startsWith('DYLD_') || upper.startsWith('BASH_FUNC_')) continue;
    clean[k] = v;
  }
  return clean;
}

function resolveStopDirForCrewConfig(configDir, env = process.env) {
  const resolvedCfg = path.resolve(configDir);
  try {
    const home = getHomeDir(env);
    if (home) {
      const resolvedHome = path.resolve(home);
      if (resolvedCfg === resolvedHome || resolvedCfg.startsWith(`${resolvedHome}${path.sep}`)) {
        return resolvedHome;
      }
    }
  } catch {
    // fall through to parent directory stopDir
  }
  return path.dirname(resolvedCfg);
}

/**
 * Read `$CREW_CONFIG_DIR/graph-owner.json` fail-closed.
 * Throws on symlink tampering; returns `{ exists: false, owner: null, ownedByFlashmob: false }` when absent.
 */
function readGraphOwner(options = {}) {
  const safeEnv = options.env || process.env;
  const configDir = options.crewConfigDir
    ? path.resolve(options.crewConfigDir)
    : getCrewConfigDir(safeEnv);
  const ownerPath = path.join(configDir, 'graph-owner.json');
  const stopDir = resolveStopDirForCrewConfig(configDir, safeEnv);

  assertNoAncestorSymlinks(ownerPath, 'graph-owner.json', stopDir);
  const st = assertNotSymlinkIfExists(ownerPath, 'graph-owner.json');
  if (!st || !st.isFile()) {
    return {
      exists: false,
      owner: null,
      ownedByFlashmob: false,
      version: null,
      binary: CREW_GRAPH_BINARY,
      storePath: CREW_GRAPH_STORE_REL,
      repoUrl: CREW_GRAPH_REPO_URL,
      updatedAt: null,
      ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
    };
  }

  const raw = readRegularFileBounded(ownerPath, MAX_OWNER_FILE_BYTES, 'graph-owner.json', stopDir);
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return {
      exists: true,
      owner: null,
      ownedByFlashmob: false,
      version: null,
      binary: CREW_GRAPH_BINARY,
      storePath: CREW_GRAPH_STORE_REL,
      repoUrl: CREW_GRAPH_REPO_URL,
      updatedAt: null,
      ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
      invalid: true,
    };
  }

  const owner = isPlainObject(parsed) && isValidOwnerId(parsed.owner) ? parsed.owner.trim() : null;
  return {
    exists: true,
    owner,
    ownedByFlashmob: owner === FLASHMOB_OWNER,
    version: isPlainObject(parsed) && typeof parsed.version === 'string' ? parsed.version : null,
    binary: isPlainObject(parsed) && typeof parsed.binary === 'string' ? parsed.binary : CREW_GRAPH_BINARY,
    storePath: isPlainObject(parsed) && typeof parsed.storePath === 'string' ? parsed.storePath : CREW_GRAPH_STORE_REL,
    repoUrl: isPlainObject(parsed) && typeof parsed.repoUrl === 'string' ? parsed.repoUrl : CREW_GRAPH_REPO_URL,
    updatedAt: isPlainObject(parsed) && typeof parsed.updatedAt === 'string' ? parsed.updatedAt : null,
    ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
  };
}

function isRegularExecutableNoSymlink(candidatePath, platform = process.platform) {
  if (typeof candidatePath !== 'string' || !candidatePath.trim() || CONTROL_CHAR_RE.test(candidatePath)) {
    return false;
  }
  try {
    const resolved = path.resolve(candidatePath);
    const st = fs.lstatSync(resolved);
    if (st.isSymbolicLink() || !st.isFile()) return false;
    if (platform !== 'win32') {
      if ((st.mode & 0o111) === 0) return false;
      fs.accessSync(resolved, fs.constants.X_OK);
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Locate `crew-graph` on PATH and standard user bin directories (`~/.local/bin`,
 * `$CARGO_HOME/bin` / `~/.cargo/bin`, `$CREW_CONFIG_DIR/bin`).
 * Set `options.allowLegacy = true` to include read-only legacy `propeller-graph` / `rustygraphify` fallbacks.
 */
function findCrewGraphBinary(env = process.env, options = {}) {
  const safeEnv = env || process.env;
  const platform = options.platform || process.platform;
  const isWin = platform === 'win32';
  const allowLegacy = Boolean(options.allowLegacy);
  const binNames = allowLegacy
    ? [CREW_GRAPH_BINARY, 'propeller-graph', 'rustygraphify']
    : [CREW_GRAPH_BINARY];

  for (const name of binNames) {
    const onPath = findExecutableOnPath(name, safeEnv);
    if (onPath) return onPath;
  }

  const extraDirs = [];
  const seen = new Set();
  const addDir = (d) => {
    if (typeof d !== 'string' || !d.trim() || CONTROL_CHAR_RE.test(d)) return;
    const resolved = path.resolve(d.trim());
    if (!seen.has(resolved)) {
      seen.add(resolved);
      extraDirs.push(resolved);
    }
  };

  try {
    const home = getHomeDir(safeEnv);
    if (home) {
      addDir(path.join(home, '.local', 'bin'));
      const cargoHome = typeof safeEnv.CARGO_HOME === 'string' && safeEnv.CARGO_HOME.trim()
        ? safeEnv.CARGO_HOME.trim()
        : path.join(home, '.cargo');
      addDir(path.join(cargoHome, 'bin'));
    }
  } catch {
    // ignore missing home
  }
  try {
    addDir(path.join(getCrewConfigDir(safeEnv), 'bin'));
  } catch {
    // ignore missing crew config dir
  }

  const exts = isWin ? filterWindowsPathext(safeEnv.PATHEXT) : [''];
  for (const name of binNames) {
    for (const dir of extraDirs) {
      for (const ext of exts) {
        const candidate = path.join(dir, isWin ? `${name}${ext}` : name);
        if (isRegularExecutableNoSymlink(candidate, platform)) {
          return candidate;
        }
      }
    }
  }
  return null;
}

/**
 * Discover a local code graph in Option A precedence order:
 *   1. `.crew/graph.json` (`crew-graph`)
 *   2. `.propellerhead-graph/graph.json` (read-only legacy `propeller-graph`)
 *   3. `rustygraphify-out/graph.json` (read-only legacy `rustygraphify`)
 * Rejects ancestor and leaf symlinks inside `cwd` fail-closed.
 */
function findLocalCodeGraph(cwd = process.cwd()) {
  const resolvedCwd = path.resolve(cwd || process.cwd());
  for (const cand of CODE_GRAPH_CANDIDATES) {
    const fullPath = path.join(resolvedCwd, ...cand.relPath.split('/'));
    try {
      assertNoAncestorSymlinks(fullPath, cand.relPath, resolvedCwd);
      if (hasRegularNonSymlinkFile(fullPath)) {
        return {
          relPath: cand.relPath,
          fullPath,
          source: cand.source,
          legacy: cand.legacy,
        };
      }
    } catch {
      // Fail closed on symlink tampering in ancestor/leaf path; never follow symlinks.
      continue;
    }
  }
  return null;
}

/**
 * Parse a local code-graph JSON file fail-closed (no symlink traversal, bounded bytes).
 * Supports `crew.code-graph.v1`, `propellerhead.code-graph.v1` (`nodes[].file`, `edges[].from/to`),
 * and read-only legacy `rustygraphify` (`nodes[].source_file`, `links[]`/`edges[]` `source`/`target`).
 */
function parseCodeGraph(graphPath, options = {}) {
  const maxBytes = Number.isInteger(options.maxBytes) && options.maxBytes > 0
    ? Math.min(options.maxBytes, MAX_CODE_GRAPH_BYTES)
    : MAX_CODE_GRAPH_BYTES;
  const stopDir = options.repoRoot ? path.resolve(options.repoRoot) : null;
  const resolvedPath = assertNoAncestorSymlinks(graphPath, 'code graph', stopDir);
  const raw = readRegularFileBounded(resolvedPath, maxBytes, 'code graph', stopDir);

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Invalid code graph JSON at ${resolvedPath}: ${err.message}`);
  }
  if (!isPlainObject(parsed)) {
    throw new Error(`Invalid code graph at ${resolvedPath}: expected JSON object`);
  }

  const schema = typeof parsed.schema === 'string' ? parsed.schema.trim() : null;
  const owner = isValidOwnerId(parsed.owner) ? parsed.owner.trim() : null;
  const rawNodes = Array.isArray(parsed.nodes) ? parsed.nodes : [];
  const rawEdges = Array.isArray(parsed.edges)
    ? parsed.edges
    : Array.isArray(parsed.links)
      ? parsed.links
      : [];

  const nodes = [];
  for (const rawNode of rawNodes) {
    if (!isPlainObject(rawNode)) continue;
    const file =
      (typeof rawNode.file === 'string' && rawNode.file.trim()) ||
      (typeof rawNode.source_file === 'string' && rawNode.source_file.trim()) ||
      (typeof rawNode.path === 'string' && rawNode.path.trim()) ||
      (typeof rawNode.id === 'string' && rawNode.id.trim()) ||
      '';
    const id = (typeof rawNode.id === 'string' && rawNode.id.trim()) || file;
    if (!id) continue;
    nodes.push({
      id,
      file: file || id,
      language: typeof rawNode.language === 'string' ? rawNode.language : null,
    });
  }

  const edges = [];
  for (const rawEdge of rawEdges) {
    if (!isPlainObject(rawEdge)) continue;
    const from =
      (typeof rawEdge.from === 'string' && rawEdge.from.trim()) ||
      (typeof rawEdge.source === 'string' && rawEdge.source.trim()) ||
      '';
    const to =
      (typeof rawEdge.to === 'string' && rawEdge.to.trim()) ||
      (typeof rawEdge.target === 'string' && rawEdge.target.trim()) ||
      '';
    if (!from || !to || from === to) continue;
    const relation =
      typeof rawEdge.relation === 'string' && rawEdge.relation.trim()
        ? rawEdge.relation.trim()
        : 'imports';
    const weight = typeof rawEdge.weight === 'number' && Number.isFinite(rawEdge.weight)
      ? rawEdge.weight
      : 1;
    edges.push({ from, to, source: from, target: to, relation, weight });
  }

  const normalizedPosix = resolvedPath.split(path.sep).join('/');
  let sourceKind = 'rustygraphify';
  if ((schema && schema.startsWith('crew.')) || normalizedPosix.endsWith('/.crew/graph.json')) {
    sourceKind = 'crew-graph';
  } else if (
    (schema && schema.startsWith('propellerhead.')) ||
    normalizedPosix.endsWith('/.propellerhead-graph/graph.json')
  ) {
    sourceKind = 'propeller-graph';
  }

  return {
    graphPath: resolvedPath,
    schema,
    sourceKind,
    owner,
    ownedByFlashmob: owner === FLASHMOB_OWNER,
    nodes,
    edges,
    summary: isPlainObject(parsed.summary) ? parsed.summary : null,
    stats: isPlainObject(parsed.stats) ? parsed.stats : null,
  };
}

function readLocalCodeGraph(cwd = process.cwd(), options = {}) {
  const resolvedCwd = path.resolve(cwd || process.cwd());
  const found = findLocalCodeGraph(resolvedCwd);
  if (!found) return null;
  const parsed = parseCodeGraph(found.fullPath, { ...options, repoRoot: resolvedCwd });
  return {
    ...parsed,
    relPath: found.relPath,
    legacy: found.legacy,
  };
}

/**
 * Determine whether NeckBeard may build `.crew/graph.json` in solo mode (`--owner neckbeard --respect-owner`)
 * or must yield writes to CrewFlashMob (`crew-flashmob graph refresh`).
 */
function resolveGraphBuildPlan(cwd = process.cwd(), env = process.env, options = {}) {
  const safeEnv = env || process.env;
  const resolvedCwd = path.resolve(cwd || process.cwd());
  const globalOwner = readGraphOwner({ env: safeEnv, crewConfigDir: options.crewConfigDir });
  if (globalOwner.ownedByFlashmob) {
    return {
      deferred: true,
      owner: FLASHMOB_OWNER,
      reason: 'owned-by-crew-flashmob',
      source: 'global-owner-file',
      delegateCommand: 'crew-flashmob graph refresh',
      graphPath: CREW_GRAPH_STORE_REL,
      binary: null,
      args: [],
    };
  }

  // Also check existing `.crew/graph.json` owner field (fail-closed on symlink tampering).
  const crewGraphFull = path.join(resolvedCwd, '.crew', 'graph.json');
  assertNoAncestorSymlinks(crewGraphFull, CREW_GRAPH_STORE_REL, resolvedCwd);
  const crewGraphSt = assertNotSymlinkIfExists(crewGraphFull, CREW_GRAPH_STORE_REL);
  if (crewGraphSt && crewGraphSt.isFile()) {
    try {
      const existing = parseCodeGraph(crewGraphFull, { repoRoot: resolvedCwd });
      if (existing.ownedByFlashmob) {
        return {
          deferred: true,
          owner: FLASHMOB_OWNER,
          reason: 'owned-by-crew-flashmob',
          source: 'repo-graph-owner',
          delegateCommand: 'crew-flashmob graph refresh',
          graphPath: CREW_GRAPH_STORE_REL,
          binary: null,
          args: [],
        };
      }
    } catch {
      // Unparseable graph file falls through to solo build with --respect-owner
    }
  }

  const binary = findCrewGraphBinary(safeEnv, { allowLegacy: false, platform: options.platform });
  const args = ['build', '--json', '--owner', NECKBEARD_OWNER, '--respect-owner', '--root', resolvedCwd];
  if (options.force) args.push('--force');
  return {
    deferred: false,
    owner: NECKBEARD_OWNER,
    reason: binary ? 'solo-owner' : 'binary-absent',
    source: 'solo-persona',
    delegateCommand: null,
    graphPath: CREW_GRAPH_STORE_REL,
    binary,
    args,
  };
}

function runNeckbeardGraphBuild(options = {}) {
  const safeEnv = options.env || process.env;
  const resolvedCwd = path.resolve(options.cwd || process.cwd());
  const spawnFn = options.spawnFn || spawnSync;
  const timeoutMs = Number.isInteger(options.timeoutMs) && options.timeoutMs > 0
    ? Math.min(options.timeoutMs, 300000)
    : DEFAULT_GRAPH_BUILD_TIMEOUT_MS;

  const plan = resolveGraphBuildPlan(resolvedCwd, safeEnv, {
    crewConfigDir: options.crewConfigDir,
    force: Boolean(options.force),
    platform: options.platform,
  });

  if (plan.deferred) {
    return {
      ok: true,
      deferred: true,
      owner: plan.owner,
      reason: plan.reason,
      delegateCommand: plan.delegateCommand,
      graphPath: plan.graphPath,
    };
  }

  if (!plan.binary) {
    return {
      ok: false,
      deferred: false,
      owner: NECKBEARD_OWNER,
      binaryAvailable: false,
      graphPath: plan.graphPath,
      error: `crew-graph binary not found; install with: node scripts/install-tools.js --tools crew-graph (or cargo install --git ${CREW_GRAPH_REPO_URL}.git --locked crew-graph)`,
    };
  }

  const res = spawnFn(plan.binary, plan.args, {
    encoding: 'utf8',
    shell: false,
    env: scrubGraphChildEnv(safeEnv),
    timeout: timeoutMs,
    maxBuffer: 256 * 1024,
  });

  if (!res || res.error) {
    return {
      ok: false,
      deferred: false,
      owner: NECKBEARD_OWNER,
      binaryAvailable: true,
      graphPath: plan.graphPath,
      error: (res && res.error && res.error.message) || 'crew-graph execution failed',
    };
  }

  if (res.status !== 0) {
    return {
      ok: false,
      deferred: false,
      owner: NECKBEARD_OWNER,
      binaryAvailable: true,
      graphPath: plan.graphPath,
      exitCode: res.status,
      error: String(res.stderr || res.stdout || '').trim().slice(0, 300) || `crew-graph exited ${res.status}`,
    };
  }

  let parsed = null;
  try {
    parsed = JSON.parse(String(res.stdout || '').trim());
  } catch {
    parsed = null;
  }

  if (parsed && parsed.deferred === true) {
    return {
      ok: true,
      deferred: true,
      owner: (isValidOwnerId(parsed.owner) && parsed.owner.trim()) || FLASHMOB_OWNER,
      reason: typeof parsed.reason === 'string' ? parsed.reason : 'owned-by-crew-flashmob',
      delegateCommand: 'crew-flashmob graph refresh',
      graphPath: plan.graphPath,
    };
  }

  return {
    ok: true,
    deferred: false,
    owner: NECKBEARD_OWNER,
    binaryAvailable: true,
    graphPath: plan.graphPath,
    nodeCount: parsed && Number.isInteger(parsed.nodeCount) ? parsed.nodeCount : null,
    edgeCount: parsed && Number.isInteger(parsed.edgeCount) ? parsed.edgeCount : null,
  };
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
  const crewGraphBinary = findCrewGraphBinary(safeEnv, { allowLegacy: false });
  const propellerGraphBinary = findExecutableOnPath('propeller-graph', safeEnv);
  const rustygraphifyBinary = findExecutableOnPath('rustygraphify', safeEnv);

  const localGraph = findLocalCodeGraph(safeCwd);
  const hasLocalGraph = Boolean(localGraph);
  let graphOwner = { exists: false, owner: null, ownedByFlashmob: false };
  try {
    graphOwner = readGraphOwner({ env: safeEnv });
  } catch {
    // Fail closed if graph-owner.json is symlink-tampered; never crash SessionStart.
    graphOwner = { exists: false, owner: null, ownedByFlashmob: false, tampered: true };
  }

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
  const hasGraphTool = Boolean(stBinary || crewGraphBinary || propellerGraphBinary || rustygraphifyBinary);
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
      crewGraphBinary,
      propellerGraphBinary,
      rustygraphifyBinary,
      hasLocalGraph,
      localGraphPath: localGraph ? localGraph.relPath : null,
      localGraphSource: localGraph ? localGraph.source : null,
      graphOwner: graphOwner.owner,
      ownedByFlashmob: Boolean(graphOwner.ownedByFlashmob),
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
      if (gn.ownedByFlashmob) {
        parts.push('graph-nav=active (owner=crew-flashmob read-only; refresh via crew-flashmob graph refresh; lazy-load $CREW_GRAPH_NAVIGATION_PROMPT / prompts/graph-navigation.md)');
      } else {
        parts.push('graph-nav=active (crew-graph --owner neckbeard --respect-owner; lazy-load $CREW_GRAPH_NAVIGATION_PROMPT / prompts/graph-navigation.md)');
      }
    } else if (gn.disabled) {
      parts.push('graph-nav=disabled (ordinary search/reads)');
    }
  }

  return parts.length > 0 ? `Tooling: ${parts.join(' · ')}` : '';
}

module.exports = {
  VALID_TOOLING_MODES,
  FLASHMOB_OWNER,
  NECKBEARD_OWNER,
  CREW_GRAPH_BINARY,
  CREW_GRAPH_REPO,
  CREW_GRAPH_REPO_URL,
  CREW_GRAPH_STORE_REL,
  LEGACY_PROPELLER_STORE_REL,
  LEGACY_RUSTY_STORE_REL,
  CODE_GRAPH_CANDIDATES,
  normalizeToolingMode,
  getConfigBaseDir,
  getNeckbeardConfigPath,
  validatePromptFilePath,
  findExecutableOnPath,
  findCrewGraphBinary,
  readGraphOwner,
  findLocalCodeGraph,
  parseCodeGraph,
  readLocalCodeGraph,
  resolveGraphBuildPlan,
  runNeckbeardGraphBuild,
  readPersistedToolingConfig,
  readCrewRegistryTooling,
  resolveToolingInstallOptions,
  persistToolingConfig,
  resolveToolingRuntime,
  formatToolingContext,
};
