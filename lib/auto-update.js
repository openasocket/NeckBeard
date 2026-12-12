#!/usr/bin/env node
'use strict';
/**
 * Zero-dependency, zero-token daily (24-hour) solo auto-update checker &
 * CLI-harness updater for NeckBeard (`openasocket/NeckBeard`).
 *
 * - Defers cleanly to CrewFlashMob (`status: "deferred_to_flashmob"`) when
 *   `$CREW_CONFIG_DIR/registry/personas/flashmob.json` exists AND CrewFlashMob's
 *   8-hour persona auto-updater is not disabled in `$CREW_CONFIG_DIR/auto-update.json`
 *   or via env kill-switches.
 * - Persists solo state atomically (`0o600`, symlink fail-closed via `lstatSync`)
 *   in `$CREW_CONFIG_DIR/auto-update/neckbeard.json` with an exclusive `wx`
 *   lockfile (`neckbeard.lock`, 5-minute stale guard).
 * - Default cadence: `DEFAULT_INTERVAL_HOURS = 24` (configurable `1..168h`;
 *   disableable via `CREW_AUTO_UPDATE=0`, `NECKBEARD_AUTO_UPDATE=0`, or config).
 * - Fast-path hook trigger (`maybeSpawnBackgroundUpdateCheck`, < 1 ms) spawns a
 *   detached, unref'd background updater ONLY when >= intervalHours elapsed,
 *   inside a supported CLI harness (never Crew Desktop `CREW_APP=1`), not in
 *   test context (`NODE_TEST_CONTEXT`), not under `CREW_ENCLAVE=1` /
 *   `CREW_NO_NETWORK=1`, and emits 0 extra stdout bytes.
 * - Queries `https://api.github.com/repos/openasocket/NeckBeard/releases/latest`
 *   over HTTPS-only (host allowlist, 5s timeout, <= 256 KiB body, strict semver).
 * - Never overwrites a dirty local git worktree (reports `update_available`).
 * - For standalone installs, shallow-clones `v<latest>` into a private temp dir
 *   with hardened git flags (`core.hooksPath=/dev/null`, `core.fsmonitor=false`,
 *   `core.symlinks=false`, `protocol.file.allow=never`, `shell: false`), verifies
 *   manifest versions match the tag, and runs `scripts/install-all.js --no-pull`.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawn, spawnSync } = require('child_process');

const {
  assertNoAncestorSymlinks,
  assertNotSymlinkIfExists,
  readRegularFileBounded,
  writeAtomicNoFollow,
  resolveCrewConfigDir,
} = require('./fs-safe');

const HARNESS_ALIASES = Object.freeze({
  claude: 'claude',
  'claude-code': 'claude',
  claudecode: 'claude',
  codex: 'codex',
  'openai-codex': 'codex',
  grok: 'grok',
  'grok-cli': 'grok',
  antigravity: 'antigravity',
  agy: 'antigravity',
  'antigravity-cli': 'antigravity',
  cursor: 'cursor',
  'cursor-agent': 'cursor',
  copilot: 'copilot',
  'github-copilot': 'copilot',
  gemini: 'gemini',
  'gemini-cli': 'gemini',
  pi: 'pi',
  omp: 'pi',
  'oh-my-pi': 'pi',
  opencode: 'opencode',
  kilo: 'opencode',
  kilocode: 'opencode',
  crew: 'crew',
  'crew-app': 'crew',
});

const ROOT = path.resolve(__dirname, '..');
const SELF_CLI_PATH = __filename;

const AUTO_UPDATE_SCHEMA_VERSION = 1;
const DEFAULT_INTERVAL_HOURS = 24;
const MIN_INTERVAL_HOURS = 1;
const MAX_INTERVAL_HOURS = 168;
const MAX_STATE_FILE_BYTES = 16 * 1024;
const MAX_MANIFEST_BYTES = 64 * 1024;
const MAX_GITHUB_RESPONSE_BYTES = 256 * 1024;
const DEFAULT_HTTP_TIMEOUT_MS = 5000;
const DEFAULT_GIT_TIMEOUT_MS = 20000;
const DEFAULT_INSTALL_TIMEOUT_MS = 45000;
const LOCK_STALE_MS = 5 * 60 * 1000;
const MAX_AUTO_UPDATE_CLI_BYTES = 8192;

const REPO_SLUG = 'openasocket/NeckBeard';
const REPO_GIT_URL = `https://github.com/${REPO_SLUG}.git`;
const GITHUB_LATEST_RELEASE_URL = `https://api.github.com/repos/${REPO_SLUG}/releases/latest`;
const ALLOWED_GITHUB_HOSTS = Object.freeze(new Set(['api.github.com', 'github.com']));

const CLI_HARNESS_IDS = Object.freeze(
  new Set([
    'claude',
    'codex',
    'antigravity',
    'grok',
    'gemini',
    'copilot',
    'pi',
    'opencode',
    'cursor',
  ])
);

const HARDENED_GIT_FLAGS = Object.freeze([
  '-c', 'core.hooksPath=/dev/null',
  '-c', 'core.fsmonitor=false',
  '-c', 'core.symlinks=false',
  '-c', 'protocol.file.allow=never',
]);

const SCRUBBED_GIT_ENV_KEYS = Object.freeze([
  'GIT_SSH',
  'GIT_SSH_COMMAND',
  'GIT_EXEC_PATH',
  'GIT_TEMPLATE_DIR',
  'GIT_CONFIG_PARAMETERS',
  'GIT_CONFIG_COUNT',
  'GIT_CONFIG_GLOBAL',
  'GIT_CONFIG_SYSTEM',
  'GIT_EXTERNAL_DIFF',
  'GIT_PAGER',
  'GIT_ASKPASS',
  'SSH_ASKPASS',
]);

const HARNESS_ENV_PROBES = Object.freeze([
  {
    host: 'antigravity',
    vars: [
      'ANTIGRAVITY_CLI',
      'AGY_SESSION_ID',
      'ANTIGRAVITY_SESSION_ID',
      'ANTIGRAVITY_CONVERSATION_ID',
      'ANTIGRAVITY_AGENT',
      'AGY_CONFIG_DIR',
    ],
  },
  { host: 'claude', vars: ['CLAUDE_PLUGIN_ROOT', 'CLAUDECODE', 'CLAUDE_CODE_ENTRYPOINT'] },
  { host: 'codex', vars: ['CODEX_THREAD_ID', 'CODEX_SANDBOX', 'CODEX_CI'] },
  { host: 'grok', vars: ['GROK_SESSION_ID', 'GROK_HOOK_EVENT', 'GROK_WORKSPACE_ROOT', 'GROK_LEADER_SOCKET'] },
  { host: 'cursor', vars: ['CURSOR_PLUGIN_ROOT', 'CURSOR_AGENT', 'CURSOR_TRACE_ID'] },
  { host: 'gemini', vars: ['GEMINI_CLI', 'GEMINI_EXTENSION_DIR', 'GEMINI_EXTENSION_ROOT'] },
  { host: 'copilot', vars: ['COPILOT_CLI', 'GITHUB_COPILOT_CLI'] },
  { host: 'opencode', vars: ['OPENCODE', 'OPENCODE_SESSION_ID', 'KILO_SESSION_ID'] },
  { host: 'pi', vars: ['PI_CODING_AGENT', 'PI_CODING_AGENT_DIR', 'OMP_SESSION_ID'] },
]);

const VALID_SEMVER_RE = /^v?(\d{1,5})\.(\d{1,5})\.(\d{1,5})(?:-([0-9A-Za-z.-]{1,32}))?$/;

function hasNonEmptyEnv(env, name) {
  return Boolean(env && env[name] !== undefined && String(env[name]).trim() !== '');
}

function parseEnvBool(raw) {
  if (raw === undefined || raw === null) return null;
  const s = String(raw).trim().toLowerCase();
  if (s === '1' || s === 'true' || s === 'yes' || s === 'on') return true;
  if (s === '0' || s === 'false' || s === 'no' || s === 'off') return false;
  return null;
}

function sanitizeShortText(raw, maxLen = 160) {
  if (raw === undefined || raw === null) return null;
  const cleaned = String(raw).replace(/[\x00-\x1f\x7f]/g, ' ').trim();
  if (!cleaned) return null;
  return cleaned.length <= maxLen ? cleaned : `${cleaned.slice(0, maxLen - 1)}…`;
}

function normalizeSemver(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  const match = VALID_SEMVER_RE.exec(trimmed);
  if (!match) return null;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);
  if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor) || !Number.isSafeInteger(patch)) {
    return null;
  }
  const pre = match[4] ? `-${match[4]}` : '';
  return `${major}.${minor}.${patch}${pre}`;
}

function parseSemverParts(raw) {
  const norm = normalizeSemver(raw);
  if (!norm) return null;
  const match = VALID_SEMVER_RE.exec(norm);
  if (!match) return null;
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: match[4] || '',
  };
}

/**
 * Compare two semver strings (`a` vs `b`).
 * Returns 1 if a > b, -1 if a < b, 0 if equal, or null if either is invalid.
 */
function compareSemver(a, b) {
  const pa = parseSemverParts(a);
  const pb = parseSemverParts(b);
  if (!pa || !pb) return null;
  if (pa.major !== pb.major) return pa.major > pb.major ? 1 : -1;
  if (pa.minor !== pb.minor) return pa.minor > pb.minor ? 1 : -1;
  if (pa.patch !== pb.patch) return pa.patch > pb.patch ? 1 : -1;
  if (!pa.prerelease && pb.prerelease) return 1;
  if (pa.prerelease && !pb.prerelease) return -1;
  if (pa.prerelease === pb.prerelease) return 0;
  return pa.prerelease > pb.prerelease ? 1 : -1;
}

function parseIntervalHours(raw, fallback = DEFAULT_INTERVAL_HOURS) {
  if (raw === undefined || raw === null || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n) || !Number.isInteger(n) || n < MIN_INTERVAL_HOURS || n > MAX_INTERVAL_HOURS) {
    throw new Error(
      `Invalid auto-update interval "${raw}": expected integer hours between ${MIN_INTERVAL_HOURS} and ${MAX_INTERVAL_HOURS}`
    );
  }
  return n;
}

function readManifestVersionSafe(rootDir, filename) {
  try {
    const resolvedRoot = path.resolve(rootDir);
    const filePath = path.join(resolvedRoot, filename);
    assertNoAncestorSymlinks(filePath, filename, resolvedRoot);
    const raw = readRegularFileBounded(filePath, MAX_MANIFEST_BYTES, filename, resolvedRoot);
    const parsed = JSON.parse(raw);
    return normalizeSemver(parsed && parsed.version);
  } catch {
    return null;
  }
}

function readInstalledVersion(rootDir = ROOT) {
  return (
    readManifestVersionSafe(rootDir, 'package.json') ||
    readManifestVersionSafe(rootDir, 'crew-persona.json') ||
    '0.0.0'
  );
}

function isEnclaveOrNoNetwork(env = process.env) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;
  return (
    parseEnvBool(safeEnv.CREW_ENCLAVE) === true ||
    parseEnvBool(safeEnv.CREW_NO_NETWORK) === true
  );
}

function normalizeHarnessId(raw) {
  if (typeof raw !== 'string') return null;
  const key = raw.trim().toLowerCase().replace(/[_\s]+/g, '-');
  if (!key || key === 'auto') return null;
  const canonical = Object.prototype.hasOwnProperty.call(HARNESS_ALIASES, key)
    ? HARNESS_ALIASES[key]
    : key;
  if (canonical === 'crew' || CLI_HARNESS_IDS.has(canonical)) {
    return canonical;
  }
  return null;
}

function isRunningInCliHarness(env = process.env, explicitHarness = null) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;

  // Crew Desktop explicitly sets CREW_APP / CREW_RUN_ID — never auto-update as a CLI harness there
  if (hasNonEmptyEnv(safeEnv, 'CREW_APP') && parseEnvBool(safeEnv.CREW_APP) !== false) {
    return { isCliHarness: false, harness: 'crew', source: 'env:CREW_APP' };
  }
  if (hasNonEmptyEnv(safeEnv, 'CREW_RUN_ID')) {
    return { isCliHarness: false, harness: 'crew', source: 'env:CREW_RUN_ID' };
  }

  if (explicitHarness !== null && explicitHarness !== undefined && String(explicitHarness).trim() !== '') {
    const host = normalizeHarnessId(String(explicitHarness));
    if (!host) {
      return { isCliHarness: false, harness: 'unknown', source: 'invalid' };
    }
    return { isCliHarness: CLI_HARNESS_IDS.has(host), harness: host, source: 'explicit' };
  }

  if (hasNonEmptyEnv(safeEnv, 'CREW_HARNESS')) {
    const host = normalizeHarnessId(String(safeEnv.CREW_HARNESS));
    if (!host) {
      return { isCliHarness: false, harness: 'unknown', source: 'invalid' };
    }
    return { isCliHarness: CLI_HARNESS_IDS.has(host), harness: host, source: 'env:CREW_HARNESS' };
  }

  for (const probe of HARNESS_ENV_PROBES) {
    for (const varName of probe.vars) {
      if (hasNonEmptyEnv(safeEnv, varName)) {
        return {
          isCliHarness: CLI_HARNESS_IDS.has(probe.host),
          harness: probe.host,
          source: `env:${varName}`,
        };
      }
    }
  }

  return { isCliHarness: false, harness: 'unknown', source: 'none' };
}

function resolveAutoUpdatePaths(env = process.env) {
  const cfgDir = resolveCrewConfigDir(env);
  const autoUpdateDir = path.join(cfgDir, 'auto-update');
  return {
    cfgDir,
    autoUpdateDir,
    statePath: path.join(autoUpdateDir, 'neckbeard.json'),
    lockPath: path.join(autoUpdateDir, 'neckbeard.lock'),
    flashMobRegistryPath: path.join(cfgDir, 'registry', 'personas', 'flashmob.json'),
    flashMobAutoUpdatePath: path.join(cfgDir, 'auto-update.json'),
  };
}

/**
 * Defer to CrewFlashMob's 8-hour updater when:
 *   1. `$CREW_CONFIG_DIR/registry/personas/flashmob.json` exists as a regular non-symlink file, AND
 *   2. CrewFlashMob auto-update is enabled with persona updates on (neither env kill-switches
 *      nor `$CREW_CONFIG_DIR/auto-update.json` disables `enabled` or `updatePersonas`).
 */
function shouldDeferToFlashMob(env = process.env) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;
  const { cfgDir, flashMobRegistryPath, flashMobAutoUpdatePath } = resolveAutoUpdatePaths(safeEnv);

  // 1. Check `$CREW_CONFIG_DIR/registry/personas/flashmob.json` (fail-closed on symlinks)
  try {
    assertNoAncestorSymlinks(flashMobRegistryPath, 'flashmob persona registry', cfgDir);
    const regStat = assertNotSymlinkIfExists(flashMobRegistryPath, 'flashmob persona registry');
    if (!regStat || !regStat.isFile()) {
      return {
        defer: false,
        reason: 'flashmob_not_installed',
        flashMobInstalled: false,
        flashMobEnabled: false,
        flashMobUpdatePersonas: false,
      };
    }
  } catch {
    return {
      defer: false,
      reason: 'flashmob_registry_untrusted',
      flashMobInstalled: false,
      flashMobEnabled: false,
      flashMobUpdatePersonas: false,
    };
  }

  // 2. Evaluate CrewFlashMob's effective enabled & updatePersonas flags
  let flashMobEnabled = true;
  let flashMobUpdatePersonas = true;

  try {
    assertNoAncestorSymlinks(flashMobAutoUpdatePath, 'flashmob auto-update config', cfgDir);
    const cfgStat = assertNotSymlinkIfExists(flashMobAutoUpdatePath, 'flashmob auto-update config');
    if (cfgStat && cfgStat.isFile() && cfgStat.size > 0 && cfgStat.size <= MAX_STATE_FILE_BYTES) {
      const raw = readRegularFileBounded(
        flashMobAutoUpdatePath,
        MAX_STATE_FILE_BYTES,
        'flashmob auto-update config',
        cfgDir
      );
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        if (parsed.enabled === false) flashMobEnabled = false;
        if (parsed.updatePersonas === false) flashMobUpdatePersonas = false;
      }
    } else if (cfgStat && !cfgStat.isFile()) {
      return {
        defer: false,
        reason: 'flashmob_config_untrusted',
        flashMobInstalled: true,
        flashMobEnabled: false,
        flashMobUpdatePersonas: false,
      };
    }
  } catch (err) {
    if (err && /symlink/i.test(String(err.message || ''))) {
      return {
        defer: false,
        reason: 'flashmob_config_untrusted',
        flashMobInstalled: true,
        flashMobEnabled: false,
        flashMobUpdatePersonas: false,
      };
    }
    // Missing or unreadable JSON -> CrewFlashMob itself defaults to { enabled: true, updatePersonas: true }
  }

  if (parseEnvBool(safeEnv.CREW_AUTO_UPDATE) === false) {
    flashMobEnabled = false;
  }
  const envPersonas = parseEnvBool(safeEnv.CREW_AUTO_UPDATE_PERSONAS);
  if (envPersonas === false) {
    flashMobUpdatePersonas = false;
  } else if (envPersonas === true) {
    flashMobUpdatePersonas = true;
  }

  if (!flashMobEnabled) {
    return {
      defer: false,
      reason: 'flashmob_disabled',
      flashMobInstalled: true,
      flashMobEnabled: false,
      flashMobUpdatePersonas,
    };
  }
  if (!flashMobUpdatePersonas) {
    return {
      defer: false,
      reason: 'flashmob_personas_disabled',
      flashMobInstalled: true,
      flashMobEnabled: true,
      flashMobUpdatePersonas: false,
    };
  }

  return {
    defer: true,
    reason: 'deferred_to_flashmob',
    flashMobInstalled: true,
    flashMobEnabled: true,
    flashMobUpdatePersonas: true,
  };
}

function defaultAutoUpdateState(rootDir = ROOT, { skipVersionRead = false } = {}) {
  return {
    schemaVersion: AUTO_UPDATE_SCHEMA_VERSION,
    personaId: 'neckbeard',
    enabled: true,
    intervalHours: DEFAULT_INTERVAL_HOURS,
    installedVersion: skipVersionRead ? '0.0.0' : readInstalledVersion(rootDir),
    latestVersion: null,
    lastCheckedAt: null,
    lastCheckStatus: 'idle',
    lastUpdatedAt: null,
    lastUpdatedFrom: null,
    lastHarness: null,
    lastError: null,
    sourceRepo: REPO_SLUG,
  };
}

function readAutoUpdateState(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const rootDir = opts.rootDir || ROOT;
  const defaults = defaultAutoUpdateState(rootDir, { skipVersionRead: Boolean(opts.skipVersionRead) });
  const { cfgDir, statePath } = resolveAutoUpdatePaths(env);

  let merged = { ...defaults };
  try {
    assertNoAncestorSymlinks(statePath, 'neckbeard auto-update state', cfgDir);
    const st = assertNotSymlinkIfExists(statePath, 'neckbeard auto-update state');
    if (st && st.isFile() && st.size > 0 && st.size <= MAX_STATE_FILE_BYTES) {
      const raw = readRegularFileBounded(statePath, MAX_STATE_FILE_BYTES, 'neckbeard auto-update state', cfgDir);
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const intervalHours =
          Number.isInteger(parsed.intervalHours) &&
          parsed.intervalHours >= MIN_INTERVAL_HOURS &&
          parsed.intervalHours <= MAX_INTERVAL_HOURS
            ? parsed.intervalHours
            : DEFAULT_INTERVAL_HOURS;
        merged = {
          ...defaults,
          enabled: typeof parsed.enabled === 'boolean' ? parsed.enabled : defaults.enabled,
          intervalHours,
          installedVersion: defaults.installedVersion,
          latestVersion: normalizeSemver(parsed.latestVersion),
          lastCheckedAt:
            typeof parsed.lastCheckedAt === 'string' && parsed.lastCheckedAt.trim()
              ? parsed.lastCheckedAt.trim()
              : null,
          lastCheckStatus:
            typeof parsed.lastCheckStatus === 'string' && parsed.lastCheckStatus.trim()
              ? sanitizeShortText(parsed.lastCheckStatus, 40)
              : 'idle',
          lastUpdatedAt:
            typeof parsed.lastUpdatedAt === 'string' && parsed.lastUpdatedAt.trim()
              ? parsed.lastUpdatedAt.trim()
              : null,
          lastUpdatedFrom: normalizeSemver(parsed.lastUpdatedFrom),
          lastHarness:
            typeof parsed.lastHarness === 'string' && parsed.lastHarness.trim()
              ? sanitizeShortText(parsed.lastHarness, 32)
              : null,
          lastError: sanitizeShortText(parsed.lastError, 160),
        };
      }
    }
  } catch {
    // Fail safe to defaults when absent/corrupt; symlink writes will still fail closed on write
  }

  // Env kill-switches (`CREW_AUTO_UPDATE=0` or `NECKBEARD_AUTO_UPDATE=0`) always override persisted enabled=true
  if (parseEnvBool(env.CREW_AUTO_UPDATE) === false || parseEnvBool(env.NECKBEARD_AUTO_UPDATE) === false) {
    merged.enabled = false;
  }

  return merged;
}

function writeAutoUpdateState(nextState, options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const rootDir = opts.rootDir || ROOT;
  const { cfgDir, autoUpdateDir, statePath } = resolveAutoUpdatePaths(env);

  fs.mkdirSync(cfgDir, { recursive: true, mode: 0o700 });
  assertNoAncestorSymlinks(autoUpdateDir, 'neckbeard auto-update dir', cfgDir);
  assertNotSymlinkIfExists(autoUpdateDir, 'neckbeard auto-update dir');
  fs.mkdirSync(autoUpdateDir, { recursive: true, mode: 0o700 });
  assertNoAncestorSymlinks(statePath, 'neckbeard auto-update state', cfgDir);
  assertNotSymlinkIfExists(statePath, 'neckbeard auto-update state');

  const defaults = defaultAutoUpdateState(rootDir);
  const src = nextState && typeof nextState === 'object' ? nextState : {};
  const payload = {
    schemaVersion: AUTO_UPDATE_SCHEMA_VERSION,
    personaId: 'neckbeard',
    enabled: typeof src.enabled === 'boolean' ? src.enabled : defaults.enabled,
    intervalHours: parseIntervalHours(src.intervalHours, defaults.intervalHours),
    installedVersion: normalizeSemver(src.installedVersion) || defaults.installedVersion,
    latestVersion: normalizeSemver(src.latestVersion),
    lastCheckedAt:
      typeof src.lastCheckedAt === 'string' && src.lastCheckedAt.trim()
        ? src.lastCheckedAt.trim()
        : null,
    lastCheckStatus: sanitizeShortText(src.lastCheckStatus, 40) || 'idle',
    lastUpdatedAt:
      typeof src.lastUpdatedAt === 'string' && src.lastUpdatedAt.trim()
        ? src.lastUpdatedAt.trim()
        : null,
    lastUpdatedFrom: normalizeSemver(src.lastUpdatedFrom),
    lastHarness: sanitizeShortText(src.lastHarness, 32),
    lastError: sanitizeShortText(src.lastError, 160),
    sourceRepo: REPO_SLUG,
  };

  writeAtomicNoFollow(
    statePath,
    `${JSON.stringify(payload, null, 2)}\n`,
    'neckbeard auto-update state',
    0o600,
    cfgDir
  );
  return payload;
}

function updateAutoUpdateConfig(patch = {}, options = {}) {
  const current = readAutoUpdateState(options);
  const next = { ...current };
  if (patch.toggle === true) {
    next.enabled = !current.enabled;
  } else if (typeof patch.enabled === 'boolean') {
    next.enabled = patch.enabled;
  }
  if (patch.intervalHours !== undefined) {
    next.intervalHours = parseIntervalHours(patch.intervalHours, current.intervalHours);
  }
  return writeAutoUpdateState(next, options);
}

function isUpdateCheckDue(state, nowMs = Date.now()) {
  const s = state && typeof state === 'object' ? state : defaultAutoUpdateState();
  const intervalHours =
    Number.isInteger(s.intervalHours) &&
    s.intervalHours >= MIN_INTERVAL_HOURS &&
    s.intervalHours <= MAX_INTERVAL_HOURS
      ? s.intervalHours
      : DEFAULT_INTERVAL_HOURS;
  const intervalMs = intervalHours * 60 * 60 * 1000;

  if (!s.enabled) {
    return { due: false, reason: 'disabled', intervalMs, nextCheckAt: null };
  }
  if (!s.lastCheckedAt) {
    return { due: true, reason: 'never_checked', intervalMs, nextCheckAt: new Date(nowMs).toISOString() };
  }
  const lastMs = Date.parse(s.lastCheckedAt);
  if (!Number.isFinite(lastMs)) {
    return { due: true, reason: 'invalid_timestamp', intervalMs, nextCheckAt: new Date(nowMs).toISOString() };
  }
  const nextMs = lastMs + intervalMs;
  if (nowMs >= nextMs) {
    return { due: true, reason: 'interval_elapsed', intervalMs, nextCheckAt: new Date(nextMs).toISOString() };
  }
  return { due: false, reason: 'not_due', intervalMs, nextCheckAt: new Date(nextMs).toISOString() };
}

function tryAcquireUpdateLock(lockPath, cfgDir, nowMs = Date.now()) {
  try {
    const lockDir = path.dirname(lockPath);
    fs.mkdirSync(cfgDir, { recursive: true, mode: 0o700 });
    assertNoAncestorSymlinks(lockDir, 'neckbeard auto-update dir', cfgDir);
    assertNotSymlinkIfExists(lockDir, 'neckbeard auto-update dir');
    fs.mkdirSync(lockDir, { recursive: true, mode: 0o700 });
    assertNoAncestorSymlinks(lockPath, 'neckbeard auto-update lock', cfgDir);

    const existing = assertNotSymlinkIfExists(lockPath, 'neckbeard auto-update lock');
    if (existing) {
      if (!existing.isFile()) return null;
      const ageMs = nowMs - existing.mtimeMs;
      if (ageMs < LOCK_STALE_MS) {
        return null;
      }
      try {
        fs.unlinkSync(lockPath);
      } catch {
        return null;
      }
    }

    const fd = fs.openSync(lockPath, 'wx', 0o600);
    try {
      fs.writeSync(fd, JSON.stringify({ pid: process.pid, startedAt: new Date(nowMs).toISOString() }));
    } finally {
      fs.closeSync(fd);
    }
    return () => {
      try {
        const st = fs.lstatSync(lockPath);
        if (!st.isSymbolicLink() && st.isFile()) {
          fs.unlinkSync(lockPath);
        }
      } catch {
        // ignore cleanup races
      }
    };
  } catch {
    return null;
  }
}

function scrubGitEnv(env = process.env) {
  const safe = { ...(env && typeof env === 'object' ? env : process.env) };
  for (const key of SCRUBBED_GIT_ENV_KEYS) {
    delete safe[key];
  }
  safe.GIT_TERMINAL_PROMPT = '0';
  return safe;
}

function fetchJsonHttps(
  urlString,
  {
    timeoutMs = DEFAULT_HTTP_TIMEOUT_MS,
    userAgent = 'neckbeard',
    allowedHosts = ALLOWED_GITHUB_HOSTS,
    httpsGet = null,
  } = {},
  redirectsLeft = 3
) {
  return new Promise((resolve, reject) => {
    const getFn = typeof httpsGet === 'function' ? httpsGet : require('https').get;
    let parsedUrl;
    try {
      parsedUrl = new URL(urlString);
    } catch (err) {
      reject(new Error(`Invalid URL: ${err.message}`));
      return;
    }
    if (parsedUrl.protocol !== 'https:') {
      reject(new Error('Refusing non-HTTPS update check URL'));
      return;
    }
    if (parsedUrl.username || parsedUrl.password) {
      reject(new Error('Refusing URL with embedded credentials'));
      return;
    }
    if (allowedHosts && !allowedHosts.has(parsedUrl.hostname.toLowerCase())) {
      reject(new Error(`Refusing disallowed update host: ${parsedUrl.hostname}`));
      return;
    }

    const req = getFn(
      parsedUrl,
      {
        headers: {
          'User-Agent': userAgent,
          Accept: 'application/vnd.github+json',
        },
        timeout: timeoutMs,
      },
      (res) => {
        const status = res.statusCode || 0;
        if (
          (status === 301 || status === 302 || status === 307 || status === 308) &&
          res.headers &&
          res.headers.location &&
          redirectsLeft > 0
        ) {
          if (typeof res.resume === 'function') res.resume();
          const nextUrl = new URL(res.headers.location, parsedUrl).toString();
          fetchJsonHttps(nextUrl, { timeoutMs, userAgent, allowedHosts, httpsGet }, redirectsLeft - 1).then(
            resolve,
            reject
          );
          return;
        }
        if (status < 200 || status >= 300) {
          if (typeof res.resume === 'function') res.resume();
          reject(new Error(`HTTP ${status} from release check`));
          return;
        }
        const chunks = [];
        let total = 0;
        let settled = false;
        res.on('data', (chunk) => {
          if (settled) return;
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk));
          total += buf.length;
          if (total > MAX_GITHUB_RESPONSE_BYTES) {
            settled = true;
            const sizeErr = new Error('Release metadata exceeded 256 KiB cap');
            if (typeof req.destroy === 'function') req.destroy(sizeErr);
            reject(sizeErr);
            return;
          }
          chunks.push(buf);
        });
        res.on('end', () => {
          if (settled) return;
          settled = true;
          try {
            const text = Buffer.concat(chunks, total).toString('utf8');
            resolve(JSON.parse(text));
          } catch (err) {
            reject(new Error(`Invalid release JSON: ${err.message}`));
          }
        });
      }
    );
    req.on('timeout', () => {
      const err = new Error(`Release check timed out after ${timeoutMs}ms`);
      if (typeof req.destroy === 'function') req.destroy(err);
      reject(err);
    });
    req.on('error', reject);
  });
}

function fetchLatestVersionViaGitTags({ env = process.env, timeoutMs = DEFAULT_GIT_TIMEOUT_MS, runGit = runGitSync } = {}) {
  const res = runGit(['ls-remote', '--tags', '--refs', REPO_GIT_URL, 'v*'], {
    env: scrubGitEnv(env),
    timeoutMs,
  });
  if (!res || !res.ok || typeof res.stdout !== 'string') {
    return null;
  }
  let best = null;
  for (const line of res.stdout.split(/\r?\n/)) {
    const idx = line.indexOf('refs/tags/');
    if (idx < 0) continue;
    const tag = line.slice(idx + 'refs/tags/'.length).trim();
    const ver = normalizeSemver(tag);
    if (!ver || ver.includes('-')) continue;
    if (!best || compareSemver(ver, best) > 0) {
      best = ver;
    }
  }
  return best;
}

async function fetchLatestReleaseVersion(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const installedVersion = opts.installedVersion || readInstalledVersion(opts.rootDir || ROOT);
  const timeoutMs =
    Number.isInteger(opts.timeoutMs) && opts.timeoutMs > 0 ? opts.timeoutMs : DEFAULT_HTTP_TIMEOUT_MS;
  const fetchJson = typeof opts.fetchJson === 'function' ? opts.fetchJson : fetchJsonHttps;

  try {
    const body = await fetchJson(GITHUB_LATEST_RELEASE_URL, {
      timeoutMs,
      userAgent: `neckbeard/${installedVersion}`,
    });
    const ver = normalizeSemver(body && (body.tag_name || body.name));
    if (ver) {
      return { ok: true, version: ver, source: 'github-releases' };
    }
  } catch (httpErr) {
    const gitVer = fetchLatestVersionViaGitTags({
      env: opts.env || process.env,
      timeoutMs: Math.max(timeoutMs, 10000),
      runGit: typeof opts.runGit === 'function' ? opts.runGit : runGitSync,
    });
    if (gitVer) {
      return { ok: true, version: gitVer, source: 'git-tags' };
    }
    return {
      ok: false,
      version: null,
      error: sanitizeShortText(httpErr && httpErr.message ? httpErr.message : String(httpErr), 140),
    };
  }
  return { ok: false, version: null, error: 'Latest release did not contain a valid semver tag' };
}

function runGitSync(args, { cwd, env, timeoutMs = DEFAULT_GIT_TIMEOUT_MS } = {}) {
  const res = spawnSync('git', [...HARDENED_GIT_FLAGS, ...args], {
    cwd,
    env: scrubGitEnv(env),
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 512 * 1024,
    shell: false,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return {
    ok: Boolean(res && !res.error && res.status === 0),
    status: res && typeof res.status === 'number' ? res.status : 1,
    stdout: res && typeof res.stdout === 'string' ? res.stdout : '',
    stderr: res && typeof res.stderr === 'string' ? res.stderr : res && res.error ? res.error.message : '',
  };
}

function runInstallAllScript(installScriptPath, { cwd, env, timeoutMs = DEFAULT_INSTALL_TIMEOUT_MS } = {}) {
  assertNoAncestorSymlinks(installScriptPath, 'scripts/install-all.js', cwd);
  const st = assertNotSymlinkIfExists(installScriptPath, 'scripts/install-all.js');
  if (!st || !st.isFile()) {
    return { ok: false, status: 1, stdout: '', stderr: 'scripts/install-all.js missing or not a regular file' };
  }
  const res = spawnSync(process.execPath, [installScriptPath, '--no-pull'], {
    cwd,
    env,
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 1024 * 1024,
    shell: false,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return {
    ok: Boolean(res && !res.error && res.status === 0),
    status: res && typeof res.status === 'number' ? res.status : 1,
    stdout: res && typeof res.stdout === 'string' ? res.stdout : '',
    stderr: res && typeof res.stderr === 'string' ? res.stderr : res && res.error ? res.error.message : '',
  };
}

function applyNeckBeardUpdate({
  latestVersion,
  rootDir = ROOT,
  env = process.env,
  runGit = runGitSync,
  runInstall = runInstallAllScript,
} = {}) {
  const resolvedRoot = path.resolve(rootDir);
  let hasGitDir = false;
  try {
    const gitDot = path.join(resolvedRoot, '.git');
    const st = assertNotSymlinkIfExists(gitDot, '.git');
    hasGitDir = Boolean(st && (st.isDirectory() || st.isFile()));
  } catch {
    hasGitDir = false;
  }

  // Strategy 1: Local git checkout — never overwrite uncommitted changes
  if (hasGitDir) {
    const statusRes = runGit(['status', '--porcelain'], { cwd: resolvedRoot, env, timeoutMs: 3000 });
    if (!statusRes.ok || statusRes.stdout.trim() !== '') {
      return {
        ok: false,
        skippedDirtyWorktree: true,
        error: 'Local git checkout has uncommitted changes; skipping automatic git pull',
      };
    }

    const branchRes = runGit(['rev-parse', '--abbrev-ref', 'HEAD'], { cwd: resolvedRoot, env, timeoutMs: 3000 });
    const remotesRes = runGit(['remote'], { cwd: resolvedRoot, env, timeoutMs: 3000 });
    const remotes = remotesRes.ok
      ? remotesRes.stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)
      : [];

    if (branchRes.ok && branchRes.stdout.trim() === 'main' && remotes.includes('origin')) {
      const pullRes = runGit(['pull', '--ff-only', 'origin', 'main', '--tags'], {
        cwd: resolvedRoot,
        env,
        timeoutMs: DEFAULT_GIT_TIMEOUT_MS,
      });
      if (!pullRes.ok) {
        return {
          ok: false,
          error: sanitizeShortText(pullRes.stderr || 'git pull --ff-only failed', 140),
        };
      }
      const installScript = path.join(resolvedRoot, 'scripts', 'install-all.js');
      const syncRes = runInstall(installScript, { cwd: resolvedRoot, env });
      if (!syncRes.ok) {
        return {
          ok: false,
          error: sanitizeShortText(syncRes.stderr || 'install-all sync failed', 140),
        };
      }
      return {
        ok: true,
        method: 'git-ff-install',
        installedVersion: readInstalledVersion(resolvedRoot),
      };
    }
  }

  // Strategy 2: Standalone/cached install — shallow-clone release tag into a private temp dir
  const safeVer = normalizeSemver(latestVersion);
  if (!safeVer) {
    return { ok: false, error: 'Invalid target version for standalone update' };
  }
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), `neckbeard-auto-update-${crypto.randomBytes(4).toString('hex')}-`));
  if (process.platform !== 'win32') {
    try {
      fs.chmodSync(tmpDir, 0o700);
    } catch {
      // ignore chmod failures on restricted FS
    }
  }
  try {
    const cloneDir = path.join(tmpDir, 'repo');
    const cloneRes = runGit(
      ['clone', '--depth', '1', '--branch', `v${safeVer}`, '--', REPO_GIT_URL, cloneDir],
      { cwd: tmpDir, env, timeoutMs: DEFAULT_GIT_TIMEOUT_MS }
    );
    if (!cloneRes.ok) {
      return {
        ok: false,
        error: sanitizeShortText(cloneRes.stderr || `git clone v${safeVer} failed`, 140),
      };
    }

    const pkgVersion = readManifestVersionSafe(cloneDir, 'package.json');
    const personaVersion = readManifestVersionSafe(cloneDir, 'crew-persona.json');
    if (pkgVersion !== safeVer || (personaVersion !== null && personaVersion !== safeVer)) {
      return {
        ok: false,
        error: `Cloned tag v${safeVer} manifest version mismatch (package=${pkgVersion || 'missing'}, persona=${personaVersion || 'missing'})`,
      };
    }

    const installScript = path.join(cloneDir, 'scripts', 'install-all.js');
    const syncRes = runInstall(installScript, { cwd: cloneDir, env });
    if (!syncRes.ok) {
      return {
        ok: false,
        error: sanitizeShortText(syncRes.stderr || 'install-all sync failed', 140),
      };
    }
    return {
      ok: true,
      method: 'release-clone-install',
      installedVersion: pkgVersion,
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

/**
 * Check for updates (every `intervalHours`, default 24h) and apply automatically
 * in solo mode when a newer release exists AND running inside a CLI harness.
 */
async function checkAndMaybeAutoUpdate(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const rootDir = opts.rootDir || ROOT;
  const nowMs = Number.isFinite(opts.nowMs) ? opts.nowMs : Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const force = Boolean(opts.force);
  const checkOnly = Boolean(opts.checkOnly);
  const ignoreFlashMob = Boolean(opts.ignoreFlashMob);
  const fetchLatest = typeof opts.fetchLatest === 'function' ? opts.fetchLatest : fetchLatestReleaseVersion;
  const applyUpdate = typeof opts.applyUpdate === 'function' ? opts.applyUpdate : applyNeckBeardUpdate;

  const state = readAutoUpdateState({ env, rootDir });
  const installedVersion = readInstalledVersion(rootDir);
  const harnessInfo = isRunningInCliHarness(env, opts.harness || null);

  if (!force && !state.enabled) {
    return {
      ok: true,
      checked: false,
      updated: false,
      status: 'skipped_disabled',
      installedVersion,
      latestVersion: state.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state,
    };
  }

  if (isEnclaveOrNoNetwork(env)) {
    const nextState = writeAutoUpdateState(
      {
        ...state,
        installedVersion,
        lastCheckStatus: 'skipped_enclave',
        lastHarness: harnessInfo.harness,
        lastError: null,
      },
      { env, rootDir }
    );
    return {
      ok: true,
      checked: false,
      updated: false,
      status: 'skipped_enclave',
      installedVersion,
      latestVersion: nextState.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state: nextState,
    };
  }

  const deferInfo = shouldDeferToFlashMob(env);
  if (!ignoreFlashMob && deferInfo.defer) {
    return {
      ok: true,
      checked: false,
      updated: false,
      status: 'deferred_to_flashmob',
      reason: deferInfo.reason,
      installedVersion,
      latestVersion: state.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state,
    };
  }

  const dueInfo = isUpdateCheckDue(state, nowMs);
  if (!force && !dueInfo.due) {
    return {
      ok: true,
      checked: false,
      updated: false,
      status: state.lastCheckStatus || 'not_due',
      reason: dueInfo.reason,
      nextCheckAt: dueInfo.nextCheckAt,
      installedVersion,
      latestVersion: state.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state,
    };
  }

  const { cfgDir, lockPath } = resolveAutoUpdatePaths(env);
  const releaseLock = tryAcquireUpdateLock(lockPath, cfgDir, nowMs);
  if (!releaseLock) {
    return {
      ok: true,
      checked: false,
      updated: false,
      status: 'locked',
      installedVersion,
      latestVersion: state.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state,
    };
  }

  try {
    const latestRes = await fetchLatest({ installedVersion, env, rootDir, timeoutMs: opts.timeoutMs });
    if (!latestRes || !latestRes.ok || !normalizeSemver(latestRes.version)) {
      const errMsg = sanitizeShortText(
        (latestRes && latestRes.error) || 'Failed to resolve latest release version',
        160
      );
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'error',
          lastHarness: harnessInfo.harness,
          lastError: errMsg,
        },
        { env, rootDir }
      );
      return {
        ok: false,
        checked: true,
        updated: false,
        status: 'error',
        error: errMsg,
        installedVersion,
        latestVersion: nextState.latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: harnessInfo.isCliHarness,
        state: nextState,
      };
    }

    const latestVersion = normalizeSemver(latestRes.version);
    const cmp = compareSemver(latestVersion, installedVersion);

    if (cmp === null || cmp <= 0) {
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion,
          latestVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'up_to_date',
          lastHarness: harnessInfo.harness,
          lastError: null,
        },
        { env, rootDir }
      );
      return {
        ok: true,
        checked: true,
        updated: false,
        status: 'up_to_date',
        installedVersion,
        latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: harnessInfo.isCliHarness,
        state: nextState,
      };
    }

    if (checkOnly) {
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion,
          latestVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'update_available',
          lastHarness: harnessInfo.harness,
          lastError: null,
        },
        { env, rootDir }
      );
      return {
        ok: true,
        checked: true,
        updated: false,
        updateAvailable: true,
        status: 'update_available',
        installedVersion,
        latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: harnessInfo.isCliHarness,
        state: nextState,
      };
    }

    if (!harnessInfo.isCliHarness && !opts.allowNonCli) {
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion,
          latestVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'skipped_non_cli',
          lastHarness: harnessInfo.harness,
          lastError: null,
        },
        { env, rootDir }
      );
      return {
        ok: true,
        checked: true,
        updated: false,
        updateAvailable: true,
        status: 'skipped_non_cli',
        installedVersion,
        latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: false,
        state: nextState,
      };
    }

    const applyRes = await applyUpdate({
      installedVersion,
      latestVersion,
      rootDir,
      env,
      harness: harnessInfo.harness,
    });

    if (applyRes && applyRes.ok) {
      const updatedVersion = normalizeSemver(applyRes.installedVersion) || latestVersion;
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion: updatedVersion,
          latestVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'updated',
          lastUpdatedAt: nowIso,
          lastUpdatedFrom: installedVersion,
          lastHarness: harnessInfo.harness,
          lastError: null,
        },
        { env, rootDir }
      );
      return {
        ok: true,
        checked: true,
        updated: true,
        status: 'updated',
        method: applyRes.method || 'auto',
        previousVersion: installedVersion,
        installedVersion: updatedVersion,
        latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: true,
        state: nextState,
      };
    }

    const applyErr = sanitizeShortText(
      (applyRes && applyRes.error) || 'Failed to apply NeckBeard update',
      160
    );
    const nextStatus = applyRes && applyRes.skippedDirtyWorktree ? 'update_available' : 'error';
    const nextState = writeAutoUpdateState(
      {
        ...state,
        installedVersion,
        latestVersion,
        lastCheckedAt: nowIso,
        lastCheckStatus: nextStatus,
        lastHarness: harnessInfo.harness,
        lastError: applyErr,
      },
      { env, rootDir }
    );
    return {
      ok: nextStatus === 'update_available',
      checked: true,
      updated: false,
      updateAvailable: true,
      status: nextStatus,
      error: applyErr,
      installedVersion,
      latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: true,
      state: nextState,
    };
  } finally {
    releaseLock();
  }
}

/**
 * Fast (< 1 ms) non-blocking trigger called by lightweight SessionStart hooks.
 * Spawns a detached, unref'd background updater ONLY when:
 *   1. Not running inside Node's test runner (`NODE_TEST_CONTEXT`)
 *   2. Not in enclave / no-network mode (`CREW_ENCLAVE=1` / `CREW_NO_NETWORK=1`)
 *   3. Running inside a CLI harness (never Crew Desktop `CREW_APP=1`)
 *   4. Not deferred to CrewFlashMob (`$CREW_CONFIG_DIR/registry/personas/flashmob.json`)
 *   5. Enabled and >= `intervalHours` (default 24h) elapsed since `lastCheckedAt`
 *   6. No fresh lockfile exists (`< 5m`)
 */
function maybeSpawnBackgroundUpdateCheck(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const nowMs = Number.isFinite(opts.nowMs) ? opts.nowMs : Date.now();
  const spawnFn = typeof opts.spawn === 'function' ? opts.spawn : spawn;

  if (
    env.NODE_TEST_CONTEXT &&
    !opts.allowInTest &&
    parseEnvBool(env.CREW_AUTO_UPDATE_ALLOW_IN_TEST) !== true
  ) {
    return { spawned: false, reason: 'test_context' };
  }
  if (isEnclaveOrNoNetwork(env)) {
    return { spawned: false, reason: 'enclave' };
  }

  const harnessInfo = isRunningInCliHarness(env, opts.harness || null);
  if (!harnessInfo.isCliHarness) {
    return { spawned: false, reason: 'non_cli_harness', harness: harnessInfo.harness };
  }

  const deferInfo = shouldDeferToFlashMob(env);
  if (!opts.ignoreFlashMob && deferInfo.defer) {
    return { spawned: false, reason: 'deferred_to_flashmob', harness: harnessInfo.harness };
  }

  const state = readAutoUpdateState({ env, rootDir: opts.rootDir || ROOT, skipVersionRead: true });
  const due = isUpdateCheckDue(state, nowMs);
  if (!due.due) {
    return { spawned: false, reason: due.reason, nextCheckAt: due.nextCheckAt };
  }

  const { cfgDir, lockPath } = resolveAutoUpdatePaths(env);
  try {
    assertNoAncestorSymlinks(lockPath, 'neckbeard auto-update lock', cfgDir);
    const lockSt = assertNotSymlinkIfExists(lockPath, 'neckbeard auto-update lock');
    if (lockSt && lockSt.isFile() && nowMs - lockSt.mtimeMs < LOCK_STALE_MS) {
      return { spawned: false, reason: 'locked' };
    }
    if (lockSt && !lockSt.isFile()) {
      return { spawned: false, reason: 'lock_error' };
    }
  } catch {
    return { spawned: false, reason: 'lock_error' };
  }

  const cliPath = opts.cliPath || SELF_CLI_PATH;
  const child = spawnFn(
    process.execPath,
    [cliPath, 'check', '--background', '--harness', harnessInfo.harness],
    {
      detached: true,
      stdio: 'ignore',
      env,
      shell: false,
      windowsHide: true,
    }
  );
  if (child && typeof child.unref === 'function') {
    child.unref();
  }
  return { spawned: true, reason: due.reason, harness: harnessInfo.harness };
}

function getAutoUpdateStatusSummary(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const nowMs = Number.isFinite(opts.nowMs) ? opts.nowMs : Date.now();
  const state = readAutoUpdateState({ env, rootDir: opts.rootDir || ROOT, skipVersionRead: true });
  const due = isUpdateCheckDue(state, nowMs);
  const harnessInfo = isRunningInCliHarness(env, opts.harness || null);
  const deferInfo = shouldDeferToFlashMob(env);

  return {
    schemaVersion: AUTO_UPDATE_SCHEMA_VERSION,
    personaId: 'neckbeard',
    enabled: state.enabled,
    intervalHours: state.intervalHours,
    installedVersion: state.installedVersion,
    latestVersion: state.latestVersion,
    lastCheckedAt: state.lastCheckedAt,
    nextCheckAt: due.nextCheckAt,
    checkDue: deferInfo.defer ? false : due.due,
    status: deferInfo.defer ? 'deferred_to_flashmob' : state.lastCheckStatus,
    deferredToFlashMob: deferInfo.defer,
    flashMobReason: deferInfo.reason,
    lastUpdatedAt: state.lastUpdatedAt,
    lastUpdatedFrom: state.lastUpdatedFrom,
    lastError: state.lastError,
    harness: harnessInfo.harness,
    isCliHarness: harnessInfo.isCliHarness,
    enclaveBlocked: isEnclaveOrNoNetwork(env),
  };
}

function formatUsage() {
  return [
    'Usage: node lib/auto-update.js <status|check|config> [options]',
    '',
    'Commands:',
    '  status                             Show solo auto-update status and CrewFlashMob deferral state',
    '  check                              Run solo daily auto-update check (applies in CLI harnesses)',
    '  config                             Update solo auto-update settings in $CREW_CONFIG_DIR/auto-update/neckbeard.json',
    '',
    'Options:',
    '  --json                             Emit compact JSON (<= 8 KiB)',
    '  --background                       Silent detached mode (0 stdout bytes)',
    '  --check-only                       Check latest version without applying update',
    '  --force                            Ignore 24h throttle and disabled flag for manual check',
    '  --ignore-flashmob                  Bypass CrewFlashMob deferral for manual solo check',
    '  --harness <id>                     Explicit harness ID (claude, codex, antigravity, ...)',
    '  --enable | --disable | --toggle    Toggle solo auto-update (config)',
    '  --interval-hours <1..168>          Set check cadence in hours (default: 24)',
    '  -h, --help                         Show this help message',
  ].join('\n');
}

function formatBoundedJson(obj) {
  const compact = JSON.stringify(obj);
  if (Buffer.byteLength(compact, 'utf8') + 1 <= MAX_AUTO_UPDATE_CLI_BYTES) {
    return `${compact}\n`;
  }
  const minimal = JSON.stringify({
    ok: obj && obj.ok !== false,
    status: (obj && obj.status) || 'unknown',
    installedVersion: (obj && obj.installedVersion) || null,
    latestVersion: (obj && obj.latestVersion) || null,
    truncated: true,
  });
  return `${minimal}\n`;
}

async function runAutoUpdateCli(argv = process.argv.slice(2), options = {}) {
  const args = Array.isArray(argv) ? argv : [];
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const rootDir = opts.rootDir || ROOT;

  if (args.length === 0 || args.includes('-h') || args.includes('--help')) {
    return { ok: true, exitCode: 0, stdout: `${formatUsage()}\n`, stderr: '' };
  }

  const sub = String(args[0] || '').trim().toLowerCase();
  const rest = args.slice(1);
  let json = false;
  let background = false;
  let checkOnly = false;
  let force = false;
  let ignoreFlashMob = false;
  let harness = null;
  let enableFlag = false;
  let disableFlag = false;
  let toggleFlag = false;
  let intervalHours;

  for (let i = 0; i < rest.length; i += 1) {
    const tok = rest[i];
    if (tok === '--json') json = true;
    else if (tok === '--background') background = true;
    else if (tok === '--check-only') checkOnly = true;
    else if (tok === '--force') force = true;
    else if (tok === '--ignore-flashmob') ignoreFlashMob = true;
    else if (tok === '--enable') enableFlag = true;
    else if (tok === '--disable') disableFlag = true;
    else if (tok === '--toggle') toggleFlag = true;
    else if (tok === '--harness') {
      if (i + 1 >= rest.length) throw new Error('Missing value for --harness');
      harness = rest[++i];
    } else if (tok.startsWith('--harness=')) {
      harness = tok.slice('--harness='.length);
    } else if (tok === '--interval-hours') {
      if (i + 1 >= rest.length) throw new Error('Missing value for --interval-hours');
      intervalHours = rest[++i];
    } else if (tok.startsWith('--interval-hours=')) {
      intervalHours = tok.slice('--interval-hours='.length);
    } else {
      throw new Error(`Unknown auto-update option: ${tok.slice(0, 64)}`);
    }
  }

  if (sub === 'status') {
    const summary = getAutoUpdateStatusSummary({ env, rootDir, harness, nowMs: opts.nowMs });
    if (background) return { ok: true, exitCode: 0, stdout: '', stderr: '', data: summary };
    const stdout = json
      ? formatBoundedJson(summary)
      : [
          `NeckBeard solo auto-update: ${summary.enabled ? 'ENABLED' : 'DISABLED'} (every ${summary.intervalHours}h)`,
          `  installed: v${summary.installedVersion} · latest: ${summary.latestVersion ? `v${summary.latestVersion}` : 'unknown'} · status: ${summary.status}`,
          `  flashmob deferral: ${summary.deferredToFlashMob ? 'DEFERRED (CrewFlashMob 8h updater owns updates)' : `solo (${summary.flashMobReason})`}`,
          `  harness: ${summary.harness} (${summary.isCliHarness ? 'CLI' : 'non-CLI'})${summary.enclaveBlocked ? ' · ENCLAVE BLOCKED' : ''}`,
        ].join('\n') + '\n';
    return { ok: true, exitCode: 0, stdout, stderr: '', data: summary };
  }

  if (sub === 'config') {
    const toggleCount = [enableFlag, disableFlag, toggleFlag].filter(Boolean).length;
    if (toggleCount > 1) {
      throw new Error('Specify at most one of --enable, --disable, or --toggle');
    }
    const patch = {};
    if (enableFlag) patch.enabled = true;
    if (disableFlag) patch.enabled = false;
    if (toggleFlag) patch.toggle = true;
    if (intervalHours !== undefined) patch.intervalHours = parseIntervalHours(intervalHours);

    const updated = updateAutoUpdateConfig(patch, { env, rootDir });
    if (background) return { ok: true, exitCode: 0, stdout: '', stderr: '', data: updated };
    const stdout = json
      ? formatBoundedJson(updated)
      : `NeckBeard solo auto-update updated: ${updated.enabled ? 'ENABLED' : 'DISABLED'} (every ${updated.intervalHours}h)\n`;
    return { ok: true, exitCode: 0, stdout, stderr: '', data: updated };
  }

  if (sub === 'check') {
    const res = await checkAndMaybeAutoUpdate({
      env,
      rootDir,
      harness,
      force,
      checkOnly,
      ignoreFlashMob,
      nowMs: opts.nowMs,
      fetchLatest: opts.fetchLatest,
      applyUpdate: opts.applyUpdate,
    });
    if (background) {
      return { ok: res.ok !== false, exitCode: res.ok === false ? 1 : 0, stdout: '', stderr: '', data: res };
    }
    const stdout = json
      ? formatBoundedJson(res)
      : `NeckBeard solo auto-update check: ${res.status} (installed=v${res.installedVersion}${res.latestVersion ? `, latest=v${res.latestVersion}` : ''})\n`;
    return { ok: res.ok !== false, exitCode: res.ok === false ? 1 : 0, stdout, stderr: '', data: res };
  }

  throw new Error(`Unknown auto-update subcommand: ${sub}`);
}

if (require.main === module) {
  runAutoUpdateCli(process.argv.slice(2))
    .then((res) => {
      if (res.stdout) process.stdout.write(res.stdout);
      if (res.stderr) process.stderr.write(res.stderr);
      process.exitCode = res.exitCode || 0;
    })
    .catch((err) => {
      if (!process.argv.includes('--background')) {
        process.stderr.write(`Error: ${err && err.message ? err.message : String(err)}\n`);
      }
      process.exitCode = 1;
    });
}

module.exports = {
  AUTO_UPDATE_SCHEMA_VERSION,
  DEFAULT_INTERVAL_HOURS,
  MIN_INTERVAL_HOURS,
  MAX_INTERVAL_HOURS,
  LOCK_STALE_MS,
  MAX_STATE_FILE_BYTES,
  MAX_GITHUB_RESPONSE_BYTES,
  DEFAULT_HTTP_TIMEOUT_MS,
  MAX_AUTO_UPDATE_CLI_BYTES,
  CLI_HARNESS_IDS,
  HARDENED_GIT_FLAGS,
  ALLOWED_GITHUB_HOSTS,
  REPO_SLUG,
  REPO_GIT_URL,
  GITHUB_LATEST_RELEASE_URL,
  readInstalledVersion,
  normalizeSemver,
  parseSemverParts,
  compareSemver,
  parseIntervalHours,
  parseEnvBool,
  isEnclaveOrNoNetwork,
  isRunningInCliHarness,
  resolveAutoUpdatePaths,
  shouldDeferToFlashMob,
  defaultAutoUpdateState,
  readAutoUpdateState,
  writeAutoUpdateState,
  updateAutoUpdateConfig,
  isUpdateCheckDue,
  tryAcquireUpdateLock,
  scrubGitEnv,
  fetchJsonHttps,
  fetchLatestVersionViaGitTags,
  fetchLatestReleaseVersion,
  runGitSync,
  runInstallAllScript,
  applyNeckBeardUpdate,
  checkAndMaybeAutoUpdate,
  maybeSpawnBackgroundUpdateCheck,
  getAutoUpdateStatusSummary,
  runAutoUpdateCli,
};
