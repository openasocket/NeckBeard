#!/usr/bin/env node
'use strict';
// Crew Foundry FD-pinned CLI allowlist bridge for NeckBeard (`engine/foundry-bridge.js`).
// Zero third-party dependencies. Strict static 6-tool allowlist:
//   ast-grep (alias: sg), hyperfine, oha, shellcheck, gitleaks, semgrep.
// Security invariants:
// - NEVER allows shells (sh, bash, zsh, cmd, powershell) or interpreters (node, python3, ruby, perl, npx, pip)
// - NEVER allows path-qualified or unlisted binaries
// - shell: false everywhere with scrubbed child env and timeout watchdog
// - Enclave & per-binary safe argument guards:
//     * semgrep: rejects remote --config (http://, https://, registry p/, r/, s/, auto) in --enclave mode
//     * oha: loopback-only URLs by default; non-loopback rejected unless --allow-remote AND non-enclave
//     * all tools: rejects control chars, null bytes, path traversal, and symlink escapes on target paths
// - Execution order: delegates to `crew tool run <name> ...` when `crew` is on PATH and --local-only
//   is not set; otherwise falls back cleanly to direct PATH resolution with regular-file verification
// - Every CLI call caps compact JSON stdout at <= 8192 UTF-8 bytes (writing raw stdout to
//   .local/neckbeard-foundry/ or explicit --out when truncated)
// - `--doctor --json` reports `crew`, all 6 allowlisted CLIs, and `$CREW_CONFIG_DIR/datasets/osv-rustsec/`
//   sync state (zero network calls) in <= 8 KiB JSON.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const {
  assertNonEmptyPath,
  assertNotSymlinkIfExists,
  assertNoAncestorSymlinks,
  filterWindowsPathext,
  isPlainObject,
  readRegularFileBounded,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');
const { findExecutableOnPath } = require('../hooks/tooling');
const { getCrewConfigDir } = require('../hooks/ensemble');
const {
  findSensitiveMatch,
  sanitizeLoad,
} = require('../hooks/surface');

const MAX_STDOUT_BYTES = 8192;
const MAX_INLINE_STDOUT_BYTES = 3584;
const MAX_INLINE_STDERR_BYTES = 1024;
const MAX_SUBPROCESS_BUFFER = 16 * 1024 * 1024;
const MAX_DATASET_MANIFEST_BYTES = 2 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 60 * 1000;
const MIN_TIMEOUT_MS = 1000;
const MAX_TIMEOUT_MS = 600 * 1000;
const DOCTOR_CREW_TIMEOUT_MS = 3000;
const MAX_TOOL_ARGS = 128;
const MAX_ARG_LEN = 4096;

const DATASET_OSV_RUSTSEC = 'osv-rustsec';
const DATASET_CISA_KEV_EPSS = 'cisa-kev-epss';
const DATASET_HINTS = Object.freeze({
  [DATASET_OSV_RUSTSEC]: 'crew datasets sync --dataset osv-rustsec',
  [DATASET_CISA_KEV_EPSS]: 'crew datasets sync --dataset cisa-kev-epss',
});
const DATASET_DATA_EXT_RE = /\.(?:json|jsonl|ndjson|csv)$/i;
const TOOL_INSTALL_HINT = 'node scripts/install-tools.js';

const ALLOWED_TOOL_IDS = Object.freeze([
  'ast-grep',
  'hyperfine',
  'oha',
  'shellcheck',
  'gitleaks',
  'semgrep',
]);

const ALLOWED_TOOL_SPECS = Object.freeze({
  'ast-grep': Object.freeze({
    id: 'ast-grep',
    aliases: Object.freeze(['ast-grep', 'sg']),
    binaries: Object.freeze(['ast-grep', 'sg']),
    category: 'ast',
  }),
  hyperfine: Object.freeze({
    id: 'hyperfine',
    aliases: Object.freeze(['hyperfine']),
    binaries: Object.freeze(['hyperfine']),
    category: 'bench',
  }),
  oha: Object.freeze({
    id: 'oha',
    aliases: Object.freeze(['oha']),
    binaries: Object.freeze(['oha']),
    category: 'bench',
  }),
  shellcheck: Object.freeze({
    id: 'shellcheck',
    aliases: Object.freeze(['shellcheck']),
    binaries: Object.freeze(['shellcheck']),
    category: 'lint',
  }),
  gitleaks: Object.freeze({
    id: 'gitleaks',
    aliases: Object.freeze(['gitleaks']),
    binaries: Object.freeze(['gitleaks']),
    category: 'security',
  }),
  semgrep: Object.freeze({
    id: 'semgrep',
    aliases: Object.freeze(['semgrep']),
    binaries: Object.freeze(['semgrep']),
    category: 'security',
  }),
});

const TOOL_ALIAS_MAP = new Map([
  ['ast-grep', 'ast-grep'],
  ['sg', 'ast-grep'],
  ['hyperfine', 'hyperfine'],
  ['oha', 'oha'],
  ['shellcheck', 'shellcheck'],
  ['gitleaks', 'gitleaks'],
  ['semgrep', 'semgrep'],
]);

const FORBIDDEN_SHELLS_AND_INTERPRETERS = new Set([
  'sh',
  'bash',
  'zsh',
  'dash',
  'ash',
  'csh',
  'tcsh',
  'fish',
  'ksh',
  'cmd',
  'powershell',
  'pwsh',
  'node',
  'nodejs',
  'python',
  'python2',
  'python3',
  'ruby',
  'perl',
  'php',
  'lua',
  'npx',
  'npm',
  'pnpm',
  'yarn',
  'bun',
  'deno',
  'pip',
  'pip3',
  'uv',
  'env',
  'sudo',
  'su',
  'exec',
  'eval',
]);

const SCRUBBED_ENV_KEYS = Object.freeze([
  'NODE_OPTIONS',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'BASH_ENV',
  'ENV',
  'PROMPT_COMMAND',
  'GIT_SSH_COMMAND',
  'GIT_EXEC_PATH',
]);

const EXTRA_SCRUBBED_ENV_UPPER = new Set([
  ...SCRUBBED_ENV_KEYS.map((k) => k.toUpperCase()),
  'NODE_PATH',
  'LD_AUDIT',
  'LD_ORIGIN_PATH',
  'DYLD_FRAMEWORK_PATH',
  'DYLD_FALLBACK_LIBRARY_PATH',
  'DYLD_FORCE_FLAT_NAMESPACE',
  'ZDOTDIR',
  'IFS',
  'PYTHONSTARTUP',
  'PYTHONPATH',
  'RUBYOPT',
  'PERL5OPT',
  'HTTP_PROXY',
  'HTTPS_PROXY',
  'ALL_PROXY',
  'NO_PROXY',
]);

const ENCLAVE_EXTRA_SCRUBBED_UPPER = new Set([
  'SEMGREP_APP_TOKEN',
  'SEMGREP_API_URL',
  'SEMGREP_URL',
  'SEMGREP_SETTINGS_FILE',
]);

const SCRUBBED_ENV_PREFIX_RE = /^GIT_/i;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const ANSI_ESCAPE_RE = /\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])/g;
const BIDI_CONTROL_RE = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/g;
const HYPERFINE_SHELL_META_RE = /[;&|`$<>()\\'"*?~!]/;
const URL_SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//;
const SEMGREP_REMOTE_CONFIG_RE = /^(?:https?|ftp|s3|gs|ssh|git):\/\//i;
const SEMGREP_REGISTRY_CONFIG_RE = /^(?:auto|[prs]\/.+)$/i;

function truncateUtf8(str, maxBytes) {
  const s = String(str || '');
  if (maxBytes <= 0) return '';
  if (Buffer.byteLength(s, 'utf8') <= maxBytes) return s;
  let out = '';
  let used = 0;
  for (const ch of s) {
    const len = Buffer.byteLength(ch, 'utf8');
    if (used + len > maxBytes) break;
    out += ch;
    used += len;
  }
  return out;
}

function sanitizeOutputSnippet(raw, maxBytes) {
  const cleaned = String(raw || '')
    .replace(ANSI_ESCAPE_RE, '')
    .replace(BIDI_CONTROL_RE, '')
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, ' ')
    .replace(/\[((?:CREW|NECKBEARD)-[A-Z0-9_-]+)\]/gi, '($1)');
  let clipped = truncateUtf8(cleaned, maxBytes);
  if (clipped && findSensitiveMatch(clipped)) {
    clipped = truncateUtf8(sanitizeLoad(clipped), maxBytes);
  }
  return clipped;
}

function isEnclaveEnabled(opts = {}, env = process.env) {
  if (opts && opts.enclave === true) return true;
  const safeEnv = env && typeof env === 'object' ? env : {};
  const raw = String(safeEnv.CREW_ENCLAVE || '').trim().toLowerCase();
  return raw === '1' || raw === 'true' || raw === 'yes';
}

function formatTimestamp(nowDate = new Date()) {
  const iso = (nowDate instanceof Date ? nowDate : new Date(nowDate)).toISOString();
  return iso.replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
}

function isPathInsideBase(targetPath, baseDir) {
  const rel = path.relative(path.resolve(baseDir), path.resolve(targetPath));
  return Boolean(rel && rel !== '.' && rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
}

function isPathInsideOrEqual(targetPath, baseDir) {
  const resolvedTarget = path.resolve(targetPath);
  const resolvedBase = path.resolve(baseDir);
  if (resolvedTarget === resolvedBase) return true;
  return isPathInsideBase(resolvedTarget, resolvedBase);
}

function getAllowedTempRoots(env = process.env) {
  const roots = new Set();
  const addRoot = (candidate) => {
    if (typeof candidate !== 'string' || !candidate.trim()) return;
    roots.add(path.resolve(candidate));
    try {
      roots.add(fs.realpathSync(candidate));
    } catch {
      // ignore if temp root does not yet exist
    }
  };
  addRoot(os.tmpdir());
  if (env && typeof env === 'object' && env.CREW_TMP_DIR) {
    addRoot(env.CREW_TMP_DIR);
  }
  return [...roots];
}

function scrubChildEnv(env = process.env, options = {}) {
  const source = env && typeof env === 'object' ? env : {};
  const enclave = Boolean(options && options.enclave);
  const clean = {};
  for (const [key, val] of Object.entries(source)) {
    if (typeof key !== 'string' || !key || CONTROL_CHAR_RE.test(key)) continue;
    if (FORBIDDEN_KEYS.has(key)) continue;
    const upper = key.toUpperCase();
    if (EXTRA_SCRUBBED_ENV_UPPER.has(upper) || SCRUBBED_ENV_PREFIX_RE.test(key)) continue;
    if (enclave && ENCLAVE_EXTRA_SCRUBBED_UPPER.has(upper)) continue;
    if (val === undefined || val === null) continue;
    const strVal = String(val);
    if (strVal.includes('\0')) continue;
    if (process.platform === 'win32' && upper === 'PATHEXT') {
      clean[key] = filterWindowsPathext(strVal).join(';');
    } else {
      clean[key] = strVal;
    }
  }
  if (enclave) {
    clean.CREW_ENCLAVE = '1';
  }
  return clean;
}

// --- Static Tool Allowlist ---

function resolveAllowedTool(rawToolName) {
  if (typeof rawToolName !== 'string' || rawToolName.length === 0) {
    throw new Error(`Invalid tool name: expected one of ${ALLOWED_TOOL_IDS.join(', ')}`);
  }
  if (CONTROL_CHAR_RE.test(rawToolName)) {
    throw new Error('Invalid tool name: contains control characters or null bytes');
  }
  if (rawToolName !== rawToolName.trim()) {
    throw new Error('Invalid tool name: leading or trailing whitespace is not allowed');
  }
  if (
    rawToolName.includes('/') ||
    rawToolName.includes('\\') ||
    rawToolName.includes(':') ||
    rawToolName.includes('..') ||
    path.isAbsolute(rawToolName)
  ) {
    throw new Error(
      `Refusing path-qualified binary "${rawToolName}": only bare allowlisted tool names (${ALLOWED_TOOL_IDS.join(', ')}) are permitted`
    );
  }

  const lowered = rawToolName.toLowerCase();
  const baseNoExt = lowered.replace(/\.(?:exe|cmd|bat|com|sh|ps1)$/i, '');
  if (FORBIDDEN_SHELLS_AND_INTERPRETERS.has(lowered) || FORBIDDEN_SHELLS_AND_INTERPRETERS.has(baseNoExt)) {
    throw new Error(
      `Refusing shell or interpreter binary "${rawToolName}": only allowlisted Foundry tools (${ALLOWED_TOOL_IDS.join(', ')}) are permitted`
    );
  }

  const canonical = TOOL_ALIAS_MAP.get(rawToolName);
  if (!canonical) {
    throw new Error(
      `Refusing unlisted binary "${rawToolName}": allowed tools are ${ALLOWED_TOOL_IDS.join(', ')}`
    );
  }

  const spec = ALLOWED_TOOL_SPECS[canonical];
  const preferredBinaries = rawToolName === 'sg'
    ? ['sg', 'ast-grep']
    : [...spec.binaries];

  return {
    requested: rawToolName,
    canonical: spec.id,
    binaries: preferredBinaries,
    category: spec.category,
  };
}

function isToolAllowed(rawToolName) {
  try {
    resolveAllowedTool(rawToolName);
    return true;
  } catch {
    return false;
  }
}

// --- Path & URL Guards ---

function validateRepoRoot(repoRootInput) {
  assertNonEmptyPath(repoRootInput, 'repo root');
  if (CONTROL_CHAR_RE.test(repoRootInput)) {
    throw new Error('Invalid repo root: contains control characters');
  }
  const resolved = assertNoAncestorSymlinks(repoRootInput, 'repo root');
  const st = assertNotSymlinkIfExists(resolved, 'repo root');
  if (!st || !st.isDirectory()) {
    throw new Error(`Repo root does not exist or is not a directory: ${repoRootInput}`);
  }
  return resolved;
}

function validateTargetPath(rawPath, repoRoot, label = 'target path', options = {}) {
  assertNonEmptyPath(rawPath, label);
  if (CONTROL_CHAR_RE.test(rawPath)) {
    throw new Error(`Invalid ${label}: contains control characters or null bytes`);
  }
  const trimmed = rawPath.trim();
  const allowTemp = Boolean(options && options.allowTemp);
  const env = (options && options.env) || process.env;
  const resolvedRoot = path.resolve(repoRoot);
  const isAbs = path.isAbsolute(trimmed) || /^[A-Za-z]:[\\/]/.test(trimmed);
  const resolved = isAbs ? path.resolve(trimmed) : path.resolve(resolvedRoot, trimmed);

  const insideRepo = isPathInsideOrEqual(resolved, resolvedRoot);
  if (!insideRepo) {
    if (allowTemp && isAbs) {
      const allowedTemps = getAllowedTempRoots(env);
      const insideTemp = allowedTemps.some((tmpRoot) => isPathInsideBase(resolved, tmpRoot));
      if (!insideTemp) {
        throw new Error(`Refusing ${label} outside repo root or temp directory: ${rawPath}`);
      }
    } else {
      throw new Error(`Refusing ${label} escaping repo root: ${rawPath}`);
    }
  }

  assertNoAncestorSymlinks(resolved, label, insideRepo ? resolvedRoot : null);
  assertNotSymlinkIfExists(resolved, label);
  return {
    resolved,
    insideRepo,
  };
}

function validateOutPath(repoRoot, toolSlug, explicitOut, nowDate = new Date(), env = process.env) {
  const resolvedRoot = path.resolve(repoRoot);
  if (explicitOut) {
    assertNonEmptyPath(explicitOut, '--out');
    if (CONTROL_CHAR_RE.test(explicitOut)) {
      throw new Error('Invalid --out path: contains control characters');
    }
    const isAbs = path.isAbsolute(explicitOut) || /^[A-Za-z]:[\\/]/.test(explicitOut);
    const resolvedOut = isAbs
      ? path.resolve(explicitOut)
      : path.resolve(resolvedRoot, explicitOut);
    const rel = path.relative(resolvedRoot, resolvedOut);
    const insideRepo = Boolean(rel && rel !== '.' && rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
    if (!isAbs && !insideRepo) {
      throw new Error(`Refusing relative --out outside repo root: ${explicitOut}`);
    }
    if (isAbs && !insideRepo) {
      const allowedTemps = getAllowedTempRoots(env);
      const insideTemp = allowedTemps.some((tmpRoot) => isPathInsideBase(resolvedOut, tmpRoot));
      if (!insideTemp) {
        throw new Error(`Refusing --out outside repo root or temp directory: ${explicitOut}`);
      }
    }
    assertNoAncestorSymlinks(resolvedOut, '--out', insideRepo ? resolvedRoot : null);
    const st = assertNotSymlinkIfExists(resolvedOut, '--out');
    if (st && !st.isFile()) {
      throw new Error(`Refusing non-regular file path for --out: ${explicitOut}`);
    }
    const display = insideRepo ? rel.split(path.sep).join('/') : resolvedOut;
    return { resolved: resolvedOut, display, insideRepo, explicit: true };
  }

  const ts = formatTimestamp(nowDate);
  const safeSlug = String(toolSlug || 'tool').replace(/[^a-z0-9_-]/gi, '') || 'tool';
  const dir = path.join(resolvedRoot, '.local', 'neckbeard-foundry');
  const fileName = `${safeSlug}-${ts}.out`;
  const resolvedArtifact = path.join(dir, fileName);
  assertNoAncestorSymlinks(resolvedArtifact, 'foundry artifact', resolvedRoot);
  const st = assertNotSymlinkIfExists(resolvedArtifact, 'foundry artifact');
  if (st && !st.isFile()) {
    throw new Error(`Refusing non-regular file at foundry artifact path: ${fileName}`);
  }
  return {
    resolved: resolvedArtifact,
    display: `.local/neckbeard-foundry/${fileName}`,
    insideRepo: true,
    explicit: false,
  };
}

function validateOhaUrl(rawUrl, options = {}) {
  const allowRemote = Boolean(options && options.allowRemote);
  const enclave = Boolean(options && options.enclave);

  if (enclave && allowRemote) {
    throw new Error('Refusing --allow-remote in enclave mode (--enclave or CREW_ENCLAVE=1)');
  }
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw new Error('Invalid oha URL: expected a non-empty http:// or https:// URL');
  }
  if (CONTROL_CHAR_RE.test(rawUrl)) {
    throw new Error('Invalid oha URL: contains control characters or null bytes');
  }

  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error(`Invalid oha URL: failed to parse "${rawUrl}"`);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Refusing disallowed oha URL protocol "${parsed.protocol}": only http: and https: are permitted`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('Refusing oha URL with embedded credentials');
  }

  const rawHost = String(parsed.hostname || '').toLowerCase();
  if (!rawHost) {
    throw new Error('Invalid oha URL: missing hostname');
  }
  const host = rawHost.startsWith('[') && rawHost.endsWith(']') ? rawHost.slice(1, -1) : rawHost;
  const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '::1';
  const isLinkLocalOrMetadata =
    /^169\.254\.\d{1,3}\.\d{1,3}$/.test(host) ||
    /^fe[89ab][0-9a-f]:/i.test(host) ||
    /^::ffff:(?:169\.254\.|a9fe:)/i.test(host) ||
    host === 'fd00:ec2::254' ||
    host === 'metadata.google.internal';

  if (isLinkLocalOrMetadata) {
    throw new Error(`Refusing link-local or cloud metadata host "${parsed.hostname}" for oha`);
  }
  if (!isLoopback) {
    if (enclave) {
      throw new Error(`Refusing non-loopback oha URL host "${parsed.hostname}" in enclave mode`);
    }
    if (!allowRemote) {
      throw new Error(`Refusing non-loopback oha URL host "${parsed.hostname}" without --allow-remote`);
    }
  }

  return {
    href: parsed.href,
    hostname: parsed.hostname,
    isLoopback,
  };
}

// --- Per-Binary Safe Argument Guards ---

function splitFlagToken(token) {
  const eqIdx = token.indexOf('=');
  if (eqIdx > 0) {
    return { flag: token.slice(0, eqIdx), inlineValue: token.slice(eqIdx + 1), hasInline: true };
  }
  return { flag: token, inlineValue: null, hasInline: false };
}

function validateBaseArgs(toolArgs) {
  if (!Array.isArray(toolArgs)) {
    throw new Error('Invalid tool arguments: expected an array of strings');
  }
  if (toolArgs.length > MAX_TOOL_ARGS) {
    throw new Error(`Refusing excessive argument count (${toolArgs.length} > ${MAX_TOOL_ARGS})`);
  }
  const clean = [];
  for (let i = 0; i < toolArgs.length; i += 1) {
    const arg = toolArgs[i];
    if (typeof arg !== 'string') {
      throw new Error(`Invalid tool argument at index ${i}: expected string`);
    }
    if (arg.length > MAX_ARG_LEN) {
      throw new Error(`Invalid tool argument at index ${i}: exceeds max length of ${MAX_ARG_LEN} chars`);
    }
    if (CONTROL_CHAR_RE.test(arg)) {
      throw new Error(`Refusing unsafe argument at index ${i}: contains control characters or null bytes`);
    }
    clean.push(arg);
  }
  return clean;
}

function validateSemgrepConfigValue(rawVal, options) {
  const { enclave, repoRoot, env } = options;
  const trimmed = String(rawVal || '').trim();
  if (!trimmed) {
    throw new Error('Invalid semgrep --config value: empty');
  }
  if (URL_SCHEME_RE.test(trimmed)) {
    if (enclave) {
      throw new Error(`Refusing remote semgrep --config "${trimmed}" in enclave mode`);
    }
    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new Error(`Invalid semgrep --config URL "${trimmed}"`);
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error(`Refusing disallowed semgrep --config protocol "${parsed.protocol}"`);
    }
    if (parsed.username || parsed.password) {
      throw new Error('Refusing semgrep --config URL with embedded credentials');
    }
    const rawHost = String(parsed.hostname || '').toLowerCase();
    const host = rawHost.startsWith('[') && rawHost.endsWith(']') ? rawHost.slice(1, -1) : rawHost;
    if (
      /^169\.254\.\d{1,3}\.\d{1,3}$/.test(host) ||
      /^fe[89ab][0-9a-f]:/i.test(host) ||
      /^::ffff:(?:169\.254\.|a9fe:)/i.test(host) ||
      host === 'fd00:ec2::254' ||
      host === 'metadata.google.internal'
    ) {
      throw new Error(`Refusing link-local or cloud metadata host "${parsed.hostname}" in semgrep --config`);
    }
    return;
  }
  if (SEMGREP_REMOTE_CONFIG_RE.test(trimmed) || SEMGREP_REGISTRY_CONFIG_RE.test(trimmed)) {
    if (enclave) {
      throw new Error(`Refusing remote/registry semgrep --config "${trimmed}" in enclave mode`);
    }
    return;
  }
  // Local config file or directory path — enforce containment and symlink checks.
  validateTargetPath(trimmed, repoRoot, 'semgrep --config path', { env });
}

function validateSemgrepArgs(args, options) {
  const { enclave, repoRoot, env } = options;
  const FORBIDDEN_ALWAYS = new Set(['--login', '--publish-token', '--upload-findings', '--publish-deployment']);
  const FORBIDDEN_ENCLAVE = new Set(['--pro', '--pro-languages', '--pro-intrafile', '--supply-chain']);
  const CONFIG_FLAGS = new Set(['--config', '-c', '-f', '--rules']);
  const PATH_VALUE_FLAGS = new Set(['--output', '-o', '--baseline-commit-file', '--exclude-rule-file', '--target-file']);
  const NON_PATH_VALUE_FLAGS = new Set([
    '--lang', '-l', '--pattern', '-e', '--severity', '--exclude', '--include', '--exclude-rule',
    '--jobs', '-j', '--timeout', '--max-target-bytes', '--max-memory', '--metrics', '--sarif-output',
    '--json-output', '--baseline-commit', '--time',
  ]);
  const OUTPUT_PATH_FLAGS = new Set(['--output', '-o', '--sarif-output', '--json-output']);
  const SUBCOMMANDS = new Set(['scan', 'test', 'validate', 'show']);
  const FORBIDDEN_SUBCOMMANDS = new Set(['login', 'logout', 'publish', 'ci', 'install-semgrep-pro']);

  let afterDoubleDash = false;
  let sawSubcommand = false;

  for (let i = 0; i < args.length; i += 1) {
    const token = args[i];
    if (!afterDoubleDash && token === '--') {
      afterDoubleDash = true;
      continue;
    }

    if (!afterDoubleDash && token.startsWith('-')) {
      const { flag, inlineValue, hasInline } = splitFlagToken(token);

      if (FORBIDDEN_ALWAYS.has(flag)) {
        throw new Error(`Refusing disallowed semgrep flag "${flag}"`);
      }
      if (enclave && FORBIDDEN_ENCLAVE.has(flag)) {
        throw new Error(`Refusing network-dependent semgrep flag "${flag}" in enclave mode`);
      }

      // Attached short flags like -chttps://... or -fhttps://...
      if (!hasInline && (token.startsWith('-c') || token.startsWith('-f')) && token.length > 2) {
        validateSemgrepConfigValue(token.slice(2), options);
        continue;
      }

      if (CONFIG_FLAGS.has(flag)) {
        const val = hasInline ? inlineValue : args[i + 1];
        if (!hasInline) {
          if (val === undefined) throw new Error(`Missing value for semgrep ${flag}`);
          i += 1;
        }
        validateSemgrepConfigValue(val, options);
        continue;
      }

      if (flag === '--metrics') {
        const val = hasInline ? inlineValue : args[i + 1];
        if (!hasInline) {
          if (val === undefined) throw new Error('Missing value for semgrep --metrics');
          i += 1;
        }
        if (enclave && String(val).trim().toLowerCase() !== 'off') {
          throw new Error(`Refusing semgrep --metrics=${val} in enclave mode (must be off)`);
        }
        continue;
      }

      if (OUTPUT_PATH_FLAGS.has(flag)) {
        const val = hasInline ? inlineValue : args[i + 1];
        if (!hasInline) {
          if (val === undefined) throw new Error(`Missing value for semgrep ${flag}`);
          i += 1;
        }
        validateTargetPath(val, repoRoot, `semgrep ${flag}`, { allowTemp: true, env });
        continue;
      }

      if (PATH_VALUE_FLAGS.has(flag)) {
        const val = hasInline ? inlineValue : args[i + 1];
        if (!hasInline) {
          if (val === undefined) throw new Error(`Missing value for semgrep ${flag}`);
          i += 1;
        }
        validateTargetPath(val, repoRoot, `semgrep ${flag}`, { env });
        continue;
      }

      if (NON_PATH_VALUE_FLAGS.has(flag)) {
        if (!hasInline) {
          if (args[i + 1] === undefined) throw new Error(`Missing value for semgrep ${flag}`);
          i += 1;
        }
        continue;
      }

      continue;
    }

    if (!afterDoubleDash && !sawSubcommand && i === 0) {
      if (FORBIDDEN_SUBCOMMANDS.has(token)) {
        throw new Error(`Refusing disallowed semgrep subcommand "${token}"`);
      }
      if (SUBCOMMANDS.has(token)) {
        sawSubcommand = true;
        continue;
      }
    }

    validateTargetPath(token, repoRoot, 'semgrep target path', { env });
  }

  const extraEnv = {
    SEMGREP_SEND_METRICS: 'off',
    SEMGREP_ENABLE_VERSION_CHECK: '0',
  };
  return { argv: [...args], extraEnv };
}

function validateOhaArgs(args, options) {
  const { enclave, allowRemote, repoRoot, env } = options;
  if (enclave && allowRemote) {
    throw new Error('Refusing --allow-remote in enclave mode (--enclave or CREW_ENCLAVE=1)');
  }
  const loopbackOnly = enclave || !allowRemote;

  const VALUE_FLAGS = new Set([
    '-n', '-c', '-q', '-z', '-m', '-H', '-t', '-A', '-T', '-d', '-D', '-a', '-x',
    '--requests', '--connections', '--qps', '--duration', '--method', '--header',
    '--timeout', '--accept-header', '--content-type', '--data', '--data-file',
    '--basic-auth', '--http-version', '--host', '--output-format', '--redirect',
    '--fps', '--burst-delay', '--burst-rate', '--rand-regex-url', '--max-repeat',
    '--proxy', '--http-proxy', '--connect-to', '--unix-socket', '--urls-from-file',
    '--cacert', '--cert', '--key', '--db-url',
  ]);
  const LOOPBACK_FORBIDDEN_FLAGS = new Set([
    '--proxy', '-x', '--http-proxy', '--connect-to', '--unix-socket', '--urls-from-file',
  ]);
  const PATH_FLAGS = new Set(['-D', '--data-file', '--urls-from-file', '--cacert', '--cert', '--key']);

  let afterDoubleDash = false;
  let sawUrl = false;
  let hasExplicitRedirect = false;

  for (let i = 0; i < args.length; i += 1) {
    const token = args[i];
    if (!afterDoubleDash && token === '--') {
      afterDoubleDash = true;
      continue;
    }

    if (!afterDoubleDash && token.startsWith('-')) {
      const { flag, inlineValue, hasInline } = splitFlagToken(token);

      if (!hasInline && token.startsWith('-x') && token.length > 2) {
        if (loopbackOnly) {
          throw new Error('Refusing oha flag "-x" in loopback-only/enclave mode');
        }
        continue;
      }
      if (!hasInline && token.startsWith('-D') && token.length > 2) {
        validateTargetPath(token.slice(2), repoRoot, 'oha -D', { env });
        continue;
      }

      if (loopbackOnly && LOOPBACK_FORBIDDEN_FLAGS.has(flag)) {
        throw new Error(`Refusing oha flag "${flag}" in loopback-only/enclave mode`);
      }

      if (flag === '--redirect') {
        const val = hasInline ? inlineValue : args[i + 1];
        if (!hasInline) {
          if (val === undefined) throw new Error('Missing value for oha --redirect');
          i += 1;
        }
        hasExplicitRedirect = true;
        if (loopbackOnly && String(val).trim() !== '0') {
          throw new Error(`Refusing oha --redirect=${val} in loopback-only/enclave mode (must be 0)`);
        }
        continue;
      }

      if (PATH_FLAGS.has(flag)) {
        const val = hasInline ? inlineValue : args[i + 1];
        if (!hasInline) {
          if (val === undefined) throw new Error(`Missing value for oha ${flag}`);
          i += 1;
        }
        validateTargetPath(val, repoRoot, `oha ${flag}`, { env });
        continue;
      }

      if (VALUE_FLAGS.has(flag)) {
        if (!hasInline) {
          if (args[i + 1] === undefined) throw new Error(`Missing value for oha ${flag}`);
          i += 1;
        }
        continue;
      }

      continue;
    }

    validateOhaUrl(token, { enclave, allowRemote });
    sawUrl = true;
  }

  const effectiveArgv = [...args];
  if (sawUrl && loopbackOnly && !hasExplicitRedirect) {
    effectiveArgv.unshift('--redirect', '0');
  }
  return { argv: effectiveArgv, extraEnv: {} };
}

function validateAstGrepArgs(args, options) {
  const { repoRoot, env } = options;
  const ALLOWED_SUBCOMMANDS = new Set(['run', 'scan', 'test']);
  const FORBIDDEN_SUBCOMMANDS = new Set(['lsp', 'new', 'completions']);
  const FORBIDDEN_FLAGS = new Set(['-i', '--interactive', '-U', '--update-all']);
  const NON_PATH_VALUE_FLAGS = new Set([
    '-p', '--pattern', '-l', '--lang', '--selector', '--strictness', '--inline-rules',
    '--globs', '--color', '-A', '--after', '-B', '--before', '-C', '--context',
    '-j', '--threads', '--heading', '--format', '--filter', '--error', '--warning',
    '--info', '--hint', '--off', '--debug-query', '--stdin',
  ]);
  const PATH_VALUE_FLAGS = new Set(['-c', '--config', '--rule', '--inspect']);

  let afterDoubleDash = false;
  let subcommand = null;

  for (let i = 0; i < args.length; i += 1) {
    const token = args[i];
    if (!afterDoubleDash && token === '--') {
      afterDoubleDash = true;
      continue;
    }

    if (!afterDoubleDash && i === 0 && !token.startsWith('-')) {
      if (FORBIDDEN_SUBCOMMANDS.has(token)) {
        throw new Error(`Refusing disallowed ast-grep subcommand "${token}"`);
      }
      if (ALLOWED_SUBCOMMANDS.has(token)) {
        subcommand = token;
        continue;
      }
    }

    if (!afterDoubleDash && token.startsWith('-')) {
      const { flag, inlineValue, hasInline } = splitFlagToken(token);
      if (FORBIDDEN_FLAGS.has(flag)) {
        throw new Error(`Refusing interactive or mutating ast-grep flag "${flag}"`);
      }
      if (!hasInline && token.startsWith('-c') && token.length > 2) {
        validateTargetPath(token.slice(2), repoRoot, 'ast-grep -c', { env });
        continue;
      }
      if (!hasInline && token.startsWith('-r') && token.length > 2) {
        if (subcommand === 'scan' || subcommand === 'test') {
          validateTargetPath(token.slice(2), repoRoot, 'ast-grep -r rule path', { env });
        }
        continue;
      }
      if (flag === '--json') {
        // --json is either bare or --json=<style>; never consumes next token.
        continue;
      }
      if (flag === '-r') {
        // In `scan` or `test`, `-r` is `--rule <path>`; in `run`/bare mode, `-r` is `--rewrite <pattern>`.
        const val = hasInline ? inlineValue : args[i + 1];
        if (!hasInline) {
          if (val === undefined) throw new Error('Missing value for ast-grep -r');
          i += 1;
        }
        if (subcommand === 'scan' || subcommand === 'test') {
          validateTargetPath(val, repoRoot, 'ast-grep -r rule path', { env });
        }
        continue;
      }
      if (flag === '--rewrite') {
        if (!hasInline) {
          if (args[i + 1] === undefined) throw new Error('Missing value for ast-grep --rewrite');
          i += 1;
        }
        continue;
      }
      if (PATH_VALUE_FLAGS.has(flag)) {
        const val = hasInline ? inlineValue : args[i + 1];
        if (!hasInline) {
          if (val === undefined) throw new Error(`Missing value for ast-grep ${flag}`);
          i += 1;
        }
        if (flag !== '--inspect') {
          validateTargetPath(val, repoRoot, `ast-grep ${flag}`, { env });
        }
        continue;
      }
      if (NON_PATH_VALUE_FLAGS.has(flag)) {
        if (!hasInline) {
          if (args[i + 1] === undefined) throw new Error(`Missing value for ast-grep ${flag}`);
          i += 1;
        }
        continue;
      }
      continue;
    }

    validateTargetPath(token, repoRoot, 'ast-grep target path', { env });
  }

  return { argv: [...args], extraEnv: {} };
}

function validateShellcheckArgs(args, options) {
  const { repoRoot, env } = options;
  const NON_PATH_VALUE_FLAGS = new Set([
    '-f', '--format', '-s', '--shell', '-S', '--severity', '-e', '--exclude',
    '-i', '--include', '-o', '--enable', '-W', '--wiki-link-count', '-C', '--color',
  ]);
  const PATH_VALUE_FLAGS = new Set(['-P', '--source-path', '--rcfile']);

  let afterDoubleDash = false;
  for (let i = 0; i < args.length; i += 1) {
    const token = args[i];
    if (!afterDoubleDash && token === '--') {
      afterDoubleDash = true;
      continue;
    }
    if (!afterDoubleDash && token.startsWith('-')) {
      const { flag, inlineValue, hasInline } = splitFlagToken(token);
      if (!hasInline && token.startsWith('-P') && token.length > 2) {
        for (const part of token.slice(2).split(path.delimiter)) {
          if (!part || part === 'SCRIPTDIR') continue;
          validateTargetPath(part, repoRoot, 'shellcheck -P', { env });
        }
        continue;
      }
      if (PATH_VALUE_FLAGS.has(flag)) {
        const val = hasInline ? inlineValue : args[i + 1];
        if (!hasInline) {
          if (val === undefined) throw new Error(`Missing value for shellcheck ${flag}`);
          i += 1;
        }
        if (flag === '-P' || flag === '--source-path') {
          for (const part of String(val).split(path.delimiter)) {
            if (!part || part === 'SCRIPTDIR') continue;
            validateTargetPath(part, repoRoot, `shellcheck ${flag}`, { env });
          }
        } else {
          validateTargetPath(val, repoRoot, `shellcheck ${flag}`, { env });
        }
        continue;
      }
      if (NON_PATH_VALUE_FLAGS.has(flag)) {
        if (!hasInline) {
          if (args[i + 1] === undefined) throw new Error(`Missing value for shellcheck ${flag}`);
          i += 1;
        }
        continue;
      }
      continue;
    }
    validateTargetPath(token, repoRoot, 'shellcheck target path', { env });
  }
  return { argv: [...args], extraEnv: {} };
}

function validateGitleaksArgs(args, options) {
  const { repoRoot, env } = options;
  const ALLOWED_SUBCOMMANDS = new Set(['detect', 'protect', 'git', 'dir', 'version', 'help']);
  const FORBIDDEN_SUBCOMMANDS = new Set(['stdin']);
  const PATH_VALUE_FLAGS = new Set([
    '-s', '--source', '-c', '--config', '-b', '--baseline-path', '--gitleaks-ignore-path',
  ]);
  const OUTPUT_PATH_FLAGS = new Set(['-r', '--report-path']);
  const NON_PATH_VALUE_FLAGS = new Set([
    '-f', '--report-format', '-l', '--log-level', '--log-opts', '--max-target-megabytes',
    '--redact', '--exit-code', '--enable-rule',
  ]);

  let afterDoubleDash = false;
  let sawSubcommand = false;

  for (let i = 0; i < args.length; i += 1) {
    const token = args[i];
    if (!afterDoubleDash && token === '--') {
      afterDoubleDash = true;
      continue;
    }
    if (!afterDoubleDash && !sawSubcommand && i === 0 && !token.startsWith('-')) {
      if (FORBIDDEN_SUBCOMMANDS.has(token)) {
        throw new Error(`Refusing disallowed gitleaks subcommand "${token}"`);
      }
      if (ALLOWED_SUBCOMMANDS.has(token)) {
        sawSubcommand = true;
        continue;
      }
    }
    if (!afterDoubleDash && token.startsWith('-')) {
      const { flag, inlineValue, hasInline } = splitFlagToken(token);
      if (!hasInline && token.length > 2 && (token.startsWith('-s') || token.startsWith('-c') || token.startsWith('-b'))) {
        validateTargetPath(token.slice(2), repoRoot, `gitleaks ${token.slice(0, 2)}`, { env });
        continue;
      }
      if (!hasInline && token.length > 2 && token.startsWith('-r')) {
        validateTargetPath(token.slice(2), repoRoot, 'gitleaks -r', { allowTemp: true, env });
        continue;
      }
      if (OUTPUT_PATH_FLAGS.has(flag)) {
        const val = hasInline ? inlineValue : args[i + 1];
        if (!hasInline) {
          if (val === undefined) throw new Error(`Missing value for gitleaks ${flag}`);
          i += 1;
        }
        validateTargetPath(val, repoRoot, `gitleaks ${flag}`, { allowTemp: true, env });
        continue;
      }
      if (PATH_VALUE_FLAGS.has(flag)) {
        const val = hasInline ? inlineValue : args[i + 1];
        if (!hasInline) {
          if (val === undefined) throw new Error(`Missing value for gitleaks ${flag}`);
          i += 1;
        }
        validateTargetPath(val, repoRoot, `gitleaks ${flag}`, { env });
        continue;
      }
      if (NON_PATH_VALUE_FLAGS.has(flag)) {
        if (!hasInline) {
          if (args[i + 1] === undefined) throw new Error(`Missing value for gitleaks ${flag}`);
          i += 1;
        }
        continue;
      }
      continue;
    }
    validateTargetPath(token, repoRoot, 'gitleaks target path', { env });
  }

  return { argv: [...args], extraEnv: {} };
}

function validateHyperfineArgs(args, options) {
  const { repoRoot, env } = options;
  const FORBIDDEN_FLAGS = new Set([
    '--prepare', '-p', '--cleanup', '-c', '--setup', '-s', '--conclude',
  ]);
  const EXPORT_PATH_FLAGS = new Set([
    '--export-json', '--export-csv', '--export-markdown', '--export-asciidoc', '--export-orgmode',
    '--input', '--output',
  ]);
  const NON_PATH_VALUE_FLAGS = new Set([
    '-w', '--warmup', '-m', '--min-runs', '-M', '--max-runs', '-r', '--runs',
    '-u', '--time-unit', '--style', '--sort', '-n', '--command-name',
    '-P', '--parameter-scan', '-D', '--parameter-step-size', '-L', '--parameter-list',
    '--reference', '--reference-name',
  ]);

  let afterDoubleDash = false;
  let hasShellNone = false;
  let sawCommand = false;

  for (let i = 0; i < args.length; i += 1) {
    const token = args[i];
    if (!afterDoubleDash && token === '--') {
      afterDoubleDash = true;
      continue;
    }
    if (!afterDoubleDash && token.startsWith('-')) {
      const { flag, inlineValue, hasInline } = splitFlagToken(token);
      if (!hasInline && token.length > 2 && (token.startsWith('-p') || token.startsWith('-c') || token.startsWith('-s'))) {
        throw new Error(`Refusing shell-executing hyperfine flag "${token.slice(0, 2)}"`);
      }
      if (!hasInline && token.length > 2 && token.startsWith('-S')) {
        const val = token.slice(2);
        if (val.trim().toLowerCase() !== 'none') {
          throw new Error(`Refusing hyperfine -S=${val}: only --shell=none is permitted`);
        }
        hasShellNone = true;
        continue;
      }
      if (FORBIDDEN_FLAGS.has(flag)) {
        throw new Error(`Refusing shell-executing hyperfine flag "${flag}"`);
      }
      if (flag === '--shell' || flag === '-S') {
        const val = hasInline ? inlineValue : args[i + 1];
        if (!hasInline) {
          if (val === undefined) throw new Error(`Missing value for hyperfine ${flag}`);
          i += 1;
        }
        if (String(val).trim().toLowerCase() !== 'none') {
          throw new Error(`Refusing hyperfine ${flag}=${val}: only --shell=none is permitted`);
        }
        hasShellNone = true;
        continue;
      }
      if (EXPORT_PATH_FLAGS.has(flag)) {
        const val = hasInline ? inlineValue : args[i + 1];
        if (!hasInline) {
          if (val === undefined) throw new Error(`Missing value for hyperfine ${flag}`);
          i += 1;
        }
        if (flag === '--output' && (val === 'pipe' || val === 'null' || val === 'inherit')) {
          continue;
        }
        validateTargetPath(val, repoRoot, `hyperfine ${flag}`, { allowTemp: true, env });
        continue;
      }
      if (NON_PATH_VALUE_FLAGS.has(flag)) {
        if (!hasInline) {
          if (args[i + 1] === undefined) throw new Error(`Missing value for hyperfine ${flag}`);
          i += 1;
        }
        continue;
      }
      continue;
    }

    if (HYPERFINE_SHELL_META_RE.test(token)) {
      throw new Error('Refusing hyperfine command containing shell metacharacters');
    }
    sawCommand = true;
  }

  const effectiveArgv = [...args];
  if (sawCommand && !hasShellNone) {
    effectiveArgv.unshift('--shell=none');
  }
  return { argv: effectiveArgv, extraEnv: {} };
}

function validateToolArgs(rawToolName, toolArgs = [], options = {}) {
  const toolSpec = resolveAllowedTool(rawToolName);
  const cleanArgs = validateBaseArgs(toolArgs);
  const enclave = Boolean(options && options.enclave);
  const allowRemote = Boolean(options && options.allowRemote);
  const env = (options && options.env) || process.env;
  const repoRoot = options && options.repoRoot
    ? validateRepoRoot(options.repoRoot)
    : validateRepoRoot(process.cwd());

  const ctx = { enclave, allowRemote, repoRoot, env };

  let validated;
  switch (toolSpec.canonical) {
    case 'semgrep':
      validated = validateSemgrepArgs(cleanArgs, ctx);
      break;
    case 'oha':
      validated = validateOhaArgs(cleanArgs, ctx);
      break;
    case 'ast-grep':
      validated = validateAstGrepArgs(cleanArgs, ctx);
      break;
    case 'shellcheck':
      validated = validateShellcheckArgs(cleanArgs, ctx);
      break;
    case 'gitleaks':
      validated = validateGitleaksArgs(cleanArgs, ctx);
      break;
    case 'hyperfine':
      validated = validateHyperfineArgs(cleanArgs, ctx);
      break;
    default:
      throw new Error(`Unsupported tool "${toolSpec.canonical}"`);
  }

  return {
    toolSpec,
    argv: validated.argv,
    extraEnv: validated.extraEnv || {},
    repoRoot,
  };
}

// --- Executable Resolution & Verification ---

function verifyResolvedExecutable(binaryPath, isInjectedFinder) {
  assertNonEmptyPath(binaryPath, 'resolved executable');
  if (CONTROL_CHAR_RE.test(binaryPath)) {
    throw new Error('Invalid executable path: contains control characters');
  }
  if (!path.isAbsolute(binaryPath)) {
    throw new Error(`Refusing non-absolute executable path: ${binaryPath}`);
  }
  if (isInjectedFinder) {
    return binaryPath;
  }

  // Canonicalize Homebrew/shim symlinks to their real executable target and verify via fstat.
  const realPath = fs.realpathSync(binaryPath);
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(realPath, flags);
  try {
    const fst = fs.fstatSync(fd);
    if (!fst.isFile()) {
      throw new Error(`Refusing non-regular executable file: ${realPath}`);
    }
    if (process.platform !== 'win32' && (fst.mode & 0o111) === 0) {
      throw new Error(`Refusing non-executable file: ${realPath}`);
    }
    if (process.platform !== 'win32' && (fst.mode & 0o002) !== 0) {
      throw new Error(`Refusing world-writable executable file: ${realPath}`);
    }
  } finally {
    fs.closeSync(fd);
  }
  return realPath;
}

function resolveLocalBinary(toolSpec, env, findBin, isInjectedFinder) {
  for (const binName of toolSpec.binaries) {
    const found = findBin(binName, env);
    if (found) {
      const verified = verifyResolvedExecutable(found, isInjectedFinder);
      return { binary: binName, path: found, resolvedPath: verified };
    }
  }
  return null;
}

// --- Dataset Sync State Probe (Zero Network, O_NOFOLLOW) ---

function probeOfflineDatasetState(datasetName, env = process.env) {
  const hint = DATASET_HINTS[datasetName] || `crew datasets sync --dataset ${datasetName}`;
  let configDir;
  try {
    configDir = getCrewConfigDir(env);
    assertNonEmptyPath(configDir, 'CREW_CONFIG_DIR');
    if (CONTROL_CHAR_RE.test(configDir)) {
      throw new Error('Invalid CREW_CONFIG_DIR: contains control characters');
    }
  } catch (err) {
    return {
      dataset: datasetName,
      synced: false,
      status: 'invalid-config-dir',
      error: err && err.message ? err.message : String(err),
      hint,
    };
  }

  const datasetDir = path.join(path.resolve(configDir), 'datasets', datasetName);
  try {
    assertNoAncestorSymlinks(datasetDir, `${datasetName} dataset directory`);
    const dirStat = assertNotSymlinkIfExists(datasetDir, `${datasetName} dataset directory`);
    if (!dirStat) {
      return {
        dataset: datasetName,
        synced: false,
        status: 'dataset-not-synced',
        version: null,
        hasManifest: false,
        fileCount: 0,
        hint,
      };
    }
    if (!dirStat.isDirectory()) {
      return {
        dataset: datasetName,
        synced: false,
        status: 'invalid-dataset-path',
        error: 'Dataset path is not a directory',
        hint,
      };
    }

    let version = null;
    let hasManifest = false;
    let fileCount = 0;

    const currentPath = path.join(datasetDir, 'current.json');
    const currentStat = assertNotSymlinkIfExists(currentPath, `${datasetName} current.json`);
    if (currentStat && currentStat.isFile()) {
      hasManifest = true;
      const raw = readRegularFileBounded(currentPath, MAX_DATASET_MANIFEST_BYTES, `${datasetName} current.json`, datasetDir);
      const parsed = JSON.parse(raw);
      if (!isPlainObject(parsed)) {
        throw new Error('current.json must be a JSON object');
      }
      if (typeof parsed.version === 'string' && parsed.version.trim()) {
        version = truncateUtf8(parsed.version.trim(), 64);
      } else if (typeof parsed.snapshot === 'string' && parsed.snapshot.trim()) {
        version = truncateUtf8(parsed.snapshot.trim(), 64);
      }
      if (Array.isArray(parsed.files)) {
        fileCount = parsed.files.length;
      } else if (isPlainObject(parsed.files)) {
        fileCount = Object.keys(parsed.files).length;
      } else if (isPlainObject(parsed.checksums)) {
        fileCount = Object.keys(parsed.checksums).length;
      } else if (isPlainObject(parsed.digests)) {
        fileCount = Object.keys(parsed.digests).length;
      } else if (typeof parsed.file === 'string' || typeof parsed.dataFile === 'string') {
        fileCount = 1;
      }
    }

    if (fileCount === 0) {
      const entries = fs.readdirSync(datasetDir).sort();
      for (const name of entries) {
        if (name === 'current.json' || name === 'manifest.json') continue;
        const entryPath = path.join(datasetDir, name);
        const st = assertNotSymlinkIfExists(entryPath, `${datasetName} entry`);
        if (st && st.isFile() && DATASET_DATA_EXT_RE.test(name)) {
          fileCount += 1;
        }
      }
    }

    const synced = hasManifest || fileCount > 0;
    return {
      dataset: datasetName,
      synced,
      status: synced ? 'synced' : 'dataset-not-synced',
      version,
      hasManifest,
      fileCount,
      ...(synced ? {} : { hint }),
    };
  } catch (err) {
    const msg = err && err.message ? err.message : String(err);
    const isSymlink = /symlink|ELOOP/i.test(msg);
    return {
      dataset: datasetName,
      synced: false,
      status: isSymlink ? 'symlink-rejected' : 'invalid-dataset',
      error: truncateUtf8(msg, 200),
      hint,
    };
  }
}

// --- Compact JSON Output Cap (<= 8192 UTF-8 bytes HARD INVARIANT) ---

function capCompactJson(payload, maxBytes = MAX_STDOUT_BYTES) {
  const limit = Number.isInteger(maxBytes) && maxBytes >= 2 ? maxBytes : MAX_STDOUT_BYTES;
  const safePayload = isPlainObject(payload) ? payload : { value: payload };
  const full = JSON.stringify(safePayload);
  const originalBytes = Buffer.byteLength(full, 'utf8');
  if (originalBytes <= limit) return full;

  const core = {};
  const preserveScalar = [
    'status', 'mode', 'tool', 'requestedTool', 'backend', 'enclave', 'localOnly',
    'dryRun', 'toolExitCode', 'timedOut', 'durationMs', 'rawStdoutBytes', 'rawStderrBytes',
  ];
  for (const k of preserveScalar) {
    if (safePayload[k] !== undefined) core[k] = safePayload[k];
  }
  if (typeof safePayload.rawArtifact === 'string') core.rawArtifact = truncateUtf8(safePayload.rawArtifact, 256);
  if (typeof safePayload.hint === 'string') core.hint = truncateUtf8(safePayload.hint, 256);
  if (typeof safePayload.error === 'string') core.error = truncateUtf8(safePayload.error, 512);
  if (isPlainObject(safePayload.summary)) core.summary = safePayload.summary;
  if (isPlainObject(safePayload.crew)) core.crew = safePayload.crew;
  if (isPlainObject(safePayload.datasets)) core.datasets = safePayload.datasets;
  if (isPlainObject(safePayload.tools)) {
    const slimTools = {};
    for (const [k, v] of Object.entries(safePayload.tools)) {
      if (isPlainObject(v)) {
        slimTools[k] = {
          available: Boolean(v.available),
          source: v.source || 'missing',
          ...(v.binary ? { binary: v.binary } : {}),
        };
      }
    }
    core.tools = slimTools;
  }
  if (typeof safePayload.stdout === 'string' && safePayload.stdout.length > 0) {
    core.stdout = truncateUtf8(safePayload.stdout, 1024);
  }
  if (typeof safePayload.stderr === 'string' && safePayload.stderr.length > 0) {
    core.stderr = truncateUtf8(safePayload.stderr, 512);
  }
  core.truncated = true;
  core.originalBytes = originalBytes;

  let candidate = JSON.stringify(core);
  if (Buffer.byteLength(candidate, 'utf8') <= limit) return candidate;

  for (const field of ['stderr', 'stdout', 'hint', 'rawArtifact', 'datasets', 'tools', 'crew', 'summary']) {
    if (Object.prototype.hasOwnProperty.call(core, field)) {
      delete core[field];
      candidate = JSON.stringify(core);
      if (Buffer.byteLength(candidate, 'utf8') <= limit) return candidate;
    }
  }

  const minimal = {
    status: typeof safePayload.status === 'string' ? truncateUtf8(safePayload.status, 32) : 'truncated',
    ...(typeof safePayload.tool === 'string' ? { tool: truncateUtf8(safePayload.tool, 16) } : {}),
    truncated: true,
    originalBytes,
  };
  if (typeof safePayload.error === 'string') {
    const baseLen = Buffer.byteLength(JSON.stringify({ ...minimal, error: '' }), 'utf8');
    const remain = limit - baseLen - 16;
    if (remain > 8) {
      minimal.error = truncateUtf8(safePayload.error, remain);
    }
  }
  candidate = JSON.stringify(minimal);
  if (Buffer.byteLength(candidate, 'utf8') <= limit) return candidate;

  const tiny = JSON.stringify({ truncated: true, originalBytes });
  if (Buffer.byteLength(tiny, 'utf8') <= limit) return tiny;

  const tiniest = '{"truncated":true}';
  return Buffer.byteLength(tiniest, 'utf8') <= limit ? tiniest : '{}';
}

// --- Doctor ---

function probeCrewFoundryDoctor(crewPath, env, spawnImpl, enclave) {
  try {
    const res = spawnImpl(crewPath, ['tool', 'doctor', '--json'], {
      env: scrubChildEnv(env, { enclave }),
      shell: false,
      timeout: DOCTOR_CREW_TIMEOUT_MS,
      maxBuffer: 256 * 1024,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });
    if (!res || res.error || res.status !== 0) {
      return { ok: false, tools: null };
    }
    const raw = String(res.stdout || '').trim();
    if (!raw || raw[0] !== '{') return { ok: false, tools: null };
    const parsed = JSON.parse(raw);
    if (!isPlainObject(parsed)) return { ok: false, tools: null };
    return {
      ok: true,
      tools: isPlainObject(parsed.tools) ? parsed.tools : null,
    };
  } catch {
    return { ok: false, tools: null };
  }
}

function runDoctor(options = {}, deps = {}) {
  const env = deps.env || process.env;
  const findBin = deps.findExecutableOnPath || findExecutableOnPath;
  const isInjectedFinder = Boolean(deps.findExecutableOnPath);
  const spawnImpl = deps.spawnSync || spawnSync;
  const enclave = isEnclaveEnabled(options, env);
  const localOnly = Boolean(options && options.localOnly);

  const crewBin = findBin('crew', env);
  let crewVerified = null;
  if (crewBin) {
    try {
      crewVerified = verifyResolvedExecutable(crewBin, isInjectedFinder);
    } catch {
      crewVerified = null;
    }
  }

  let foundryProbe = { ok: false, tools: null };
  if (crewVerified && !localOnly) {
    foundryProbe = probeCrewFoundryDoctor(crewVerified, env, spawnImpl, enclave);
  }

  const tools = {};
  let availableCount = 0;
  const missingTools = [];

  for (const id of ALLOWED_TOOL_IDS) {
    const spec = ALLOWED_TOOL_SPECS[id];
    let local = null;
    try {
      local = resolveLocalBinary(spec, env, findBin, isInjectedFinder);
    } catch {
      local = null;
    }

    const foundryEntry = foundryProbe.tools && isPlainObject(foundryProbe.tools[id])
      ? foundryProbe.tools[id]
      : null;
    const foundryAvailable = Boolean(
      foundryEntry && (foundryEntry.available === true || foundryEntry.installed === true || foundryEntry.ok === true)
    );
    const available = Boolean(local || (foundryAvailable && !localOnly));
    const source = (!localOnly && foundryAvailable)
      ? 'foundry'
      : (local ? 'local' : 'missing');

    if (available) {
      availableCount += 1;
    } else {
      missingTools.push(id);
    }

    tools[id] = {
      available,
      source,
      binary: local ? local.binary : null,
      path: local ? truncateUtf8(local.path, 256) : null,
      category: spec.category,
    };
  }

  const osvState = probeOfflineDatasetState(DATASET_OSV_RUSTSEC, env);
  const kevState = probeOfflineDatasetState(DATASET_CISA_KEV_EPSS, env);

  return {
    exitCode: 0,
    payload: {
      status: 'ok',
      mode: 'doctor',
      enclave,
      localOnly,
      backend: (crewVerified && !localOnly) ? 'foundry' : 'local',
      crew: {
        available: Boolean(crewVerified),
        path: crewBin ? truncateUtf8(crewBin, 256) : null,
        foundryDoctorOk: foundryProbe.ok,
      },
      allowlist: [...ALLOWED_TOOL_IDS],
      tools,
      datasets: {
        [DATASET_OSV_RUSTSEC]: osvState,
        [DATASET_CISA_KEV_EPSS]: kevState,
      },
      summary: {
        availableTools: availableCount,
        totalTools: ALLOWED_TOOL_IDS.length,
        missingTools,
        osvRustsecSynced: Boolean(osvState.synced),
        cisaKevEpssSynced: Boolean(kevState.synced),
      },
    },
  };
}

// --- Execution Engine ---

function parseBoundedInt(raw, flagName, min, max) {
  const str = String(raw === undefined || raw === null ? '' : raw).trim();
  if (!/^\d+$/.test(str)) {
    throw new Error(`Invalid ${flagName}: expected integer between ${min} and ${max}`);
  }
  const num = Number(str);
  if (!Number.isSafeInteger(num) || num < min || num > max) {
    throw new Error(`Invalid ${flagName}: expected integer between ${min} and ${max}`);
  }
  return num;
}

function executeTool(rawToolName, toolArgs = [], options = {}, deps = {}) {
  const env = deps.env || process.env;
  const cwd = deps.cwd || process.cwd();
  const findBin = deps.findExecutableOnPath || findExecutableOnPath;
  const isInjectedFinder = Boolean(deps.findExecutableOnPath);
  const spawnImpl = deps.spawnSync || spawnSync;
  const nowDate = deps.now ? new Date(deps.now) : new Date();
  const stdoutLimit = Number.isInteger(deps.maxStdoutBytes) && deps.maxStdoutBytes >= 64
    ? deps.maxStdoutBytes
    : MAX_STDOUT_BYTES - 1;

  const enclave = isEnclaveEnabled(options, env);
  const allowRemote = Boolean(options && options.allowRemote);
  const localOnly = Boolean(options && options.localOnly);
  const dryRun = Boolean(options && options.dryRun);
  const timeoutMs = options && options.timeoutMs !== undefined && options.timeoutMs !== null
    ? parseBoundedInt(options.timeoutMs, '--timeout-ms', MIN_TIMEOUT_MS, MAX_TIMEOUT_MS)
    : DEFAULT_TIMEOUT_MS;

  if (enclave && allowRemote) {
    throw new Error('Refusing --allow-remote in enclave mode (--enclave or CREW_ENCLAVE=1)');
  }

  // 1. Validate tool allowlist and per-binary safe argument guards BEFORE touching PATH or spawning.
  const validated = validateToolArgs(rawToolName, toolArgs, {
    enclave,
    allowRemote,
    repoRoot: (options && options.repo) || cwd,
    env,
  });
  const { toolSpec, argv: safeToolArgv, extraEnv, repoRoot } = validated;

  // 2. Validate artifact output path upfront (fail closed on symlinks or escapes).
  const artifact = validateOutPath(repoRoot, toolSpec.canonical, options && options.out, nowDate, env);

  // 3. Determine execution backend: crew Foundry first (unless --local-only), then local PATH fallback.
  let backend = 'local';
  let execBinaryPath = null;
  let execArgv = safeToolArgv;
  let resolvedBinaryName = null;

  if (!localOnly) {
    const crewFound = findBin('crew', env);
    if (crewFound) {
      execBinaryPath = verifyResolvedExecutable(crewFound, isInjectedFinder);
      backend = 'foundry';
      resolvedBinaryName = 'crew';
      execArgv = safeToolArgv.length > 0
        ? ['tool', 'run', toolSpec.canonical, '--', ...safeToolArgv]
        : ['tool', 'run', toolSpec.canonical];
    }
  }

  if (backend === 'local') {
    const localFound = resolveLocalBinary(toolSpec, env, findBin, isInjectedFinder);
    if (localFound) {
      execBinaryPath = localFound.resolvedPath;
      resolvedBinaryName = localFound.binary;
      execArgv = safeToolArgv;
    }
  }

  if (dryRun) {
    return {
      exitCode: 0,
      rawStdout: '',
      rawStderr: '',
      payload: {
        status: 'dry-run',
        dryRun: true,
        tool: toolSpec.canonical,
        requestedTool: toolSpec.requested,
        backend,
        enclave,
        localOnly,
        binaryFound: Boolean(execBinaryPath),
        ...(resolvedBinaryName ? { binary: resolvedBinaryName } : {}),
        ...(execBinaryPath ? {} : { hint: TOOL_INSTALL_HINT }),
        invocation: {
          shell: false,
          argv: execArgv,
        },
        timeoutMs,
        rawArtifact: artifact.display,
      },
    };
  }

  if (!execBinaryPath) {
    return {
      exitCode: 2,
      rawStdout: '',
      rawStderr: '',
      payload: {
        status: 'tool-missing',
        tool: toolSpec.canonical,
        requestedTool: toolSpec.requested,
        backend,
        enclave,
        triedBinaries: toolSpec.binaries,
        hint: TOOL_INSTALL_HINT,
      },
    };
  }

  const childEnv = {
    ...scrubChildEnv(env, { enclave }),
    ...extraEnv,
  };

  const startedAt = Date.now();
  const res = spawnImpl(execBinaryPath, execArgv, {
    cwd: repoRoot,
    env: childEnv,
    shell: false,
    timeout: timeoutMs,
    maxBuffer: MAX_SUBPROCESS_BUFFER,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  });
  const durationMs = Math.max(0, Date.now() - startedAt);

  if (!res) {
    throw new Error(`Failed to execute ${toolSpec.canonical}: empty spawn result`);
  }

  const timedOut = Boolean(res.error && res.error.code === 'ETIMEDOUT');
  if (res.error && !timedOut) {
    const code = res.error.code ? ` (${res.error.code})` : '';
    throw new Error(`Failed to execute ${toolSpec.canonical}${code}: ${res.error.message}`);
  }

  const rawStdout = String(res.stdout || '');
  const rawStderr = String(res.stderr || '');
  const rawStdoutBytes = Buffer.byteLength(rawStdout, 'utf8');
  const rawStderrBytes = Buffer.byteLength(rawStderr, 'utf8');
  const toolExitCode = typeof res.status === 'number' ? res.status : (timedOut ? 124 : 1);

  const stdoutInlineTruncated = rawStdoutBytes > MAX_INLINE_STDOUT_BYTES;
  const stderrInlineTruncated = rawStderrBytes > MAX_INLINE_STDERR_BYTES;

  const status = timedOut
    ? 'timeout'
    : (toolExitCode === 0 ? 'ok' : 'tool-error');

  const payload = {
    status,
    tool: toolSpec.canonical,
    requestedTool: toolSpec.requested,
    backend,
    binary: resolvedBinaryName,
    enclave,
    toolExitCode,
    timedOut,
    durationMs,
    rawStdoutBytes,
    rawStderrBytes,
    stdout: sanitizeOutputSnippet(rawStdout, MAX_INLINE_STDOUT_BYTES),
    ...(rawStderrBytes > 0 ? { stderr: sanitizeOutputSnippet(rawStderr, MAX_INLINE_STDERR_BYTES) } : {}),
  };

  const needsOverflowFile =
    artifact.explicit ||
    stdoutInlineTruncated ||
    stderrInlineTruncated ||
    Buffer.byteLength(JSON.stringify(payload), 'utf8') > stdoutLimit;

  if (needsOverflowFile) {
    const rawContent = rawStdout.length > 0
      ? (rawStdout.endsWith('\n') ? rawStdout : rawStdout + '\n')
      : (rawStderr.length > 0 ? (rawStderr.endsWith('\n') ? rawStderr : rawStderr + '\n') : '');
    writeAtomicNoFollow(
      artifact.resolved,
      rawContent,
      'foundry raw output',
      0o600,
      artifact.insideRepo ? repoRoot : null
    );
    payload.rawArtifact = artifact.display;
    if (stdoutInlineTruncated || stderrInlineTruncated) {
      payload.truncated = true;
    }
  }

  return {
    exitCode: timedOut ? 124 : toolExitCode,
    rawStdout,
    rawStderr,
    rawArtifactPath: needsOverflowFile ? artifact.resolved : null,
    payload,
  };
}

// --- CLI Parsing & Entrypoint ---

function parseJsonArgsArray(raw) {
  if (typeof raw !== 'string' || !raw.trim().startsWith('[')) {
    throw new Error('Invalid --args: expected a JSON array of strings');
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error('Invalid --args: malformed JSON array');
  }
  if (!Array.isArray(parsed)) {
    throw new Error('Invalid --args: expected a JSON array of strings');
  }
  return parsed;
}

function parseCliArgs(argv = []) {
  if (!Array.isArray(argv)) {
    throw new Error('parseCliArgs expected an argv array');
  }

  const parsed = {
    help: false,
    doctor: false,
    tool: null,
    toolArgs: [],
    hasArgsFlag: false,
    hasDoubleDash: false,
    localOnly: false,
    enclave: false,
    allowRemote: false,
    dryRun: false,
    json: true,
    repo: null,
    out: null,
    timeoutMs: DEFAULT_TIMEOUT_MS,
  };

  const requireValue = (flag, idx) => {
    if (idx + 1 >= argv.length) {
      throw new Error(`Missing value for ${flag}`);
    }
    return argv[idx + 1];
  };

  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (tok === '--') {
      if (parsed.hasArgsFlag) {
        throw new Error('Cannot combine --args with -- passthrough arguments');
      }
      parsed.hasDoubleDash = true;
      parsed.toolArgs = argv.slice(i + 1);
      break;
    }
    if (tok === '-h' || tok === '--help') {
      parsed.help = true;
    } else if (tok === '--doctor' || tok === 'doctor') {
      parsed.doctor = true;
    } else if (tok === 'run') {
      if (parsed.tool) {
        throw new Error('Duplicate tool specification');
      }
      parsed.tool = requireValue('run', i);
      i += 1;
    } else if (tok === '--tool') {
      parsed.tool = requireValue('--tool', i);
      i += 1;
    } else if (tok.startsWith('--tool=')) {
      parsed.tool = tok.slice('--tool='.length);
    } else if (tok === '--args') {
      if (parsed.hasDoubleDash) {
        throw new Error('Cannot combine --args with -- passthrough arguments');
      }
      parsed.hasArgsFlag = true;
      parsed.toolArgs = parseJsonArgsArray(requireValue('--args', i));
      i += 1;
    } else if (tok.startsWith('--args=')) {
      parsed.hasArgsFlag = true;
      parsed.toolArgs = parseJsonArgsArray(tok.slice('--args='.length));
    } else if (tok === '--local-only') {
      parsed.localOnly = true;
    } else if (tok === '--enclave') {
      parsed.enclave = true;
    } else if (tok === '--allow-remote') {
      parsed.allowRemote = true;
    } else if (tok === '--dry-run') {
      parsed.dryRun = true;
    } else if (tok === '--json') {
      parsed.json = true;
    } else if (tok === '--repo' || tok === '--cwd') {
      parsed.repo = requireValue(tok, i);
      i += 1;
    } else if (tok.startsWith('--repo=')) {
      parsed.repo = tok.slice('--repo='.length);
    } else if (tok.startsWith('--cwd=')) {
      parsed.repo = tok.slice('--cwd='.length);
    } else if (tok === '--out') {
      parsed.out = requireValue('--out', i);
      i += 1;
    } else if (tok.startsWith('--out=')) {
      parsed.out = tok.slice('--out='.length);
    } else if (tok === '--timeout-ms') {
      parsed.timeoutMs = parseBoundedInt(requireValue('--timeout-ms', i), '--timeout-ms', MIN_TIMEOUT_MS, MAX_TIMEOUT_MS);
      i += 1;
    } else if (tok.startsWith('--timeout-ms=')) {
      parsed.timeoutMs = parseBoundedInt(tok.slice('--timeout-ms='.length), '--timeout-ms', MIN_TIMEOUT_MS, MAX_TIMEOUT_MS);
    } else {
      throw new Error(`Unknown option: ${tok}`);
    }
  }

  return parsed;
}

function formatHelp() {
  return [
    'Usage:',
    '  node engine/foundry-bridge.js --doctor [--json] [--local-only] [--enclave]',
    '  node engine/foundry-bridge.js --tool <name> [options] [-- <tool-args...>]',
    '  node engine/foundry-bridge.js run <name> [options] [-- <tool-args...>]',
    '',
    'Crew Foundry FD-pinned CLI allowlist bridge (zero third-party deps, stdout <= 8 KiB JSON).',
    'Delegates to `crew tool run <name> ...` when `crew` is on PATH (unless --local-only);',
    'otherwise falls back cleanly to direct PATH execution with shell: false and scrubbed env.',
    '',
    `Allowlisted tools (strict static allowlist): ${ALLOWED_TOOL_IDS.join(', ')} (alias: sg -> ast-grep)`,
    '',
    'Options:',
    '  --doctor                 Report crew, allowlisted CLI availability, and osv-rustsec dataset state',
    '  --tool <name>            Allowlisted tool to execute',
    '  --args <json-array>      Tool arguments as JSON array (alternative to -- <args...>)',
    '  --local-only             Bypass crew Foundry delegation and invoke local PATH binary directly',
    '  --enclave                Enclave mode (blocks semgrep remote configs & non-loopback oha URLs)',
    '  --allow-remote           Allow non-loopback oha URLs (refused in --enclave mode)',
    '  --dry-run                Validate allowlist & argument guards without spawning a subprocess',
    '  --repo, --cwd <path>     Repository root for path containment & .local/neckbeard-foundry/',
    '  --out <path>             Write raw tool output / full doctor report to path (symlink-rejected)',
    `  --timeout-ms <int>       Subprocess timeout in ms (default: ${DEFAULT_TIMEOUT_MS}, range: ${MIN_TIMEOUT_MS}..${MAX_TIMEOUT_MS})`,
    '  --json                   Emit compact JSON output (default; <= 8192 UTF-8 bytes)',
    '  -h, --help               Show this help message',
    '',
    'Exit codes: 0 = ok, 1 = validation/security/tool error, 2 = tool missing on PATH, 124 = timeout',
  ].join('\n');
}

function runFoundryBridge(argv, deps = {}) {
  const env = deps.env || process.env;
  const cwd = deps.cwd || process.cwd();
  const nowDate = deps.now ? new Date(deps.now) : new Date();

  const opts = parseCliArgs(argv);
  if (opts.help) {
    return { exitCode: 0, text: formatHelp() + '\n' };
  }

  if (opts.doctor) {
    const result = runDoctor(opts, deps);
    if (opts.out) {
      const repoRoot = validateRepoRoot(opts.repo || cwd);
      const artifact = validateOutPath(repoRoot, 'doctor', opts.out, nowDate, env);
      writeAtomicNoFollow(
        artifact.resolved,
        JSON.stringify(result.payload, null, 2) + '\n',
        'foundry doctor report',
        0o600,
        artifact.insideRepo ? repoRoot : null
      );
      result.payload.fullReport = artifact.display;
    }
    return result;
  }

  if (!opts.tool) {
    throw new Error('Missing mode: specify --doctor or --tool <name> [-- <args...>]');
  }

  return executeTool(opts.tool, opts.toolArgs, opts, deps);
}

function main(argv = process.argv.slice(2)) {
  try {
    const result = runFoundryBridge(argv);
    if (typeof result.text === 'string') {
      process.stdout.write(result.text);
    } else {
      const compact = capCompactJson(result.payload, MAX_STDOUT_BYTES - 1);
      process.stdout.write(compact + '\n');
    }
    process.exitCode = result.exitCode;
  } catch (err) {
    const compact = capCompactJson(
      {
        status: 'error',
        error: err && err.message ? err.message : String(err),
      },
      MAX_STDOUT_BYTES - 1
    );
    process.stdout.write(compact + '\n');
    process.exitCode = 1;
  }
}

module.exports = {
  MAX_STDOUT_BYTES,
  MAX_INLINE_STDOUT_BYTES,
  MAX_INLINE_STDERR_BYTES,
  MAX_SUBPROCESS_BUFFER,
  DEFAULT_TIMEOUT_MS,
  MIN_TIMEOUT_MS,
  MAX_TIMEOUT_MS,
  DATASET_OSV_RUSTSEC,
  DATASET_CISA_KEV_EPSS,
  DATASET_HINTS,
  TOOL_INSTALL_HINT,
  ALLOWED_TOOL_IDS,
  ALLOWED_TOOL_SPECS,
  SCRUBBED_ENV_KEYS,
  isEnclaveEnabled,
  scrubChildEnv,
  resolveAllowedTool,
  isToolAllowed,
  validateRepoRoot,
  validateTargetPath,
  validateOutPath,
  validateOhaUrl,
  validateToolArgs,
  probeOfflineDatasetState,
  capCompactJson,
  runDoctor,
  executeTool,
  parseCliArgs,
  formatHelp,
  runFoundryBridge,
};

if (require.main === module) {
  main();
}
