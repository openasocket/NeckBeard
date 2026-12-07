#!/usr/bin/env node
'use strict';
// Optional read-only MCP connector adapter & untrusted external data fencer (`engine/mcp-adapter.js`).
// Zero third-party dependencies. Zero outbound network I/O. Zero subprocess execution.
// Security invariants:
// - Static read-only connector templates (`github`, `linear`, `sentry`, `prometheus`) with
//   `enclaveAllowed: false`, `maxResponseBytes: 8192` (hard ceiling `16384`), and strict
//   `readOnlyToolsAllowlist` (rejects all mutating or unlisted tool grants).
// - Enforces `INV-16` env-var-only auth: fails closed if any literal secret, API key, token,
//   or obfuscated credential is embedded in connector config (via `hooks/surface.js`
//   `findSensitiveMatch` + `hooks/guard.js` `findSecret` + connector credential patterns).
// - Blocks activation whenever `--enclave` or `CREW_ENCLAVE=1` is active.
// - Fences external payloads inside `<untrusted_external_human_data source="...">...</untrusted_external_human_data>`,
//   stripping ANSI/bidi/invisible control chars, neutralizing nested/closing fence tags and
//   `[CREW-*]` / `[NECKBEARD-*]` wire-tag smuggling, scrubbing detected secrets, and
//   deterministically truncating to `<= maxBytes` UTF-8 bytes (default 8192, hard cap 16384).
// - Exports `buildSafeHeadlessBrowserArgs(extraArgs)` always prepending `--headless=new`,
//   `--use-mock-keychain`, `--password-store=basic`, and `--remote-debugging-address=127.0.0.1`.
// - Every CLI call caps compact structured JSON stdout at `<= 8192` UTF-8 bytes.

const fs = require('fs');
const os = require('os');
const path = require('path');
const {
  assertNonEmptyPath,
  assertNotSymlinkIfExists,
  assertNoAncestorSymlinks,
  isPlainObject,
  readRegularFileBounded,
  trimChars,
  trimTrailingChars,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');
const {
  buildInspectionViews,
  findSensitiveMatch,
  stripInvisibleChars,
} = require('../hooks/surface');
const { findSecret } = require('../hooks/guard');

const DEFAULT_MAX_RESPONSE_BYTES = 8192;
const HARD_MAX_RESPONSE_BYTES = 16384;
const MAX_STDOUT_BYTES = 8192;
const MAX_INPUT_PAYLOAD_BYTES = 1024 * 1024;
const MAX_CONFIG_FILE_BYTES = 256 * 1024;
const MAX_CONFIG_DEPTH = 8;
const MAX_CONFIG_NODES = 512;
const MAX_TOOLS_PER_CONNECTOR = 64;
const MAX_EXTRA_BROWSER_ARGS = 64;
const MAX_BROWSER_ARG_LEN = 2048;

const UNTRUSTED_FENCE_TAG = 'untrusted_external_human_data';
const REDACTED_SECRET_MARKER = '[REDACTED-SECRET]';
const TRUNCATION_SUFFIX = '\n...[truncated]';

const REQUIRED_HEADLESS_BROWSER_ARGS = Object.freeze([
  '--headless=new',
  '--use-mock-keychain',
  '--password-store=basic',
  '--remote-debugging-address=127.0.0.1',
]);

const MCP_CONNECTOR_TEMPLATES = Object.freeze({
  github: Object.freeze({
    id: 'github',
    displayName: 'GitHub (read-only)',
    requiredEnvVars: Object.freeze(['GITHUB_TOKEN']),
    optionalEnvVars: Object.freeze(['GITHUB_API_URL']),
    readOnlyToolsAllowlist: Object.freeze([
      'get_file_contents',
      'get_issue',
      'list_issues',
      'get_issue_comments',
      'get_pull_request',
      'list_pull_requests',
      'get_pull_request_files',
      'get_pull_request_diff',
      'get_pull_request_status',
      'get_pull_request_reviews',
      'get_pull_request_comments',
      'get_commit',
      'list_commits',
      'list_branches',
      'search_code',
      'search_issues',
      'search_repositories',
      'get_code_scanning_alert',
      'list_code_scanning_alerts',
      'get_dependabot_alert',
      'list_dependabot_alerts',
      'get_secret_scanning_alert',
      'list_secret_scanning_alerts',
    ]),
    enclaveAllowed: false,
    maxResponseBytes: DEFAULT_MAX_RESPONSE_BYTES,
    hardMaxResponseBytes: HARD_MAX_RESPONSE_BYTES,
  }),
  linear: Object.freeze({
    id: 'linear',
    displayName: 'Linear (read-only)',
    requiredEnvVars: Object.freeze(['LINEAR_API_KEY']),
    optionalEnvVars: Object.freeze(['LINEAR_TEAM_ID']),
    readOnlyToolsAllowlist: Object.freeze([
      'get_issue',
      'list_issues',
      'search_issues',
      'get_issue_comments',
      'list_comments',
      'get_project',
      'list_projects',
      'get_team',
      'list_teams',
      'get_cycle',
      'list_cycles',
      'list_issue_labels',
      'list_issue_statuses',
      'get_document',
      'list_documents',
    ]),
    enclaveAllowed: false,
    maxResponseBytes: DEFAULT_MAX_RESPONSE_BYTES,
    hardMaxResponseBytes: HARD_MAX_RESPONSE_BYTES,
  }),
  sentry: Object.freeze({
    id: 'sentry',
    displayName: 'Sentry (read-only)',
    requiredEnvVars: Object.freeze(['SENTRY_AUTH_TOKEN']),
    optionalEnvVars: Object.freeze(['SENTRY_ORG', 'SENTRY_HOST', 'SENTRY_PROJECT']),
    readOnlyToolsAllowlist: Object.freeze([
      'get_issue',
      'get_issue_details',
      'list_issues',
      'search_issues',
      'get_issue_events',
      'list_issue_events',
      'get_event',
      'search_events',
      'get_trace_details',
      'list_projects',
      'list_organizations',
      'list_releases',
      'get_release_details',
    ]),
    enclaveAllowed: false,
    maxResponseBytes: DEFAULT_MAX_RESPONSE_BYTES,
    hardMaxResponseBytes: HARD_MAX_RESPONSE_BYTES,
  }),
  prometheus: Object.freeze({
    id: 'prometheus',
    displayName: 'Prometheus (read-only)',
    requiredEnvVars: Object.freeze(['PROMETHEUS_URL']),
    optionalEnvVars: Object.freeze(['PROMETHEUS_AUTH_TOKEN', 'PROMETHEUS_BEARER_TOKEN']),
    readOnlyToolsAllowlist: Object.freeze([
      'query',
      'execute_query',
      'query_range',
      'execute_range_query',
      'list_metrics',
      'get_metric_metadata',
      'get_series',
      'get_label_names',
      'get_label_values',
      'get_targets',
      'list_targets',
      'get_alerts',
      'list_alerts',
      'get_rules',
      'list_rules',
    ]),
    enclaveAllowed: false,
    maxResponseBytes: DEFAULT_MAX_RESPONSE_BYTES,
    hardMaxResponseBytes: HARD_MAX_RESPONSE_BYTES,
  }),
});

const SUPPORTED_CONNECTOR_IDS = Object.freeze(Object.keys(MCP_CONNECTOR_TEMPLATES));

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const DANGEROUS_ENV_NAMES = new Set([
  'NODE_OPTIONS',
  'NODE_PATH',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'LD_AUDIT',
  'LD_ORIGIN_PATH',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'DYLD_FRAMEWORK_PATH',
  'DYLD_FALLBACK_LIBRARY_PATH',
  'DYLD_FORCE_FLAT_NAMESPACE',
  'BASH_ENV',
  'ENV',
  'PROMPT_COMMAND',
  'ZDOTDIR',
  'IFS',
  'GIT_SSH_COMMAND',
  'GIT_EXEC_PATH',
]);

const ENV_VAR_NAME_RE = /^[A-Z][A-Z0-9_]{1,63}$/;
const ENV_VAR_REF_STRICT_RE = /^\$(?:\{([A-Z][A-Z0-9_]{1,63})\}|([A-Z][A-Z0-9_]{1,63}))$/;
const AUTH_SCHEME_PREFIX_RE = /^(?:Bearer|Token|Basic|ApiKey|Api-Key)\s+/i;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

const CREDENTIAL_KEY_RE =
  /(?:^|[_-])(?:token|secret|password|passwd|apikey|api[_-]?key|authtoken|auth[_-]?token|accesstoken|access[_-]?token|private[_-]?key|bearer|credential|credentials|cookie|authorization|x[_-]?api[_-]?key|x[_-]?auth[_-]?token|private[_-]?token|proxy[_-]?authorization|dsn)(?:$|[_-])/i;
const ENV_POINTER_KEY_RE = /^(?:envVar|envVars|requiredEnvVars|optionalEnvVars|tokenEnvVar|authEnvVar|apiKeyEnvVar)$/i;
const AUTH_HEADER_NAME_RE = /^(?:authorization|proxy-authorization|x-api-key|api-key|x-auth-token|private-token|cookie)$/i;

const MUTATING_TOOL_HINT_RE =
  /(?:^|[_-])(?:create|update|delete|remove|destroy|drop|write|edit|patch|post|put|merge|push|fork|close|reopen|resolve|assign|unassign|comment|add|set|unset|enable|disable|approve|reject|dismiss|trigger|run|exec|execute|admin|reload|snapshot|quit|cancel|archive|publish|release|transfer|invite|revoke)(?:$|[_-])/i;

// Connector & platform credential patterns supplementing hooks/surface.js + hooks/guard.js.
const CONNECTOR_CREDENTIAL_PATTERNS = Object.freeze([
  ['private key', /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----/],
  ['GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,})\b/],
  ['Linear API key', /\blin_api_[A-Za-z0-9]{16,}\b/],
  ['Sentry auth token', /\bsntry[su]_[A-Za-z0-9_=+-]{16,}\b/],
  ['AWS access key', /\b(?:AKIA|ASIA)(?![A-Z0-9]*EXAMPLE)[A-Z0-9]{16}\b/],
  ['Anthropic API key', /\bsk-ant-[A-Za-z0-9_-]{16,}\b/],
  ['OpenAI API key', /\bsk-(?:(?:proj|live|svcacct|admin)-[A-Za-z0-9_-]{16,}|[A-Za-z0-9_-]{0,64}T3BlbkFJ[A-Za-z0-9_-]+)/],
  ['Slack token', /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/],
  ['Stripe live key', /\b(?:sk|rk|pk)_live_[0-9A-Za-z]{16,}\b/],
  ['Google API key', /\bAIza[0-9A-Za-z_-]{35}\b/],
  ['npm token', /\bnpm_[A-Za-z0-9]{16,}\b/],
  ['JWT token', /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/],
  ['embedded URL credentials', /\b[a-zA-Z][a-zA-Z0-9+.-]{0,15}:\/\/[^/\s:@]+:[^/\s@]+@/],
  ['auth header literal', /\b(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+(?!\$\{[A-Z][A-Z0-9_]{1,63}\}(?:\s|["'`,;)\}&]|$))(?!\$[A-Z][A-Z0-9_]{1,63}(?:\s|["'`,;)\}&]|$))[A-Za-z0-9._~+/={}$-]{8,}/i],
  ['literal credential assignment', /\b(?:password|passwd|secret|token|apikey|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|bearer|credential)\b["']?\s*[:=]\s*["'`]?(?!\$\{[A-Z][A-Z0-9_]{1,63}\}(?:\s|["'`,;)\}&]|$))(?!\$[A-Z][A-Z0-9_]{1,63}(?:\s|["'`,;)\}&]|$))[^\s"'`,;&]{8,}/i],
]);

// Payload scrubbing patterns (global, linear, non-backtracking).
const PAYLOAD_PEM_BLOCK_RE = /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----[\s\S]{0,16384}?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----/g;
const PAYLOAD_SECRET_REPLACEMENTS = Object.freeze([
  [/-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----/g, REDACTED_SECRET_MARKER],
  [/\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,})\b/g, REDACTED_SECRET_MARKER],
  [/\blin_api_[A-Za-z0-9]{16,}\b/g, REDACTED_SECRET_MARKER],
  [/\bsntry[su]_[A-Za-z0-9_=+-]{16,}\b/g, REDACTED_SECRET_MARKER],
  [/\b(?:AKIA|ASIA)(?![A-Z0-9]*EXAMPLE)[A-Z0-9]{16}\b/g, REDACTED_SECRET_MARKER],
  [/\bsk-ant-[A-Za-z0-9_-]{16,}\b/g, REDACTED_SECRET_MARKER],
  [/\bsk-(?:(?:proj|live|svcacct|admin)-[A-Za-z0-9_-]{16,}|[A-Za-z0-9_-]{0,64}T3BlbkFJ[A-Za-z0-9_-]+)/g, REDACTED_SECRET_MARKER],
  [/\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g, REDACTED_SECRET_MARKER],
  [/\b(?:sk|rk|pk)_live_[0-9A-Za-z]{16,}\b/g, REDACTED_SECRET_MARKER],
  [/\bAIza[0-9A-Za-z_-]{35}\b/g, REDACTED_SECRET_MARKER],
  [/\bnpm_[A-Za-z0-9]{16,}\b/g, REDACTED_SECRET_MARKER],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, REDACTED_SECRET_MARKER],
  [/(\b[a-zA-Z][a-zA-Z0-9+.-]{0,15}:\/\/)[^/\s:@]+:[^/\s@]+@/g, `$1${REDACTED_SECRET_MARKER}@`],
  [/(\b(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+)(?!\[REDACTED-SECRET\])(?!\$\{[A-Z][A-Z0-9_]{1,63}\}(?:\s|["'`,;)\}&]|$))(?!\$[A-Z][A-Z0-9_]{1,63}(?:\s|["'`,;)\}&]|$))[A-Za-z0-9._~+/={}$-]{8,}/gi, `$1${REDACTED_SECRET_MARKER}`],
  [/(\b(?:password|passwd|secret|token|apikey|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|bearer|credential)\b["']?\s*[:=]\s*["'`]?)(?!\[REDACTED-SECRET\])(?!\$\{[A-Z][A-Z0-9_]{1,63}\}(?:\s|["'`,;)\}&]|$))(?!\$[A-Z][A-Z0-9_]{1,63}(?:\s|["'`,;)\}&]|$))[^\s"'`,;&]{8,}/gi, `$1${REDACTED_SECRET_MARKER}`],
]);

// ANSI escape, C1 control, bidi, Unicode Tags block, and invisible character patterns.
const ANSI_ESCAPE_RE = /\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[PX^_][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])|\u009B[0-?]*[ -/]*[@-~]/g;
const BIDI_CONTROL_RE = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;
const UNICODE_TAG_RE = /[\u{E0000}-\u{E007F}]/gu;
const EXTRA_INVISIBLE_RE = /[\u2028\u2029\u0080-\u009F]/g;
const DISALLOWED_C0_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g;
const FULLWIDTH_DELIM_RE = /[\uFF1C\uFE64\u27E8\u3008\uFF1E\uFE65\u27E9\u3009\uFF3B\uFF3D\uFF0F]/g;
const FULLWIDTH_DELIM_MAP = Object.freeze({
  '\uFF1C': '<',
  '\uFE64': '<',
  '\u27E8': '<',
  '\u3008': '<',
  '\uFF1E': '>',
  '\uFE65': '>',
  '\u27E9': '>',
  '\u3009': '>',
  '\uFF3B': '[',
  '\uFF3D': ']',
  '\uFF0F': '/',
});

// Tag & wire-tag smuggling neutralization patterns (linear, bounded).
const FENCE_TAG_RE = /<\s*(\/?)\s*(untrusted(?:_[a-z0-9_-]{0,48})?)\b([^>]{0,256})>?/gi;
const BARE_FENCE_TOKEN_RE = /\buntrusted_(?:external_human|event|cross_effort)_data\b/gi;
// Neutralize wire tags on the opening `[PREFIX-TAG` even when attributes span >64 chars or newlines.
const WIRE_TAG_RE = /\[\s*((?:CREW|NECKBEARD|PROPELLERHEAD|EDGELORD|TINFOIL|HEADHONCHO|RAINMAKER|DOMAINCRAFT|MAESTRO)-[A-Z0-9_:-]{1,64})(?:\s+[^\]\n]{0,64}\s*\]|\s*\])?/gi;
const MAESTRO_COMMENT_RE = /<!--\s*(?:MAESTRO|crew-board|\/?post\b)[\s\S]{0,256}?(?:-->|$)/gi;
const BASE64_TOKEN_RE = /[A-Za-z0-9+/_-]{16,}={0,2}/g;
const HEX_TOKEN_RE = /\b(?:[0-9a-fA-F]{2}){12,256}\b/g;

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

function isEnclaveEnabled(optsOrEnv = {}, env = process.env) {
  if (optsOrEnv && typeof optsOrEnv === 'object' && optsOrEnv.enclave === true) {
    return true;
  }
  const sourceEnv =
    env && typeof env === 'object' && env !== optsOrEnv
      ? env
      : optsOrEnv && typeof optsOrEnv === 'object' && 'CREW_ENCLAVE' in optsOrEnv
        ? optsOrEnv
        : process.env;
  const raw = String((sourceEnv && sourceEnv.CREW_ENCLAVE) || '').trim().toLowerCase();
  return raw === '1' || raw === 'true' || raw === 'yes';
}

function extractEnvVarRef(value) {
  if (typeof value !== 'string') return null;
  const m = ENV_VAR_REF_STRICT_RE.exec(value.trim());
  if (!m) return null;
  return m[1] || m[2] || null;
}

function extractAuthHeaderEnvRef(value) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  const withoutScheme = trimmed.replace(AUTH_SCHEME_PREFIX_RE, '');
  return extractEnvVarRef(withoutScheme);
}

function isPathInsideBase(targetPath, baseDir) {
  const rel = path.relative(path.resolve(baseDir), path.resolve(targetPath));
  return Boolean(rel && rel !== '.' && rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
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

function validateSafePath(rawPath, repoRoot, label, options = {}) {
  assertNonEmptyPath(rawPath, label);
  if (CONTROL_CHAR_RE.test(rawPath)) {
    throw new Error(`Invalid ${label}: contains control characters or null bytes`);
  }
  const resolvedRoot = path.resolve(repoRoot);
  const isAbs = path.isAbsolute(rawPath) || /^[A-Za-z]:[\\/]/.test(rawPath);
  const resolved = isAbs ? path.resolve(rawPath) : path.resolve(resolvedRoot, rawPath);
  const insideRepo = isPathInsideBase(resolved, resolvedRoot);
  if (!isAbs && !insideRepo) {
    throw new Error(`Refusing relative ${label} escaping repo root: ${rawPath}`);
  }
  if (isAbs && !insideRepo) {
    const allowTemp = options.allowTemp !== false;
    const allowedTemps = allowTemp ? getAllowedTempRoots(options.env || process.env) : [];
    const insideTemp = allowedTemps.some((tmpRoot) => isPathInsideBase(resolved, tmpRoot));
    if (!insideTemp) {
      throw new Error(`Refusing ${label} outside repo root or temp directory: ${rawPath}`);
    }
  }
  assertNoAncestorSymlinks(resolved, label, insideRepo ? resolvedRoot : null);
  const st = assertNotSymlinkIfExists(resolved, label);
  if (st && !st.isFile()) {
    throw new Error(`Refusing non-regular file for ${label}: ${rawPath}`);
  }
  return {
    resolved,
    insideRepo,
    display: insideRepo ? path.relative(resolvedRoot, resolved).split(path.sep).join('/') : resolved,
  };
}

// --- INV-16 Secret Detection (never echoes literal secret values) ---

function extractHexDecodedViews(value) {
  const views = [];
  if (typeof value !== 'string' || value.length < 24) return views;
  HEX_TOKEN_RE.lastIndex = 0;
  let m;
  while ((m = HEX_TOKEN_RE.exec(value)) !== null && views.length < 8) {
    try {
      const decoded = Buffer.from(m[0], 'hex').toString('utf8');
      if (!decoded || decoded.includes('\uFFFD')) continue;
      let printable = 0;
      for (let i = 0; i < decoded.length; i += 1) {
        const code = decoded.charCodeAt(i);
        if ((code >= 0x20 && code <= 0x7e) || code === 0x09 || code === 0x0a || code === 0x0d) {
          printable += 1;
        }
      }
      if (printable / decoded.length >= 0.85) {
        views.push({ view: 'hex_decoded', text: decoded });
      }
    } catch {
      // ignore invalid hex
    }
  }
  HEX_TOKEN_RE.lastIndex = 0;
  return views;
}

function detectLiteralSecret(value, fieldPath = 'config') {
  if (typeof value !== 'string' || !value) return null;

  // 1. Check hooks/surface.js multi-view findSensitiveMatch (covers raw, NFKC, JSON/URL/Base64).
  const sensitive = findSensitiveMatch(value);
  if (sensitive) {
    const isRedactedSecret = sensitive.startsWith('[redacted-secret:');
    return {
      code: 'INV16_LITERAL_SECRET',
      fieldPath,
      reason: isRedactedSecret
        ? `INV-16 violation at "${fieldPath}": embedded literal secret detected (${sensitive})`
        : `INV-16 violation at "${fieldPath}": embedded sensitive literal (URL/IP/email/host/path) forbidden in MCP config; use environment variables instead`,
    };
  }

  // 2. Check hooks/guard.js findSecret (covers raw, generic secret literals, and obfuscated views).
  const guardSecret = findSecret(value, 'full');
  if (guardSecret) {
    return {
      code: 'INV16_LITERAL_SECRET',
      fieldPath,
      reason: `INV-16 violation at "${fieldPath}": embedded ${guardSecret.kind} forbidden; reference an environment variable instead`,
    };
  }

  // 3. Check connector-specific credential patterns across de-obfuscated + hex-decoded inspection views.
  const views = [...buildInspectionViews(value), ...extractHexDecodedViews(value)];
  for (const v of views) {
    for (const [kind, re] of CONNECTOR_CREDENTIAL_PATTERNS) {
      if (kind === 'embedded URL credentials' && !v.text.includes('://')) continue;
      if (re.test(v.text)) {
        const suffix = v.view === 'raw' ? '' : ` (${v.view})`;
        return {
          code: 'INV16_LITERAL_SECRET',
          fieldPath,
          reason: `INV-16 violation at "${fieldPath}": embedded ${kind}${suffix} forbidden; reference an environment variable instead`,
        };
      }
    }
  }

  return null;
}

function inspectConfigTreeForSecrets(node, context, state) {
  if (state.nodes > MAX_CONFIG_NODES) {
    state.errors.push(`Config exceeds maximum allowed node count (${MAX_CONFIG_NODES})`);
    return;
  }
  if (context.depth > MAX_CONFIG_DEPTH) {
    state.errors.push(`Config exceeds maximum nesting depth (${MAX_CONFIG_DEPTH}) at "${context.path}"`);
    return;
  }
  state.nodes += 1;

  if (node === null || node === undefined) return;

  if (typeof node === 'string') {
    if (CONTROL_CHAR_RE.test(node)) {
      state.errors.push(`Control characters or null bytes forbidden at "${context.path}"`);
      return;
    }

    // Strict env-var-only enforcement for `cfg.env.*` entries.
    if (context.inEnvMap) {
      const refName = extractEnvVarRef(node);
      if (!refName) {
        state.secretViolations.push(
          `INV-16 violation at "${context.path}": env map values must be environment variable references (e.g. "\${VAR_NAME}"), never literal values`
        );
        return;
      }
      if (DANGEROUS_ENV_NAMES.has(refName)) {
        state.errors.push(`Refusing dangerous environment variable "${refName}" at "${context.path}"`);
        return;
      }
      state.referencedEnvVars.add(refName);
      return;
    }

    // Strict env-var-only enforcement for auth headers in `cfg.headers.*`.
    if (context.inAuthHeader) {
      const refName = extractAuthHeaderEnvRef(node);
      if (!refName) {
        state.secretViolations.push(
          `INV-16 violation at "${context.path}": auth header must reference an environment variable (e.g. "Bearer \${TOKEN}"), never a literal credential`
        );
        return;
      }
      if (DANGEROUS_ENV_NAMES.has(refName)) {
        state.errors.push(`Refusing dangerous environment variable "${refName}" at "${context.path}"`);
        return;
      }
      state.referencedEnvVars.add(refName);
      return;
    }

    // Strict env-var-only enforcement for credential-named keys (e.g. token, apiKey, secret, password).
    if (context.inCredentialKey) {
      const refName = extractEnvVarRef(node) || extractAuthHeaderEnvRef(node);
      if (!refName) {
        state.secretViolations.push(
          `INV-16 violation at "${context.path}": literal credential forbidden; use an environment variable reference (e.g. "\${VAR_NAME}")`
        );
        return;
      }
      if (DANGEROUS_ENV_NAMES.has(refName)) {
        state.errors.push(`Refusing dangerous environment variable "${refName}" at "${context.path}"`);
        return;
      }
      state.referencedEnvVars.add(refName);
      return;
    }

    // General secret & sensitive-text scan on all remaining string fields.
    const hit = detectLiteralSecret(node, context.path);
    if (hit) {
      state.secretViolations.push(hit.reason);
      return;
    }

    // Capture any `${VAR_NAME}` reference used in allowed string fields.
    const refName = extractEnvVarRef(node);
    if (refName) {
      if (DANGEROUS_ENV_NAMES.has(refName)) {
        state.errors.push(`Refusing dangerous environment variable "${refName}" at "${context.path}"`);
      } else {
        state.referencedEnvVars.add(refName);
      }
    }
    return;
  }

  if (typeof node === 'number' || typeof node === 'boolean') return;

  if (Array.isArray(node)) {
    if (state.seen.has(node)) {
      state.errors.push(`Circular reference detected at "${context.path}"`);
      return;
    }
    state.seen.add(node);
    for (let i = 0; i < node.length; i += 1) {
      inspectConfigTreeForSecrets(
        node[i],
        {
          path: `${context.path}[${i}]`,
          depth: context.depth + 1,
          inEnvMap: false,
          inAuthHeader: false,
          inCredentialKey: context.inCredentialKey,
        },
        state
      );
    }
    state.seen.delete(node);
    return;
  }

  if (typeof node === 'object') {
    const proto = Object.getPrototypeOf(node);
    if (proto !== Object.prototype && proto !== null) {
      state.errors.push(`Non-plain object prototype forbidden at "${context.path || 'root'}"`);
      return;
    }
    if (Object.getOwnPropertySymbols(node).length > 0) {
      state.errors.push(`Symbol properties forbidden at "${context.path || 'root'}"`);
      return;
    }
    if (state.seen.has(node)) {
      state.errors.push(`Circular reference detected at "${context.path}"`);
      return;
    }
    state.seen.add(node);
    for (const key of Object.getOwnPropertyNames(node)) {
      if (FORBIDDEN_KEYS.has(key)) {
        state.errors.push(`Forbidden prototype key "${key}" at "${context.path}"`);
        continue;
      }
      if (CONTROL_CHAR_RE.test(key)) {
        state.errors.push(`Control character in key at "${context.path}"`);
        continue;
      }
      // Scan object keys themselves for embedded literal secrets (never echoing raw key).
      const keyHit = detectLiteralSecret(key, context.path ? `${context.path}.<key>` : '<key>');
      if (keyHit) {
        state.secretViolations.push(keyHit.reason);
        continue;
      }
      const val = node[key];
      const safeKeyLabel = key.length > 64 ? `${key.slice(0, 32)}...` : key;
      const nextPath = context.path ? `${context.path}.${safeKeyLabel}` : safeKeyLabel;
      const isEnvContainerKey = key === 'env' && isPlainObject(val);
      const isHeadersContainerKey = key === 'headers' && isPlainObject(val);
      const isEnvChild = context.isEnvContainer;
      const isHeaderChild = context.isHeadersContainer;

      if (isEnvChild) {
        if (!ENV_VAR_NAME_RE.test(key)) {
          // Never echo raw key in case a secret was placed in the key position.
          state.errors.push(`Invalid environment variable name in env map at "${context.path || 'env'}"`);
          continue;
        }
        if (DANGEROUS_ENV_NAMES.has(key)) {
          state.errors.push(`Refusing dangerous environment variable "${key}" at "${nextPath}"`);
          continue;
        }
        if (typeof val !== 'string') {
          state.secretViolations.push(
            `INV-16 violation at "${nextPath}": env entry must be a string reference (e.g. "\${${key}}")`
          );
          continue;
        }
      }

      const isEnvPointerKey = ENV_POINTER_KEY_RE.test(key);
      const isCredKey = !isEnvPointerKey && CREDENTIAL_KEY_RE.test(key);
      const isAuthHdr = isHeaderChild && AUTH_HEADER_NAME_RE.test(key);
      const effectiveInCred = Boolean(context.inCredentialKey || isCredKey);

      if (effectiveInCred && typeof val !== 'string' && val !== null && val !== undefined && !isPlainObject(val) && !Array.isArray(val)) {
        state.secretViolations.push(`INV-16 violation at "${nextPath}": non-reference literal credential forbidden`);
        continue;
      }

      inspectConfigTreeForSecrets(
        val,
        {
          path: nextPath,
          depth: context.depth + 1,
          isEnvContainer: isEnvContainerKey,
          isHeadersContainer: isHeadersContainerKey,
          inEnvMap: isEnvChild,
          inAuthHeader: isAuthHdr,
          inCredentialKey: effectiveInCred,
        },
        state
      );
    }
    state.seen.delete(node);
    return;
  }

  state.errors.push(`Unsupported value type "${typeof node}" at "${context.path}"`);
}

// --- Connector Validation (`validateConnectorConfig`) ---

function validateConnectorConfig(cfg, env = process.env, options = {}) {
  const safeEnv = env && typeof env === 'object' ? env : {};
  const safeOpts = options && typeof options === 'object' ? options : {};
  const cfgEnclaveFlag =
    isPlainObject(cfg) &&
    (cfg.enclave === true || /^(?:1|true|yes)$/i.test(String(cfg.enclave || '').trim()));
  const enclaveActive =
    safeOpts.enclave === true ||
    cfgEnclaveFlag ||
    isEnclaveEnabled(safeOpts, safeEnv);

  const fail = (code, errors, extra = {}) => ({
    valid: false,
    ok: false,
    status: code === 'ENCLAVE_BLOCKED' ? 'enclave-blocked' : 'rejected',
    code,
    id: extra.id || null,
    enclave: enclaveActive,
    enclaveAllowed: false,
    reason: errors[0] || 'Invalid MCP connector configuration',
    errors,
    missingEnvVars: extra.missingEnvVars || [],
  });

  if (!isPlainObject(cfg)) {
    return fail('INVALID_CONFIG', ['MCP connector config must be a plain JSON object']);
  }

  const rootProto = Object.getPrototypeOf(cfg);
  if (rootProto !== Object.prototype && rootProto !== null) {
    return fail('INVALID_CONFIG', ['MCP connector config must be a plain JSON object']);
  }
  if (Object.getOwnPropertySymbols(cfg).length > 0) {
    return fail('INVALID_CONFIG', ['Symbol properties are forbidden in MCP connector config']);
  }

  // Reject prototype-pollution keys on root immediately.
  for (const key of Object.getOwnPropertyNames(cfg)) {
    if (FORBIDDEN_KEYS.has(key)) {
      return fail('INVALID_CONFIG', [`Forbidden prototype key "${key}" in MCP connector config`]);
    }
  }

  // Resolve connector ID.
  const rawId = cfg.id !== undefined ? cfg.id : cfg.connector !== undefined ? cfg.connector : cfg.template;
  const connectorId = typeof rawId === 'string' ? rawId.trim().toLowerCase() : '';
  const hasTemplate =
    Boolean(connectorId) &&
    !FORBIDDEN_KEYS.has(connectorId) &&
    Object.prototype.hasOwnProperty.call(MCP_CONNECTOR_TEMPLATES, connectorId);

  // 1. Enclave hard-block (external MCP connectors are NEVER allowed in enclave mode).
  if (enclaveActive) {
    return fail(
      'ENCLAVE_BLOCKED',
      [
        `External MCP connector${hasTemplate ? ` "${connectorId}"` : ''} is blocked in enclave mode (--enclave or CREW_ENCLAVE=1)`,
      ],
      { id: hasTemplate ? connectorId : null }
    );
  }

  if (cfg.enclaveAllowed === true) {
    return fail(
      'INVALID_CONFIG',
      ['Refusing enclaveAllowed=true: external MCP connectors cannot override enclaveAllowed: false'],
      { id: hasTemplate ? connectorId : null }
    );
  }

  if (!hasTemplate) {
    // Never echo rawId verbatim so a misplaced secret in `id` cannot be reflected in errors.
    return fail(
      'UNKNOWN_CONNECTOR',
      [
        `Unknown MCP connector: allowed read-only templates are ${SUPPORTED_CONNECTOR_IDS.join(', ')}`,
      ]
    );
  }

  const template = MCP_CONNECTOR_TEMPLATES[connectorId];

  // 2. INV-16 deep inspection: reject any embedded literal secrets/tokens/credentials.
  const inspectState = {
    nodes: 0,
    seen: new WeakSet(),
    errors: [],
    secretViolations: [],
    referencedEnvVars: new Set(),
  };
  inspectConfigTreeForSecrets(cfg, { path: '', depth: 0, inEnvMap: false, inAuthHeader: false, inCredentialKey: false }, inspectState);

  if (inspectState.secretViolations.length > 0) {
    return fail('INV16_LITERAL_SECRET', inspectState.secretViolations, { id: template.id });
  }
  if (inspectState.errors.length > 0) {
    return fail('INVALID_CONFIG', inspectState.errors, { id: template.id });
  }

  // Enforce strict top-level connector config schema allowlist (after INV-16 scan so secret keys always report INV16_LITERAL_SECRET).
  const ALLOWED_CONFIG_TOP_KEYS = new Set([
    'id', 'connector', 'template', 'name', 'description', 'enabled', 'enclave', 'enclaveAllowed',
    'readOnly', 'allowMutations', 'auth', 'env', 'envVars', 'headers', 'tools', 'allowedTools',
    'maxResponseBytes', 'endpoint', 'baseUrl', 'url', 'timeoutMs', 'note', 'notes', 'metadata',
  ]);
  for (const key of Object.getOwnPropertyNames(cfg)) {
    if (!ALLOWED_CONFIG_TOP_KEYS.has(key)) {
      return fail('INVALID_CONFIG', ['Unsupported top-level key in MCP connector config'], { id: template.id });
    }
  }

  // Validate explicit env/headers container types if present.
  if (cfg.env !== undefined && !isPlainObject(cfg.env)) {
    return fail('INVALID_CONFIG', ['cfg.env must be a plain object mapping env var names to "${VAR}" references'], { id: template.id });
  }
  if (cfg.headers !== undefined && !isPlainObject(cfg.headers)) {
    return fail('INVALID_CONFIG', ['cfg.headers must be a plain object'], { id: template.id });
  }

  // Validate explicit auth block if present (must be env-var-only).
  const declaredEnvVars = new Set(template.requiredEnvVars);
  for (const ref of inspectState.referencedEnvVars) {
    declaredEnvVars.add(ref);
  }

  if (cfg.envVars !== undefined) {
    if (!Array.isArray(cfg.envVars)) {
      return fail('INVALID_CONFIG', ['cfg.envVars must be an array of environment variable names'], { id: template.id });
    }
    for (const item of cfg.envVars) {
      if (typeof item !== 'string' || !ENV_VAR_NAME_RE.test(item)) {
        return fail('INV16_LITERAL_SECRET', ['cfg.envVars entries must be valid uppercase environment variable names (e.g. "GITHUB_TOKEN")'], { id: template.id });
      }
      if (DANGEROUS_ENV_NAMES.has(item)) {
        return fail('INVALID_CONFIG', [`Refusing dangerous environment variable "${item}" in cfg.envVars`], { id: template.id });
      }
      declaredEnvVars.add(item);
    }
  }

  if (cfg.auth !== undefined) {
    if (!isPlainObject(cfg.auth)) {
      return fail('INV16_LITERAL_SECRET', ['cfg.auth must be a plain object specifying env-var-only auth'], { id: template.id });
    }
    if (cfg.auth.type !== undefined && cfg.auth.type !== 'env') {
      // Never echo raw cfg.auth.type so a misplaced credential cannot be reflected.
      return fail('INV16_LITERAL_SECRET', ['INV-16 violation: unsupported cfg.auth.type (only "env" is permitted)'], { id: template.id });
    }
    const checkPointer = (raw, label) => {
      if (typeof raw !== 'string') {
        return `INV-16 violation at "${label}": expected environment variable name`;
      }
      const ref = extractEnvVarRef(raw) || (ENV_VAR_NAME_RE.test(raw) ? raw : null);
      if (!ref) {
        return `INV-16 violation at "${label}": must be an environment variable name (e.g. "GITHUB_TOKEN"), never a literal secret`;
      }
      if (DANGEROUS_ENV_NAMES.has(ref)) {
        return `Refusing dangerous environment variable "${ref}" at "${label}"`;
      }
      declaredEnvVars.add(ref);
      return null;
    };
    if (cfg.auth.envVar !== undefined) {
      const err = checkPointer(cfg.auth.envVar, 'auth.envVar');
      if (err) return fail('INV16_LITERAL_SECRET', [err], { id: template.id });
    }
    if (cfg.auth.env !== undefined && typeof cfg.auth.env === 'string') {
      const err = checkPointer(cfg.auth.env, 'auth.env');
      if (err) return fail('INV16_LITERAL_SECRET', [err], { id: template.id });
    }
    if (cfg.auth.envVars !== undefined) {
      if (!Array.isArray(cfg.auth.envVars)) {
        return fail('INVALID_CONFIG', ['cfg.auth.envVars must be an array of environment variable names'], { id: template.id });
      }
      for (const item of cfg.auth.envVars) {
        const err = checkPointer(item, 'auth.envVars');
        if (err) return fail('INV16_LITERAL_SECRET', [err], { id: template.id });
      }
    }
  }

  // 3. Read-only enforcement & tool allowlist check.
  if (cfg.readOnly === false || cfg.allowMutations === true) {
    return fail(
      'MUTATING_TOOL_REJECTED',
      [`Refusing write/mutating mode on read-only MCP connector "${template.id}"`],
      { id: template.id }
    );
  }

  const allowlistSet = new Set(template.readOnlyToolsAllowlist);
  let requestedTools = null;
  if (cfg.tools !== undefined && cfg.allowedTools !== undefined) {
    return fail('INVALID_CONFIG', ['Specify either cfg.tools or cfg.allowedTools, not both'], { id: template.id });
  }
  if (cfg.tools !== undefined) requestedTools = cfg.tools;
  else if (cfg.allowedTools !== undefined) requestedTools = cfg.allowedTools;

  let allowedTools;
  if (requestedTools === null) {
    allowedTools = [...template.readOnlyToolsAllowlist];
  } else {
    if (!Array.isArray(requestedTools) || requestedTools.length === 0) {
      return fail('INVALID_CONFIG', ['Requested MCP tools must be a non-empty array of read-only tool names'], { id: template.id });
    }
    if (requestedTools.length > MAX_TOOLS_PER_CONNECTOR) {
      return fail('INVALID_CONFIG', [`Requested MCP tool count exceeds limit of ${MAX_TOOLS_PER_CONNECTOR}`], { id: template.id });
    }
    const disallowedErrors = [];
    const deduped = [];
    const seenTools = new Set();
    for (const rawTool of requestedTools) {
      if (typeof rawTool !== 'string' || !rawTool.trim() || CONTROL_CHAR_RE.test(rawTool)) {
        disallowedErrors.push(`Invalid MCP tool entry in "${template.id}": expected non-empty tool name string`);
        continue;
      }
      const toolName = rawTool.trim();
      if (!allowlistSet.has(toolName)) {
        const kind = MUTATING_TOOL_HINT_RE.test(toolName) ? 'mutating' : 'non-allowlisted';
        disallowedErrors.push(
          `Refusing ${kind} MCP tool "${toolName}" for read-only connector "${template.id}" (outside readOnlyToolsAllowlist)`
        );
        continue;
      }
      if (!seenTools.has(toolName)) {
        seenTools.add(toolName);
        deduped.push(toolName);
      }
    }
    if (disallowedErrors.length > 0) {
      return fail('MUTATING_TOOL_REJECTED', disallowedErrors, { id: template.id });
    }
    allowedTools = deduped;
  }

  // 4. Response byte cap validation (default 8192, hard ceiling 16384).
  let maxResponseBytes = template.maxResponseBytes;
  if (cfg.maxResponseBytes !== undefined) {
    if (
      typeof cfg.maxResponseBytes !== 'number' ||
      !Number.isInteger(cfg.maxResponseBytes) ||
      cfg.maxResponseBytes < 256 ||
      cfg.maxResponseBytes > HARD_MAX_RESPONSE_BYTES
    ) {
      return fail(
        'INVALID_CONFIG',
        [`maxResponseBytes must be an integer between 256 and ${HARD_MAX_RESPONSE_BYTES}`],
        { id: template.id }
      );
    }
    maxResponseBytes = cfg.maxResponseBytes;
  }

  // 5. Runtime environment variable presence check (values are never echoed or stored).
  const requiredEnvList = [...declaredEnvVars];
  const presentEnvVars = [];
  const missingEnvVars = [];
  for (const envName of requiredEnvList) {
    const val = safeEnv[envName];
    if (typeof val === 'string' && val.trim().length > 0 && !CONTROL_CHAR_RE.test(val)) {
      presentEnvVars.push(envName);
    } else {
      missingEnvVars.push(envName);
    }
  }

  const requireEnvPresent = safeOpts.requireEnvPresent !== false;
  if (requireEnvPresent && missingEnvVars.length > 0) {
    return fail(
      'MISSING_ENV_VAR',
      [
        `Missing required environment variable(s) for MCP connector "${template.id}": ${missingEnvVars.join(', ')}`,
      ],
      { id: template.id, missingEnvVars }
    );
  }

  return {
    valid: true,
    ok: true,
    status: 'ok',
    code: 'OK',
    id: template.id,
    displayName: template.displayName,
    enclave: false,
    enclaveAllowed: false,
    readOnly: true,
    maxResponseBytes,
    hardMaxResponseBytes: HARD_MAX_RESPONSE_BYTES,
    requiredEnvVars: [...template.requiredEnvVars],
    presentEnvVars,
    missingEnvVars,
    allowedTools,
    errors: [],
  };
}

function assertConnectorConfig(cfg, env = process.env, options = {}) {
  const res = validateConnectorConfig(cfg, env, options);
  if (!res.valid) {
    const err = new Error(res.reason);
    err.code = res.code;
    err.validation = res;
    throw err;
  }
  return res;
}

// --- Untrusted External Payload Fencer (`fenceExternalPayload`) ---

function sanitizeSourceName(source) {
  let raw = String(source === undefined || source === null ? '' : source);
  raw = raw
    .replace(ANSI_ESCAPE_RE, '')
    .replace(BIDI_CONTROL_RE, '')
    .replace(EXTRA_INVISIBLE_RE, '')
    .replace(FULLWIDTH_DELIM_RE, (ch) => FULLWIDTH_DELIM_MAP[ch] || '');
  raw = stripInvisibleChars(raw);
  raw = trimChars(
    raw
      .replace(BARE_FENCE_TOKEN_RE, 'external')
      .replace(WIRE_TAG_RE, 'external')
      .replace(/[^a-zA-Z0-9._:/-]/g, '_')
      .replace(/_+/g, '_'),
    '_.:/-'
  ).slice(0, 64);
  return raw || 'external';
}

function scrubPayloadSecrets(text) {
  let out = String(text || '');
  let redactedCount = 0;

  // 1. Multi-line PEM private keys first.
  out = out.replace(PAYLOAD_PEM_BLOCK_RE, () => {
    redactedCount += 1;
    return REDACTED_SECRET_MARKER;
  });

  // 2. Direct token/credential replacements.
  for (const [re, replacement] of PAYLOAD_SECRET_REPLACEMENTS) {
    re.lastIndex = 0;
    out = out.replace(re, (...args) => {
      redactedCount += 1;
      const full = args[0];
      if (replacement.includes('$1')) {
        return replacement.replace('$1', args[1] || '');
      }
      return full ? replacement : replacement;
    });
    re.lastIndex = 0;
  }

  // 3. Scrub obfuscated (Base64 / JSON-escaped / URL-encoded) secrets if any survive raw scrubbing.
  const residualSensitive = findSensitiveMatch(out);
  const residualSecret =
    (residualSensitive && residualSensitive.startsWith('[redacted-secret:')) || findSecret(out, 'full');
  if (residualSecret) {
    BASE64_TOKEN_RE.lastIndex = 0;
    out = out.replace(BASE64_TOKEN_RE, (token) => {
      const hit = findSensitiveMatch(token);
      if ((hit && hit.startsWith('[redacted-secret:')) || findSecret(token, 'full')) {
        redactedCount += 1;
        return REDACTED_SECRET_MARKER;
      }
      return token;
    });
    BASE64_TOKEN_RE.lastIndex = 0;

    // Catch JSON-escaped or URL-encoded secret lines if still detected.
    const stillSensitive = findSensitiveMatch(out);
    if ((stillSensitive && stillSensitive.startsWith('[redacted-secret:')) || findSecret(out, 'full')) {
      const lines = out.split('\n');
      for (let i = 0; i < lines.length; i += 1) {
        const lineHit = findSensitiveMatch(lines[i]);
        if ((lineHit && lineHit.startsWith('[redacted-secret:')) || findSecret(lines[i], 'full')) {
          lines[i] = REDACTED_SECRET_MARKER;
          redactedCount += 1;
        }
      }
      out = lines.join('\n');
    }
  }

  return { text: out, secretsRedacted: redactedCount };
}

function fenceExternalPayloadWithMeta(source, rawText, maxBytes = DEFAULT_MAX_RESPONSE_BYTES) {
  if (typeof maxBytes !== 'number' || !Number.isFinite(maxBytes) || maxBytes <= 0) {
    throw new RangeError('maxBytes must be a positive finite number');
  }
  const effectiveMaxBytes = Math.min(Math.floor(maxBytes), HARD_MAX_RESPONSE_BYTES);
  const safeSource = sanitizeSourceName(source);

  const openTag = `<${UNTRUSTED_FENCE_TAG} source="${safeSource}">\n`;
  const closeTag = `\n</${UNTRUSTED_FENCE_TAG}>`;
  const wrapperBytes = Buffer.byteLength(openTag, 'utf8') + Buffer.byteLength(closeTag, 'utf8');
  if (effectiveMaxBytes < wrapperBytes) {
    throw new RangeError(
      `maxBytes (${effectiveMaxBytes}) is smaller than minimum fence wrapper size (${wrapperBytes} bytes)`
    );
  }

  // Bound raw input before regex processing to protect against multi-MiB DoS (surrogate-safe).
  const sliceSafeUtf16 = (s, maxLen) => {
    if (s.length <= maxLen) return s;
    const code = s.charCodeAt(maxLen - 1);
    return (code >= 0xd800 && code <= 0xdbff) ? s.slice(0, maxLen - 1) : s.slice(0, maxLen);
  };
  let text;
  let inputPreTruncated = false;
  if (Buffer.isBuffer(rawText)) {
    if (rawText.length > MAX_INPUT_PAYLOAD_BYTES) {
      inputPreTruncated = true;
      text = rawText.subarray(0, MAX_INPUT_PAYLOAD_BYTES).toString('utf8');
    } else {
      text = rawText.toString('utf8');
    }
  } else if (rawText === null || rawText === undefined) {
    text = '';
  } else if (typeof rawText === 'string') {
    if (rawText.length > MAX_INPUT_PAYLOAD_BYTES) {
      inputPreTruncated = true;
      text = sliceSafeUtf16(rawText, MAX_INPUT_PAYLOAD_BYTES);
    } else {
      text = rawText;
    }
  } else {
    let serialized;
    try {
      serialized = JSON.stringify(rawText);
    } catch {
      serialized = String(rawText);
    }
    if (serialized.length > MAX_INPUT_PAYLOAD_BYTES) {
      inputPreTruncated = true;
      text = sliceSafeUtf16(serialized, MAX_INPUT_PAYLOAD_BYTES);
    } else {
      text = serialized;
    }
  }

  let ansiStripped = 0;
  let bidiStripped = 0;
  let tagsNeutralized = 0;
  let wireTagsNeutralized = 0;

  // Step 1: Normalize line endings and strip ANSI escape sequences, bidi controls, Unicode Tags, invisible & C0 control chars.
  text = text.replace(/\r\n?/g, '\n');
  text = text.replace(ANSI_ESCAPE_RE, () => {
    ansiStripped += 1;
    return '';
  });
  text = text.replace(BIDI_CONTROL_RE, () => {
    bidiStripped += 1;
    return '';
  });
  text = text.replace(UNICODE_TAG_RE, '');
  text = text.replace(EXTRA_INVISIBLE_RE, '');
  text = stripInvisibleChars(text);
  text = text.replace(DISALLOWED_C0_RE, '');
  text = text.replace(FULLWIDTH_DELIM_RE, (ch) => FULLWIDTH_DELIM_MAP[ch] || ch);
  // Bounded NFKC normalization collapses compatibility homoglyphs (e.g. small-form brackets) before tag checks.
  text = text.normalize('NFKC');
  text = text.replace(BIDI_CONTROL_RE, () => {
    bidiStripped += 1;
    return '';
  });
  text = text.replace(UNICODE_TAG_RE, '');
  text = text.replace(DISALLOWED_C0_RE, '');

  // Step 2: Bounded fixed-point neutralization of embedded fence tags, Maestro/board comments, and wire tags.
  for (let pass = 0; pass < 4; pass += 1) {
    const before = text;
    text = text.replace(FENCE_TAG_RE, (_, slash, tagName) => {
      tagsNeutralized += 1;
      const safeName = String(tagName || 'untrusted').replace(/_/g, '-');
      return `(neutralized-tag:${slash || ''}${safeName})`;
    });
    text = text.replace(BARE_FENCE_TOKEN_RE, () => {
      tagsNeutralized += 1;
      return '(neutralized-fence-token)';
    });
    text = text.replace(MAESTRO_COMMENT_RE, () => {
      tagsNeutralized += 1;
      return '(neutralized-comment)';
    });
    text = text.replace(WIRE_TAG_RE, (_, inner) => {
      wireTagsNeutralized += 1;
      return `(neutralized:${inner})`;
    });
    if (text === before) break;
  }

  // Step 3: Scrub detected secrets inside the external payload.
  const scrubbed = scrubPayloadSecrets(text);
  text = scrubbed.text;

  // Step 4: Deterministic UTF-8 byte truncation so the complete fenced string is <= effectiveMaxBytes.
  const bodyBudget = effectiveMaxBytes - wrapperBytes;
  const suffixBytes = Buffer.byteLength(TRUNCATION_SUFFIX, 'utf8');
  let truncated = inputPreTruncated;

  if (Buffer.byteLength(text, 'utf8') > bodyBudget) {
    truncated = true;
    if (bodyBudget >= suffixBytes) {
      text = truncateUtf8(text, bodyBudget - suffixBytes) + TRUNCATION_SUFFIX;
    } else {
      text = truncateUtf8(text, bodyBudget);
    }
  } else if (inputPreTruncated && Buffer.byteLength(text, 'utf8') + suffixBytes <= bodyBudget) {
    text += TRUNCATION_SUFFIX;
  }

  // Final guard: ensure truncation boundary itself didn't split/re-expose any forbidden fence tag.
  text = text.replace(FENCE_TAG_RE, '(neutralized-tag)').replace(WIRE_TAG_RE, (_, inner) => `(neutralized:${inner})`);
  if (Buffer.byteLength(text, 'utf8') > bodyBudget) {
    text = truncateUtf8(text, bodyBudget);
  }

  const fenced = `${openTag}${text}${closeTag}`;
  const bytes = Buffer.byteLength(fenced, 'utf8');

  return {
    fenced,
    source: safeSource,
    bytes,
    maxBytes: effectiveMaxBytes,
    truncated,
    stats: {
      ansiStripped,
      bidiStripped,
      tagsNeutralized,
      wireTagsNeutralized,
      secretsRedacted: scrubbed.secretsRedacted,
    },
  };
}

function fenceExternalPayload(source, rawText, maxBytes = DEFAULT_MAX_RESPONSE_BYTES) {
  return fenceExternalPayloadWithMeta(source, rawText, maxBytes).fenced;
}

// --- Safe Headless Chrome / CDP Argv Builder (`buildSafeHeadlessBrowserArgs`) ---

const FORBIDDEN_BROWSER_FLAGS = new Set([
  '--use-keychain',
  '--disable-mock-keychain',
  '--disable-web-security',
  '--allow-running-insecure-content',
  '--ignore-certificate-errors',
  '--no-sandbox',
  '--disable-setuid-sandbox',
  '--disable-gpu-sandbox',
  '--user-data-dir',
  '--profile-directory',
  '--load-extension',
  '--disable-extensions-except',
  '--allow-file-access-from-files',
  '--allow-universal-access-from-files',
  '--proxy-server',
  '--proxy-pac-url',
  '--host-resolver-rules',
  '--remote-debugging-pipe',
  '--enable-unsafe-swiftshader',
]);

const URL_BEARING_BROWSER_FLAGS = new Set(['--app', '--homepage']);
const DISALLOWED_BROWSER_SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]{0,15}:/;

function normalizeBrowserHost(rawHostname) {
  const lowered = String(rawHostname || '').toLowerCase();
  const unbracketed = lowered.startsWith('[') && lowered.endsWith(']')
    ? lowered.slice(1, -1)
    : lowered;
  return trimTrailingChars(unbracketed, '.');
}

function isDisallowedBrowserHost(host) {
  if (!host) return true;
  return (
    /^169\.254\.\d{1,3}\.\d{1,3}$/.test(host) ||
    /^0\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host) ||
    host === '100.100.100.200' ||
    host === '::' ||
    /^fe[89ab][0-9a-f]:/i.test(host) ||
    /^::ffff:(?:169\.254\.|a9fe:|0\.|0:0)/i.test(host) ||
    /^::(?:169\.254\.|a9fe:)/i.test(host) ||
    /^64:ff9b::(?:169\.254\.|a9fe:)/i.test(host) ||
    host === 'fd00:ec2::254' ||
    host === 'metadata.google.internal' ||
    host === 'metadata.goog' ||
    host === 'instance-data'
  );
}

function validateBrowserUrlValue(rawUrl, idxLabel) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid URL argument at ${idxLabel}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Refusing disallowed browser URL scheme "${parsed.protocol}" at ${idxLabel}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('Refusing browser URL argument with embedded credentials');
  }
  const host = normalizeBrowserHost(parsed.hostname);
  if (isDisallowedBrowserHost(host)) {
    throw new Error(`Refusing link-local or cloud metadata URL host "${parsed.hostname}"`);
  }
}

function normalizeBrowserFlagName(rawFlag) {
  // Chromium base::CommandLine treats single-dash `-flag` identically to `--flag`.
  if (rawFlag.startsWith('--')) return rawFlag.toLowerCase();
  if (rawFlag.startsWith('-') && rawFlag.length > 1) return `--${rawFlag.slice(1).toLowerCase()}`;
  return rawFlag.toLowerCase();
}

function buildSafeHeadlessBrowserArgs(extraArgs = []) {
  if (extraArgs === undefined || extraArgs === null) {
    return [...REQUIRED_HEADLESS_BROWSER_ARGS];
  }
  if (!Array.isArray(extraArgs)) {
    throw new TypeError('extraArgs must be an array of strings');
  }
  if (extraArgs.length > MAX_EXTRA_BROWSER_ARGS) {
    throw new Error(`Refusing excessive browser argument count (${extraArgs.length} > ${MAX_EXTRA_BROWSER_ARGS})`);
  }

  const requiredSet = new Set(REQUIRED_HEADLESS_BROWSER_ARGS);
  const validatedExtras = [];

  for (let i = 0; i < extraArgs.length; i += 1) {
    const arg = extraArgs[i];
    if (typeof arg !== 'string' || !arg.trim()) {
      throw new Error(`Invalid browser argument at index ${i}: expected non-empty string`);
    }
    if (arg.length > MAX_BROWSER_ARG_LEN) {
      throw new Error(`Invalid browser argument at index ${i}: exceeds max length of ${MAX_BROWSER_ARG_LEN}`);
    }
    if (CONTROL_CHAR_RE.test(arg)) {
      throw new Error(`Refusing browser argument at index ${i}: contains control characters or null bytes`);
    }

    const trimmed = arg.trim();
    if (trimmed.startsWith('/')) {
      throw new Error(`Refusing slash-prefixed browser argument at index ${i}`);
    }

    const isFlag = trimmed.startsWith('-');
    const eqIdx = isFlag ? trimmed.indexOf('=') : -1;
    const rawFlag = eqIdx > 0 ? trimmed.slice(0, eqIdx) : trimmed;
    const inlineVal = eqIdx > 0 ? trimmed.slice(eqIdx + 1) : null;
    const lowerFlag = isFlag ? normalizeBrowserFlagName(rawFlag) : '';

    if (isFlag && FORBIDDEN_BROWSER_FLAGS.has(lowerFlag)) {
      throw new Error(`Refusing unsafe headless browser flag "${rawFlag}"`);
    }

    if (lowerFlag === '--use-mock-keychain') {
      if (inlineVal !== null) {
        throw new Error(`Refusing headless browser override "${trimmed}": must remain --use-mock-keychain`);
      }
      continue;
    }

    if (lowerFlag === '--headless') {
      if (inlineVal !== null && inlineVal.toLowerCase() !== 'new') {
        throw new Error(`Refusing headless browser override "${trimmed}": must remain --headless=new`);
      }
      continue;
    }

    if (lowerFlag === '--password-store') {
      const val = inlineVal !== null ? inlineVal : extraArgs[i + 1];
      if (inlineVal === null) {
        if (val === undefined) throw new Error('Missing value for --password-store');
        i += 1;
      }
      if (String(val).trim().toLowerCase() !== 'basic') {
        throw new Error(`Refusing --password-store=${val}: must remain "basic" to prevent Keychain prompts`);
      }
      continue;
    }

    if (lowerFlag === '--remote-debugging-address') {
      const val = inlineVal !== null ? inlineVal : extraArgs[i + 1];
      if (inlineVal === null) {
        if (val === undefined) throw new Error('Missing value for --remote-debugging-address');
        i += 1;
      }
      if (String(val).trim() !== '127.0.0.1') {
        throw new Error(`Refusing non-loopback --remote-debugging-address=${val}: must remain 127.0.0.1`);
      }
      continue;
    }

    if (lowerFlag === '--remote-allow-origins') {
      const val = inlineVal !== null ? inlineVal : extraArgs[i + 1];
      if (inlineVal === null) {
        if (typeof val !== 'string' || !val.trim() || CONTROL_CHAR_RE.test(val)) {
          throw new Error('Invalid or missing value for --remote-allow-origins');
        }
        i += 1;
      }
      const origins = String(val).split(',').map((s) => s.trim());
      if (origins.some((o) => !o || o === '*' || o.includes('*'))) {
        throw new Error('Refusing wildcard --remote-allow-origins=*');
      }
      validatedExtras.push(inlineVal !== null ? `--remote-allow-origins=${inlineVal}` : '--remote-allow-origins', ...(inlineVal !== null ? [] : [String(val).trim()]));
      continue;
    }

    if (isFlag && URL_BEARING_BROWSER_FLAGS.has(lowerFlag)) {
      const val = inlineVal !== null ? inlineVal : extraArgs[i + 1];
      if (inlineVal === null) {
        if (typeof val !== 'string' || !val.trim() || CONTROL_CHAR_RE.test(val)) {
          throw new Error(`Invalid or missing value for ${lowerFlag}`);
        }
        i += 1;
      }
      validateBrowserUrlValue(String(val).trim(), `flag ${lowerFlag}`);
      validatedExtras.push(inlineVal !== null ? `${lowerFlag}=${inlineVal}` : lowerFlag, ...(inlineVal !== null ? [] : [String(val).trim()]));
      continue;
    }

    if (isFlag && inlineVal !== null && DISALLOWED_BROWSER_SCHEME_RE.test(inlineVal.trim())) {
      validateBrowserUrlValue(inlineVal.trim(), `flag ${lowerFlag}`);
    }

    // Guard positional URLs (and reject non-http/https schemes such as file:, chrome:, devtools:, javascript:, data:).
    if (!isFlag && DISALLOWED_BROWSER_SCHEME_RE.test(trimmed)) {
      validateBrowserUrlValue(trimmed, `index ${i}`);
    }

    const normalizedOut = isFlag ? (inlineVal !== null ? `${lowerFlag}=${inlineVal}` : lowerFlag) : trimmed;
    if (requiredSet.has(normalizedOut)) {
      continue;
    }
    validatedExtras.push(normalizedOut);
  }

  return [...REQUIRED_HEADLESS_BROWSER_ARGS, ...validatedExtras];
}

// --- Compact JSON Output Cap (`<= 8192` UTF-8 bytes) ---

function refenceToFitJsonLimit(clone, limit) {
  const source = typeof clone.source === 'string' ? clone.source : 'external';
  const rawFenced = clone.fenced;
  // Extract inner body if already wrapped, otherwise fence raw string.
  const openEnd = rawFenced.indexOf('>\n');
  const closeStart = rawFenced.lastIndexOf(`\n</${UNTRUSTED_FENCE_TAG}>`);
  const innerBody = openEnd >= 0 && closeStart > openEnd ? rawFenced.slice(openEnd + 2, closeStart) : rawFenced;
  const openTag = `<${UNTRUSTED_FENCE_TAG} source="${sanitizeSourceName(source)}">\n`;
  const closeTag = `\n</${UNTRUSTED_FENCE_TAG}>`;
  const minFenceBytes = Buffer.byteLength(openTag, 'utf8') + Buffer.byteLength(closeTag, 'utf8');

  let lo = minFenceBytes;
  let hi = Math.min(Buffer.byteLength(rawFenced, 'utf8'), limit);
  let best = null;
  while (lo <= hi) {
    const mid = Math.floor((lo + hi) / 2);
    const candidateFenced = fenceExternalPayload(source, innerBody, mid);
    const candidateJson = JSON.stringify({ ...clone, fenced: candidateFenced });
    if (Buffer.byteLength(candidateJson, 'utf8') <= limit) {
      best = candidateJson;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return best;
}

function capCompactJson(payload, maxBytes = MAX_STDOUT_BYTES - 1) {
  const limit = Math.max(2, Math.floor(Number(maxBytes) || MAX_STDOUT_BYTES - 1));
  const full = JSON.stringify(payload);
  if (Buffer.byteLength(full, 'utf8') <= limit) {
    return full;
  }

  const clone = isPlainObject(payload) ? { ...payload, truncatedInStdout: true } : { status: 'ok', truncatedInStdout: true };
  if (typeof clone.status === 'string' && Buffer.byteLength(clone.status, 'utf8') > 32) {
    clone.status = truncateUtf8(clone.status, 32);
  }

  // Re-fence `fenced` text cleanly so an unclosed `<untrusted_external_human_data>` tag is NEVER emitted.
  if (typeof clone.fenced === 'string') {
    const refencedJson = refenceToFitJsonLimit(clone, limit);
    if (refencedJson !== null) {
      return refencedJson;
    }
    delete clone.fenced;
    const withoutFenced = JSON.stringify(clone);
    if (Buffer.byteLength(withoutFenced, 'utf8') <= limit) {
      return withoutFenced;
    }
  }

  // Trim arrays if still oversized.
  for (const key of ['templates', 'errors', 'allowedTools', 'args']) {
    if (Array.isArray(clone[key])) {
      clone[key] = clone[key].slice(0, 8);
      const candidate = JSON.stringify(clone);
      if (Buffer.byteLength(candidate, 'utf8') <= limit) {
        return candidate;
      }
    }
  }

  // Trim error string if oversized.
  if (typeof clone.error === 'string') {
    clone.error = truncateUtf8(clone.error, Math.max(0, limit - 96));
    const candidate = JSON.stringify(clone);
    if (Buffer.byteLength(candidate, 'utf8') <= limit) {
      return candidate;
    }
  }

  const minimal = {
    status: typeof clone.status === 'string' ? truncateUtf8(clone.status, 32) : 'ok',
    truncatedInStdout: true,
  };
  const minJson = JSON.stringify(minimal);
  if (Buffer.byteLength(minJson, 'utf8') <= limit) {
    return minJson;
  }
  const tiny = '{"truncated":true}';
  if (Buffer.byteLength(tiny, 'utf8') <= limit) {
    return tiny;
  }
  return '{}';
}

// --- CLI Parsing & Runner ---

function parseBoundedInt(raw, flag, min, max) {
  if (typeof raw !== 'string' || !/^\d+$/.test(raw.trim())) {
    throw new Error(`Invalid integer for ${flag}: "${raw}"`);
  }
  const n = Number(raw.trim());
  if (!Number.isSafeInteger(n) || n < min || n > max) {
    throw new Error(`${flag} must be between ${min} and ${max}`);
  }
  return n;
}

function parseCliArgs(argv = []) {
  if (!Array.isArray(argv)) {
    throw new Error('parseCliArgs expected an argv array');
  }
  const parsed = {
    help: false,
    listTemplates: false,
    validatePath: null,
    configJson: null,
    fence: false,
    source: 'external',
    inPath: null,
    text: null,
    maxBytes: DEFAULT_MAX_RESPONSE_BYTES,
    raw: false,
    cdpArgs: false,
    extraBrowserArgs: [],
    enclave: false,
    requireEnvPresent: true,
    repo: null,
    out: null,
    json: true,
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
      parsed.extraBrowserArgs = argv.slice(i + 1);
      break;
    }
    if (tok === '-h' || tok === '--help') {
      parsed.help = true;
    } else if (tok === '--list-templates' || tok === 'list-templates') {
      parsed.listTemplates = true;
    } else if (tok === '--validate') {
      parsed.validatePath = requireValue('--validate', i);
      i += 1;
    } else if (tok.startsWith('--validate=')) {
      parsed.validatePath = tok.slice('--validate='.length);
    } else if (tok === '--config-json') {
      parsed.configJson = requireValue('--config-json', i);
      i += 1;
    } else if (tok.startsWith('--config-json=')) {
      parsed.configJson = tok.slice('--config-json='.length);
    } else if (tok === '--fence' || tok === 'fence') {
      parsed.fence = true;
    } else if (tok === '--source') {
      parsed.source = requireValue('--source', i);
      i += 1;
    } else if (tok.startsWith('--source=')) {
      parsed.source = tok.slice('--source='.length);
    } else if (tok === '--in') {
      parsed.inPath = requireValue('--in', i);
      i += 1;
    } else if (tok.startsWith('--in=')) {
      parsed.inPath = tok.slice('--in='.length);
    } else if (tok === '--text') {
      parsed.text = requireValue('--text', i);
      i += 1;
    } else if (tok.startsWith('--text=')) {
      parsed.text = tok.slice('--text='.length);
    } else if (tok === '--max-bytes') {
      parsed.maxBytes = parseBoundedInt(requireValue('--max-bytes', i), '--max-bytes', 128, HARD_MAX_RESPONSE_BYTES);
      i += 1;
    } else if (tok.startsWith('--max-bytes=')) {
      parsed.maxBytes = parseBoundedInt(tok.slice('--max-bytes='.length), '--max-bytes', 128, HARD_MAX_RESPONSE_BYTES);
    } else if (tok === '--raw') {
      parsed.raw = true;
    } else if (tok === '--cdp-args' || tok === 'cdp-args') {
      parsed.cdpArgs = true;
    } else if (tok === '--enclave') {
      parsed.enclave = true;
    } else if (tok === '--no-require-env') {
      parsed.requireEnvPresent = false;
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
    } else if (tok === '--json') {
      parsed.json = true;
    } else {
      throw new Error(`Unknown option: ${tok}`);
    }
  }

  return parsed;
}

function formatHelp() {
  return [
    'Usage:',
    '  node engine/mcp-adapter.js --list-templates [--json]',
    '  node engine/mcp-adapter.js --validate <config.json> [--enclave] [--no-require-env] [--json]',
    '  node engine/mcp-adapter.js --config-json <json> [--enclave] [--no-require-env] [--json]',
    '  node engine/mcp-adapter.js --fence --source <name> (--in <file> | --text <str>) [--max-bytes <int>] [--out <path>] [--raw | --json]',
    '  node engine/mcp-adapter.js --cdp-args [-- <extra-args...>] [--json]',
    '',
    'Optional read-only MCP connector adapter & untrusted external data fencer (zero network I/O).',
    `Read-only connector templates: ${SUPPORTED_CONNECTOR_IDS.join(', ')}`,
    '',
    'Security invariants:',
    '  - INV-16 env-var-only auth (rejects any embedded literal secret/token/credential)',
    '  - Enclave hard-block (--enclave or CREW_ENCLAVE=1 blocks all external connectors)',
    `  - Untrusted payload fence (<${UNTRUSTED_FENCE_TAG}>, ANSI/bidi/tag/wire-tag neutralization, secret scrubbing, <= ${DEFAULT_MAX_RESPONSE_BYTES}B default / ${HARD_MAX_RESPONSE_BYTES}B hard cap)`,
    '  - Safe headless Chrome/CDP argv builder (--headless=new, --use-mock-keychain, --password-store=basic, --remote-debugging-address=127.0.0.1)',
    '',
    'Exit codes: 0 = ok, 1 = validation/security/error',
  ].join('\n');
}

function runMcpAdapter(argv = [], deps = {}) {
  const env = deps.env || process.env;
  const cwd = deps.cwd || process.cwd();
  const opts = parseCliArgs(argv);

  if (opts.help) {
    return { exitCode: 0, text: formatHelp() + '\n' };
  }

  if (opts.listTemplates) {
    return {
      exitCode: 0,
      payload: {
        status: 'ok',
        enclave: isEnclaveEnabled(opts, env),
        defaultMaxResponseBytes: DEFAULT_MAX_RESPONSE_BYTES,
        hardMaxResponseBytes: HARD_MAX_RESPONSE_BYTES,
        templates: SUPPORTED_CONNECTOR_IDS.map((id) => MCP_CONNECTOR_TEMPLATES[id]),
      },
    };
  }

  if (opts.validatePath || opts.configJson !== null) {
    let rawJson;
    if (opts.configJson !== null) {
      if (Buffer.byteLength(opts.configJson, 'utf8') > MAX_CONFIG_FILE_BYTES) {
        throw new Error(`--config-json exceeds max size of ${MAX_CONFIG_FILE_BYTES} bytes`);
      }
      rawJson = opts.configJson;
    } else {
      const repoRoot = path.resolve(opts.repo || cwd);
      const checked = validateSafePath(opts.validatePath, repoRoot, '--validate config', { allowTemp: true, env });
      rawJson = readRegularFileBounded(
        checked.resolved,
        MAX_CONFIG_FILE_BYTES,
        '--validate config',
        checked.insideRepo ? repoRoot : null
      );
    }

    let parsedCfg;
    try {
      parsedCfg = JSON.parse(rawJson);
    } catch {
      // Never echo raw JSON.parse error message so malformed secret literals cannot leak to stdout.
      throw new Error('Invalid connector config JSON');
    }

    const validation = validateConnectorConfig(parsedCfg, env, {
      enclave: opts.enclave,
      requireEnvPresent: opts.requireEnvPresent,
    });
    return {
      exitCode: validation.valid ? 0 : 1,
      payload: validation,
    };
  }

  if (opts.fence) {
    let rawInput = '';
    if (opts.inPath) {
      const repoRoot = path.resolve(opts.repo || cwd);
      const checked = validateSafePath(opts.inPath, repoRoot, '--in payload', { allowTemp: true, env });
      rawInput = readRegularFileBounded(
        checked.resolved,
        MAX_INPUT_PAYLOAD_BYTES,
        '--in payload',
        checked.insideRepo ? repoRoot : null
      );
    } else if (opts.text !== null) {
      rawInput = opts.text;
    } else {
      throw new Error('--fence requires --in <file> or --text <string>');
    }

    const res = fenceExternalPayloadWithMeta(opts.source, rawInput, opts.maxBytes);
    let outDisplay = null;
    if (opts.out) {
      const repoRoot = path.resolve(opts.repo || cwd);
      const outChecked = validateSafePath(opts.out, repoRoot, '--out fenced payload', { allowTemp: true, env });
      writeAtomicNoFollow(
        outChecked.resolved,
        res.fenced + '\n',
        'fenced payload',
        0o600,
        outChecked.insideRepo ? repoRoot : null
      );
      outDisplay = outChecked.display;
    }

    if (opts.raw) {
      // Strictly enforce <= MAX_STDOUT_BYTES (8192B) on CLI stdout including trailing newline;
      // full requested payload (up to 16 KiB) is already written to --out when provided.
      const rawOut = res.bytes > MAX_STDOUT_BYTES - 1
        ? fenceExternalPayload(opts.source, rawInput, MAX_STDOUT_BYTES - 1)
        : res.fenced;
      return { exitCode: 0, text: rawOut + '\n' };
    }

    return {
      exitCode: 0,
      payload: {
        status: 'ok',
        source: res.source,
        bytes: res.bytes,
        maxBytes: res.maxBytes,
        truncated: res.truncated,
        stats: res.stats,
        ...(outDisplay ? { out: outDisplay } : {}),
        fenced: res.fenced,
      },
    };
  }

  if (opts.cdpArgs) {
    const args = buildSafeHeadlessBrowserArgs(opts.extraBrowserArgs);
    return {
      exitCode: 0,
      payload: {
        status: 'ok',
        args,
      },
    };
  }

  throw new Error('Missing mode: specify --list-templates, --validate <path>, --config-json <json>, --fence, or --cdp-args');
}

function main(argv = process.argv.slice(2)) {
  try {
    const result = runMcpAdapter(argv);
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
  MCP_CONNECTOR_TEMPLATES,
  SUPPORTED_CONNECTOR_IDS,
  DEFAULT_MAX_RESPONSE_BYTES,
  HARD_MAX_RESPONSE_BYTES,
  MAX_STDOUT_BYTES,
  MAX_INPUT_PAYLOAD_BYTES,
  MAX_CONFIG_FILE_BYTES,
  REQUIRED_HEADLESS_BROWSER_ARGS,
  UNTRUSTED_FENCE_TAG,
  isEnclaveEnabled,
  detectLiteralSecret,
  validateConnectorConfig,
  assertConnectorConfig,
  sanitizeSourceName,
  scrubPayloadSecrets,
  fenceExternalPayloadWithMeta,
  fenceExternalPayload,
  buildSafeHeadlessBrowserArgs,
  capCompactJson,
  parseCliArgs,
  formatHelp,
  runMcpAdapter,
};

if (require.main === module) {
  main();
}
