#!/usr/bin/env node
'use strict';
// Deterministic risk-debt scanner and trust-boundary diff engine for NeckBeard.
// Zero third-party dependencies, zero network I/O.
// - `--debt [repo-root]`: scans tracked/non-vendored source files for risk:/shortcut:/ponytail:
//   markers and deterministically tags illegal-deferral, expired-load-trigger, no-trigger,
//   no-reason, and unrecorded-decision (against read-only .ai-audit/manifest.json).
// - `--boundary-diff [repo-root]`: compares current buildBoundaryMap(repoRoot) sinks against
//   saved .neckbeard.json boundaries (+added / -removed external & internal sinks) and checks
//   optional --out-of-scope <csv> against git diff (INV-LLM-06 filesOutOfScope).
// - Strict <= 8192 UTF-8 byte compact JSON stdout cap; full overflow written atomically to
//   .local/neckbeard-risk-diff/ or explicit --out (with fail-closed symlink rejection).

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const {
  assertNonEmptyPath,
  assertNotSymlinkIfExists,
  assertNoAncestorSymlinks,
  dirInodeKey,
  filterWindowsPathext,
  isPlainObject,
  readRegularFileBounded,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');
const { findExecutableOnPath } = require('../hooks/tooling');
const {
  MAX_FILES,
  buildBoundaryMap,
  isUncapped,
  parseLoadMetrics,
  readProjectConfig,
  resolveFileCap,
} = require('../hooks/surface');
const { emitBoundaryDriftWin } = require('../hooks/wins');

const MAX_STDOUT_BYTES = 8192;
const MAX_SCAN_FILES = MAX_FILES;
const MAX_CUSTOM_FILES = 200000;
const MAX_FILE_BYTES = 200 * 1024;
const MIN_FILE_BYTES = 1024;
const MAX_CUSTOM_FILE_BYTES = 2 * 1024 * 1024;
const MAX_TOTAL_SCAN_BYTES = 64 * 1024 * 1024;
const MAX_MANIFEST_BYTES = 8 * 1024 * 1024;
const MAX_SUBPROCESS_BUFFER = 16 * 1024 * 1024;
const GIT_TIMEOUT_MS = 10 * 1000;
const MAX_OUT_OF_SCOPE_PATTERNS = 256;
const MAX_GLOB_PATTERN_LEN = 256;
const MAX_GLOB_WILDCARDS = 8;
const MAX_WALK_DEPTH = 12;
const DEFAULT_DEBT_TIMEOUT_MS = 15 * 1000;
const MAX_DEBT_MARKERS = 2000;
const MAX_DEBT_LINE_LENGTH = 16384;

const DEFAULT_MARKERS = Object.freeze(['risk', 'shortcut', 'ponytail']);
const EXTERNAL_CATEGORIES = Object.freeze(['ingress', 'egress', 'supply']);
const INTERNAL_CATEGORIES = Object.freeze(['auth', 'data', 'exec', 'ai']);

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
]);
const SCRUBBED_ENV_PREFIX_RE = /^(?:GIT_|BASH_FUNC_)/i;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const CUSTOM_MARKER_RE = /^[A-Za-z][A-Za-z0-9_-]{0,31}$/;
const SAFE_GIT_REF_RE = /^[A-Za-z0-9._/~^@:-]{1,128}$/;

// Source file extensions scanned by --debt (excludes markdown/json/lockfiles/binaries).
const DEBT_SRC_RE = /\.(?:py|js|jsx|mjs|cjs|ts|tsx|go|rs|rb|java|kt|kts|php|cs|swift|sh|bash|zsh|c|h|cc|cpp|cxx|hpp|sql|lua|ex|exs|scala|tf|hcl|svelte|vue|astro)$/i;
// Vendored, generated, build, doc, and test/fixture paths skipped by --debt.
const DEBT_SKIP_RE = /(^|\/)(?:node_modules|vendor|third_party|dist|build|out|target|coverage|\.next|\.nuxt|\.venv|venv|__pycache__|\.git|\.local|\.ai-audit|\.crew|\.claude|\.worktrees|\.maestro|\.propellerhead-graph|rustygraphify-out|Auto Run Docs|Plans|docs|benches|fuzz|tests?|__tests__|spec|fixtures|migrations)(\/|$)|\.(?:test|spec|min|bundle|chunk|d)\.[a-z]+$|_(?:test|spec)\.(?:rs|go|py|ts|js)$|(?:^|\/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|poetry\.lock|Gemfile\.lock|composer\.lock|go\.sum|uv\.lock)$/i;
const SAFE_REL_PATH_RE = /^[\w.@+\/-]+$/;

// Deterministic illegal-deferral detectors: `risk:` may only defer a cache or a queue,
// never a trust check (auth/authz, input parsing, secrets, path/symlink checks) or data-loss write.
const ILLEGAL_DEFERRAL_RULES = Object.freeze([
  [
    'auth/authz',
    /\b(?:auth|authn|authz|authenticat\w*|authoriz\w*|permission\w*|rbac|acl|idor|ownership\s+check|tenant\s+isolation|access\s+control|session\s+(?:check|verif\w*|validat\w*)|token\s+(?:check|verif\w*|validat\w*)|jwt\s+(?:verif\w*|check)|csrf|signature\s+(?:check|verif\w*)|hmac\s+(?:check|verif\w*)|privilege\s+check|require\s*auth)\b/i,
  ],
  [
    'input-validation',
    /\b(?:input\s+(?:pars\w*|validat\w*|sanitiz\w*)|untrusted\s+input|schema\s+validat\w*|param(?:eterized)?\s+sql|sql\s+injection|sqli|xss|innerhtml|command\s+injection|shell\s+escap\w*|ssrf|allow-?list\s+(?:host|url)s?|url\s+validat\w*|deserializ\w*\s+(?:check|guard)|prompt\s+injection|tool\s+safety)\b/i,
  ],
  [
    'secrets/crypto',
    /\b(?:secret\w*|credential\w*|api[_ -]?key|private\s+key|password\s+hash\w*|plaintext\s+(?:password|secret|token)|hardcoded\s+(?:secret|key|token|password)|tls\s+verif\w*|cert(?:ificate)?\s+verif\w*|encrypt\w*|ssn|luhn|pan\b)/i,
  ],
  [
    'path/symlink',
    /\b(?:symlink\w*|path\s+traversal|path\s+canonicali[sz]\w*|directory\s+traversal|root\s+check|escape\s+check|nofollow)\b/i,
  ],
  [
    'data-loss-write',
    /\b(?:data[- ]?loss|lose\s+data|drop(?:ping|s)?\s+(?:writes?|data|events?|messages?|records?)|silent(?:ly)?\s+drop|non-?atomic\s+write|corrupt(?:ion|s)?\s+(?:file|data|state|db)|partial\s+write|unflushed\s+write|overwrite\s+without\s+lock|lost\s+update|no\s+(?:transaction|fsync|rollback|idempoten\w*)|race\s+condition\s+on\s+write|check-then-write)\b/i,
  ],
  [
    'trust-check',
    /\b(?:trust\s+(?:check|boundary)|fail[- ]?open|skip(?:ping|s)?\s+(?:security|validation|verification|sanitiz\w*|auth\w*))\b/i,
  ],
]);

function extractTriggerClause(text) {
  const s = String(text || '');
  const lastSemi = s.lastIndexOf(';');
  const tail = lastSemi >= 0 ? s.slice(lastSemi + 1) : s;
  const m = /(?:\b(?:revisit|when|until)\b|(?:>=|>|\b(?:above|over|exceeds?|crosses?|past))\s*\d)[\s\S]*/i.exec(tail);
  return m ? m[0].trim() : '';
}
const CEILING_PHRASE_RE = /\b(?:below|under|up\s+to|max|at\s+most)\s+\d[\d,.]*(?:\s*[km])?\s*(?:rps|req\/s|req\/sec|requests\/s|requests\/sec|qps|rpm|req\/m|req\/min|requests\/min|rows?|records?|items?|entries|users?|clients?|tenants?|writers?|sessions?|concurrent(?:\s+\w+)?|kb|mb|gb|tb)\b|<\s*\d[\d,.]*(?:\s*[km])?\s*(?:rps|req\/s|req\/sec|requests\/s|requests\/sec|qps|rpm|req\/m|req\/min|requests\/min|rows?|records?|items?|entries|users?|clients?|tenants?|writers?|sessions?|concurrent(?:\s+\w+)?|kb|mb|gb|tb)\b/i;
const TRIGGER_INDICATOR_RE = /\b(?:revisit|when|until|once|above|over|exceeds?|crosses?|past|ceiling|threshold|limit|before\s+(?:scaling|ga|launch|prod)|after\s+\d)\b|(?:>|>=)\s*\d/i;
const REASON_INDICATOR_RE = /\b(?:safe|fine|ok|okay|acceptable|bounded|small|low|single[- ]?(?:node|host|user|tenant|writer|process|instance)|fits?\s+in|under\s+\d|below\s+\d|because|current\s+load|today|for\s+now|only\s+\d|few\s+\w+|rare|infrequent)\b|<\s*\d/i;

const DECISION_STOPWORDS = new Set([
  'risk', 'shortcut', 'ponytail', 'safe', 'revisit', 'when', 'until', 'with', 'from',
  'that', 'this', 'have', 'will', 'only', 'load', 'current', 'because', 'below',
  'above', 'over', 'under', 'fine', 'small', 'large', 'rows', 'users', 'items',
  'records', 'entries', 'more', 'less', 'than', 'into', 'onto', 'about', 'after',
  'before', 'should', 'could', 'would', 'defer', 'deferred', 'decision', 'accepted',
  'record', 'linked', 'comment', 'marker', 'check', 'without',
]);

function scrubChildEnv(env = process.env) {
  const source = env && typeof env === 'object' ? env : {};
  const clean = {};
  for (const [key, val] of Object.entries(source)) {
    if (typeof key !== 'string' || !key || CONTROL_CHAR_RE.test(key)) continue;
    if (FORBIDDEN_KEYS.has(key)) continue;
    const upper = key.toUpperCase();
    if (EXTRA_SCRUBBED_ENV_UPPER.has(upper) || SCRUBBED_ENV_PREFIX_RE.test(key)) continue;
    if (val === undefined || val === null) continue;
    const strVal = String(val);
    if (strVal.includes('\0')) continue;
    if (process.platform === 'win32' && upper === 'PATHEXT') {
      clean[key] = filterWindowsPathext(strVal).join(';');
    } else {
      clean[key] = strVal;
    }
  }
  return clean;
}

function isSafeRepoRelPath(rel) {
  if (typeof rel !== 'string' || !rel || !SAFE_REL_PATH_RE.test(rel)) return false;
  if (rel.startsWith('/') || rel.endsWith('/')) return false;
  const parts = rel.split('/');
  for (const part of parts) {
    if (!part || part === '.' || part === '..') return false;
  }
  return true;
}

function resolveContainedRepoPath(root, rel) {
  if (!isSafeRepoRelPath(rel)) return null;
  const resolvedRoot = path.resolve(root);
  const full = path.resolve(resolvedRoot, rel);
  const backRel = path.relative(resolvedRoot, full);
  if (!backRel || backRel === '.' || backRel === '..' || backRel.startsWith(`..${path.sep}`) || path.isAbsolute(backRel)) {
    return null;
  }
  return full;
}

function normalizeDigitCommas(text) {
  let s = String(text || '');
  let prev;
  do {
    prev = s;
    s = s.replace(/(\d),(?=\d{3}\b)/g, '$1');
  } while (s !== prev);
  return s;
}

function parseExtendedLoadMetrics(text) {
  const normalized = normalizeDigitCommas(text);
  const metrics = parseLoadMetrics(normalized);
  const lower = normalized.toLowerCase();
  const sessionRe = /(?<![\d.])(\d{1,12}(?:\.\d{1,6})?)\s*([km])?\s*sessions?\b/g;
  for (const m of lower.matchAll(sessionRe)) {
    let val = Number(m[1]);
    if (m[2] === 'k') val *= 1000;
    if (m[2] === 'm') val *= 1000000;
    if (Number.isFinite(val)) {
      metrics.sessions = Math.max(metrics.sessions || 0, val);
    }
  }
  return metrics;
}

function truncateUtf8(str, maxBytes) {
  const s = String(str === undefined || str === null ? '' : str);
  if (maxBytes <= 0) return '';
  if (Buffer.byteLength(s, 'utf8') <= maxBytes) return s;
  const suffix = '...';
  const suffixBytes = Buffer.byteLength(suffix, 'utf8');
  if (maxBytes <= suffixBytes) return suffix.slice(0, maxBytes);
  const budget = maxBytes - suffixBytes;
  let out = '';
  let used = 0;
  for (const ch of s) {
    const chBytes = Buffer.byteLength(ch, 'utf8');
    if (used + chBytes > budget) break;
    out += ch;
    used += chBytes;
  }
  return out + suffix;
}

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

function parseOutOfScopeCsv(rawCsv) {
  if (typeof rawCsv !== 'string' || !rawCsv.trim()) {
    throw new Error('Invalid --out-of-scope: expected non-empty comma-separated repo-relative paths or globs');
  }
  if (CONTROL_CHAR_RE.test(rawCsv)) {
    throw new Error('Invalid --out-of-scope: contains control characters');
  }

  const rawItems = rawCsv.split(',');
  const patterns = [];
  const seen = new Set();

  for (const item of rawItems) {
    const trimmed = item.trim();
    if (!trimmed) continue;
    if (trimmed.length > MAX_GLOB_PATTERN_LEN) {
      throw new Error(`Invalid --out-of-scope pattern: exceeds ${MAX_GLOB_PATTERN_LEN} characters`);
    }
    if (trimmed.startsWith('/') || /^[A-Za-z]:[\\/]/.test(trimmed)) {
      throw new Error(`Refusing absolute --out-of-scope pattern "${trimmed}": must be repo-relative`);
    }
    const posix = trimmed.replace(/\\/g, '/').replace(/\/{2,}/g, '/').replace(/^(?:\.\/)+/, '');
    if (!posix || posix === '.') {
      throw new Error(`Invalid --out-of-scope pattern "${trimmed}"`);
    }
    const parts = posix.split('/');
    if (parts.some((p) => p === '..')) {
      throw new Error(`Refusing traversal in --out-of-scope pattern "${trimmed}"`);
    }
    const wildcardCount = (posix.match(/[*?]/g) || []).length;
    if (wildcardCount > MAX_GLOB_WILDCARDS) {
      throw new Error(`Invalid --out-of-scope pattern "${trimmed}": exceeds max ${MAX_GLOB_WILDCARDS} wildcards`);
    }
    if (!seen.has(posix)) {
      seen.add(posix);
      patterns.push(posix);
      if (patterns.length > MAX_OUT_OF_SCOPE_PATTERNS) {
        throw new Error(`Invalid --out-of-scope: exceeds max ${MAX_OUT_OF_SCOPE_PATTERNS} patterns`);
      }
    }
  }

  if (patterns.length === 0) {
    throw new Error('Invalid --out-of-scope: no valid patterns provided');
  }
  return patterns;
}

function compileOutOfScopeMatcher(pattern) {
  const isDirPrefix = pattern.endsWith('/');
  const clean = isDirPrefix ? pattern.slice(0, -1) : pattern;
  const hasGlob = /[*?]/.test(clean);

  if (!hasGlob) {
    if (isDirPrefix) {
      const prefix = `${clean}/`;
      return (filePath) => filePath.startsWith(prefix);
    }
    const prefix = `${clean}/`;
    return (filePath) => filePath === clean || filePath.startsWith(prefix);
  }

  // Deterministic O(T * N) non-backtracking glob matcher (immune to polynomial/exponential ReDoS).
  const tokens = [];
  for (let i = 0; i < clean.length; ) {
    if (clean[i] === '*' && clean[i + 1] === '*') {
      if (clean[i + 2] === '/' && (i === 0 || clean[i - 1] === '/')) {
        tokens.push({ type: 'globstar_slash' });
        i += 3;
      } else {
        tokens.push({ type: 'globstar' });
        i += 2;
      }
    } else if (clean[i] === '*') {
      tokens.push({ type: 'star' });
      i += 1;
    } else if (clean[i] === '?') {
      tokens.push({ type: 'qmark' });
      i += 1;
    } else {
      tokens.push({ type: 'lit', ch: clean[i] });
      i += 1;
    }
  }
  if (isDirPrefix) {
    tokens.push({ type: 'lit', ch: '/' });
    tokens.push({ type: 'globstar' });
  }

  return (filePath) => {
    const s = String(filePath || '');
    const n = s.length;
    let curr = new Uint8Array(n + 1);
    let next = new Uint8Array(n + 1);
    curr[0] = 1;

    for (const tok of tokens) {
      next.fill(0);
      if (tok.type === 'lit') {
        for (let j = 0; j < n; j += 1) {
          if (curr[j] && s[j] === tok.ch) next[j + 1] = 1;
        }
      } else if (tok.type === 'qmark') {
        for (let j = 0; j < n; j += 1) {
          if (curr[j] && s[j] !== '/') next[j + 1] = 1;
        }
      } else if (tok.type === 'star') {
        let active = false;
        for (let j = 0; j <= n; j += 1) {
          if (curr[j]) active = true;
          if (active) next[j] = 1;
          if (j < n && s[j] === '/') active = false;
        }
      } else if (tok.type === 'globstar') {
        let active = false;
        for (let j = 0; j <= n; j += 1) {
          if (curr[j]) active = true;
          if (active) next[j] = 1;
        }
      } else if (tok.type === 'globstar_slash') {
        let active = false;
        for (let j = 0; j <= n; j += 1) {
          if (curr[j]) {
            active = true;
            next[j] = 1;
          }
          if (active && j < n && s[j] === '/') {
            next[j + 1] = 1;
          }
        }
      }
      const tmp = curr;
      curr = next;
      next = tmp;
    }

    return Boolean(curr[n]);
  };
}

function matchOutOfScope(changedFiles, patterns) {
  const files = Array.isArray(changedFiles) ? changedFiles : [];
  const pats = Array.isArray(patterns) ? patterns : [];
  const compiled = pats.map((p) => ({ pattern: p, test: compileOutOfScopeMatcher(p) }));
  const violations = [];

  for (const rawFile of files) {
    const file = String(rawFile || '').replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
    if (!file) continue;
    for (const entry of compiled) {
      if (entry.test(file)) {
        violations.push({ file, matchedPattern: entry.pattern });
        break;
      }
    }
  }

  return {
    patterns: pats,
    changedFilesCount: files.length,
    violations,
    violated: violations.length > 0,
  };
}

function parseCliArgs(argv = []) {
  if (!Array.isArray(argv)) {
    throw new Error('parseCliArgs expected an argv array');
  }

  const parsed = {
    help: false,
    mode: null,
    repo: null,
    marker: null,
    failOnIllegal: false,
    failOnExpansion: false,
    failOnOutOfScope: false,
    outOfScope: null,
    baseRef: null,
    out: null,
    maxFiles: null,
    maxFileBytes: MAX_FILE_BYTES,
    uncapped: false,
    json: false,
  };

  const takeValue = (flag, inlineVal, idx) => {
    if (inlineVal !== null) {
      if (inlineVal === '') throw new Error(`Missing value for ${flag}`);
      return { value: inlineVal, nextIdx: idx };
    }
    const next = argv[idx + 1];
    if (next === undefined || next === '') {
      throw new Error(`Missing value for ${flag}`);
    }
    return { value: next, nextIdx: idx + 1 };
  };

  const takeOptionalPositionalRepo = (idx) => {
    const next = argv[idx + 1];
    if (next !== undefined && !String(next).startsWith('-') && parsed.repo === null) {
      parsed.repo = String(next);
      return idx + 1;
    }
    return idx;
  };

  for (let i = 0; i < argv.length; i += 1) {
    const raw = String(argv[i]);
    if (raw === '-h' || raw === '--help') {
      parsed.help = true;
      continue;
    }
    if (raw === '--debt') {
      if (parsed.mode && parsed.mode !== 'debt') {
        throw new Error('Cannot combine --debt and --boundary-diff in a single invocation');
      }
      parsed.mode = 'debt';
      i = takeOptionalPositionalRepo(i);
      continue;
    }
    if (raw === '--boundary-diff') {
      if (parsed.mode && parsed.mode !== 'boundary-diff') {
        throw new Error('Cannot combine --debt and --boundary-diff in a single invocation');
      }
      parsed.mode = 'boundary-diff';
      i = takeOptionalPositionalRepo(i);
      continue;
    }
    if (raw === '--fail-on-illegal') { parsed.failOnIllegal = true; continue; }
    if (raw === '--fail-on-expansion') { parsed.failOnExpansion = true; continue; }
    if (raw === '--fail-on-out-of-scope') { parsed.failOnOutOfScope = true; continue; }
    if (raw === '--uncapped') { parsed.uncapped = true; continue; }
    if (raw === '--json') { parsed.json = true; continue; }

    let flag = raw;
    let inlineVal = null;
    if (raw.startsWith('--') && raw.includes('=')) {
      const eq = raw.indexOf('=');
      flag = raw.slice(0, eq);
      inlineVal = raw.slice(eq + 1);
    }

    switch (flag) {
      case '--debt': {
        if (parsed.mode && parsed.mode !== 'debt') {
          throw new Error('Cannot combine --debt and --boundary-diff in a single invocation');
        }
        parsed.mode = 'debt';
        if (inlineVal !== null && inlineVal !== '') parsed.repo = inlineVal;
        break;
      }
      case '--boundary-diff': {
        if (parsed.mode && parsed.mode !== 'boundary-diff') {
          throw new Error('Cannot combine --debt and --boundary-diff in a single invocation');
        }
        parsed.mode = 'boundary-diff';
        if (inlineVal !== null && inlineVal !== '') parsed.repo = inlineVal;
        break;
      }
      case '--repo':
      case '--cwd': {
        const res = takeValue(flag, inlineVal, i);
        parsed.repo = res.value;
        i = res.nextIdx;
        break;
      }
      case '--marker': {
        const res = takeValue(flag, inlineVal, i);
        const m = String(res.value).trim();
        if (!CUSTOM_MARKER_RE.test(m)) {
          throw new Error(`Invalid --marker "${res.value}": expected ^[A-Za-z][A-Za-z0-9_-]{0,31}$`);
        }
        parsed.marker = m.toLowerCase();
        i = res.nextIdx;
        break;
      }
      case '--out-of-scope': {
        const res = takeValue(flag, inlineVal, i);
        parsed.outOfScope = res.value;
        i = res.nextIdx;
        break;
      }
      case '--base': {
        const res = takeValue(flag, inlineVal, i);
        const ref = String(res.value).trim();
        if (!ref || ref.startsWith('-') || !SAFE_GIT_REF_RE.test(ref)) {
          throw new Error(`Invalid --base git ref "${res.value}"`);
        }
        parsed.baseRef = ref;
        i = res.nextIdx;
        break;
      }
      case '--out': {
        const res = takeValue(flag, inlineVal, i);
        parsed.out = res.value;
        i = res.nextIdx;
        break;
      }
      case '--max-files': {
        const res = takeValue(flag, inlineVal, i);
        parsed.maxFiles = parseBoundedInt(res.value, '--max-files', 1, MAX_CUSTOM_FILES);
        i = res.nextIdx;
        break;
      }
      case '--max-bytes': {
        const res = takeValue(flag, inlineVal, i);
        parsed.maxFileBytes = parseBoundedInt(res.value, '--max-bytes', MIN_FILE_BYTES, MAX_CUSTOM_FILE_BYTES);
        i = res.nextIdx;
        break;
      }
      default: {
        if (!raw.startsWith('-') && parsed.repo === null) {
          parsed.repo = raw;
          break;
        }
        throw new Error(`Unknown argument: ${raw}`);
      }
    }
  }

  return parsed;
}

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

function formatTimestamp(nowDate = new Date()) {
  const iso = (nowDate instanceof Date ? nowDate : new Date(nowDate)).toISOString();
  return iso.replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
}

function isPathInsideBase(targetPath, baseDir) {
  const rel = path.relative(path.resolve(baseDir), path.resolve(targetPath));
  return Boolean(rel && rel !== '.' && rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
}

function getAllowedTempRoots(env = process.env) {
  const roots = [];
  const addRoot = (candidate) => {
    if (typeof candidate !== 'string' || !candidate.trim()) return;
    try {
      roots.push(fs.realpathSync(candidate));
    } catch {
      roots.push(path.resolve(candidate));
    }
  };
  addRoot(os.tmpdir());
  if (env && typeof env === 'object' && env.CREW_TMP_DIR) {
    addRoot(env.CREW_TMP_DIR);
  }
  return roots;
}

function validateOutPath(repoRoot, mode, explicitOut, nowDate = new Date(), env = process.env) {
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
  const safeMode = mode === 'boundary-diff' ? 'boundary-diff' : 'debt';
  const dir = path.join(resolvedRoot, '.local', 'neckbeard-risk-diff');
  const fileName = `${safeMode}-${ts}.json`;
  const resolvedArtifact = path.join(dir, fileName);
  assertNoAncestorSymlinks(resolvedArtifact, 'risk-diff artifact', resolvedRoot);
  const st = assertNotSymlinkIfExists(resolvedArtifact, 'risk-diff artifact');
  if (st && !st.isFile()) {
    throw new Error(`Refusing non-regular file at risk-diff artifact path: ${fileName}`);
  }
  return {
    resolved: resolvedArtifact,
    display: `.local/neckbeard-risk-diff/${fileName}`,
    insideRepo: true,
    explicit: false,
  };
}

function runGitSafe(repoRoot, args, env, spawnImpl = spawnSync) {
  const gitBin = findExecutableOnPath('git', env);
  if (!gitBin) {
    return { ok: false, error: 'git binary not found on PATH', stdout: '' };
  }
  const res = spawnImpl(gitBin, args, {
    cwd: repoRoot,
    env: scrubChildEnv(env),
    shell: false,
    encoding: 'utf8',
    timeout: GIT_TIMEOUT_MS,
    maxBuffer: MAX_SUBPROCESS_BUFFER,
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  });
  if (!res) {
    return { ok: false, error: 'git returned empty result', stdout: '' };
  }
  if (res.error) {
    return { ok: false, error: res.error.message || String(res.error), stdout: '' };
  }
  if (res.status !== 0) {
    const errText = truncateUtf8(String(res.stderr || '').trim(), 200);
    return { ok: false, error: errText || `git exited with code ${res.status}`, stdout: '' };
  }
  return { ok: true, error: null, stdout: String(res.stdout || '') };
}

function listDebtCandidateFiles(repoRoot, opts = {}, env = process.env, spawnImpl = spawnSync) {
  const { cap, uncapped } = resolveFileCap(opts, env);
  const trackedRes = runGitSafe(repoRoot, ['ls-files', '-z'], env, spawnImpl);
  let rawFiles = null;

  if (trackedRes.ok) {
    const seen = new Set();
    rawFiles = [];
    for (const f of trackedRes.stdout.split('\0')) {
      if (f && !seen.has(f)) {
        seen.add(f);
        rawFiles.push(f);
      }
    }
    const untrackedRes = runGitSafe(repoRoot, ['ls-files', '--others', '--exclude-standard', '-z'], env, spawnImpl);
    if (untrackedRes.ok) {
      for (const f of untrackedRes.stdout.split('\0')) {
        if (f && !seen.has(f)) {
          seen.add(f);
          rawFiles.push(f);
        }
      }
    }
  }

  if (!rawFiles || rawFiles.length === 0) {
    rawFiles = [];
    const walkLimit = Number.isFinite(cap) ? Math.max(cap * 4, 80000) : Infinity;
    const visitedDirs = new Set();
    try {
      const rootKey = dirInodeKey(fs.lstatSync(repoRoot));
      if (rootKey) visitedDirs.add(rootKey);
    } catch { /* ignore */ }
    const walk = (dir, depth) => {
      if (depth > MAX_WALK_DEPTH || rawFiles.length >= walkLimit) return;
      let entries;
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch {
        return;
      }
      entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
      for (const entry of entries) {
        if (rawFiles.length >= walkLimit) return;
        if (entry.name === '.git' || entry.name === 'node_modules' || entry.name === '.local' || entry.name === '.ai-audit') {
          continue;
        }
        if (entry.name.startsWith('.') && entry.name !== '.github') continue;
        if (entry.isSymbolicLink && entry.isSymbolicLink()) continue;
        const full = path.join(dir, entry.name);
        const rel = path.relative(repoRoot, full).split(path.sep).join('/');
        if (entry.isDirectory()) {
          if (!DEBT_SKIP_RE.test(rel + '/')) {
            let st;
            try { st = fs.lstatSync(full); } catch { continue; }
            if (st.isSymbolicLink() || !st.isDirectory()) continue;
            const key = dirInodeKey(st);
            if (key && visitedDirs.has(key)) continue;
            if (key) visitedDirs.add(key);
            walk(full, depth + 1);
          }
        } else if (entry.isFile()) {
          rawFiles.push(rel);
        }
      }
    };
    walk(repoRoot, 0);
  }

  const matched = rawFiles
    .map((f) => String(f || '').replace(/\\/g, '/'))
    .filter((f) => DEBT_SRC_RE.test(f) && !DEBT_SKIP_RE.test(f) && isSafeRepoRelPath(f));
  matched.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  const totalMatchingFiles = matched.length;
  const truncated = !uncapped && totalMatchingFiles > cap;
  const files = truncated ? matched.slice(0, cap) : matched;
  return { files, totalMatchingFiles, cap, uncapped, truncated };
}

// Extracts the comment text from a single source line without matching inside string literals.
function extractLineCommentText(line, inBlockComment) {
  const s = String(line || '');
  if (inBlockComment) {
    const closeIdx = s.indexOf('*/');
    if (closeIdx >= 0) {
      const inside = s.slice(0, closeIdx).replace(/^\s*\*?\s?/, '').trim();
      return { commentText: inside, nextInBlock: false };
    }
    const inside = s.replace(/^\s*\*?\s?/, '').trim();
    return { commentText: inside, nextInBlock: true };
  }

  let quote = null;
  let escaped = false;
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i];
    if (quote) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }

    if (ch === "'" || ch === '"' || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '/' && s[i + 1] === '/') {
      return { commentText: s.slice(i + 2).trim(), nextInBlock: false };
    }
    if (ch === '/' && s[i + 1] === '*') {
      const rest = s.slice(i + 2);
      const closeIdx = rest.indexOf('*/');
      if (closeIdx >= 0) {
        return { commentText: rest.slice(0, closeIdx).trim(), nextInBlock: false };
      }
      return { commentText: rest.trim(), nextInBlock: true };
    }
    if (ch === '-' && s[i + 1] === '-') {
      // Avoid matching JS/C decrement operators (e.g. `i--` or `--i`) by requiring whitespace or start-of-line before `--` and space after `--`.
      const prev = i === 0 ? '' : s[i - 1];
      const next = s[i + 2] || '';
      if ((i === 0 || /\s/.test(prev)) && /\s/.test(next)) {
        return { commentText: s.slice(i + 2).trim(), nextInBlock: false };
      }
    }
    if (ch === '#') {
      // Avoid matching shebangs (#!) or JS private fields (#field) unless followed by whitespace or marker prefix.
      const prev = i === 0 ? '' : s[i - 1];
      const next = s[i + 1] || '';
      if ((i === 0 || /\s/.test(prev)) && next !== '!') {
        return { commentText: s.slice(i + 1).trim(), nextInBlock: false };
      }
    }
  }

  return { commentText: '', nextInBlock: false };
}

function buildMarkerRegex(markers) {
  const escaped = markers.map((m) => String(m).replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  return new RegExp(`^(${escaped.join('|')})\\s*:\\s*(.+)$`, 'i');
}

function extractDebtMarkers(filePath, content, markers = DEFAULT_MARKERS) {
  const text = String(content || '');
  const markerList = Array.isArray(markers) && markers.length > 0 ? markers : DEFAULT_MARKERS;
  const lower = text.toLowerCase();
  const hasAny = markerList.some((m) => lower.includes(`${String(m).toLowerCase()}:`));
  if (!hasAny) return [];

  const markerRe = buildMarkerRegex(markerList);
  const lines = text.split(/\r?\n/);
  const hits = [];
  let inBlock = false;

  for (let idx = 0; idx < lines.length; idx += 1) {
    if (hits.length >= MAX_DEBT_MARKERS) break;
    const rawLine = lines[idx];
    if (rawLine.length > MAX_DEBT_LINE_LENGTH) continue;
    const { commentText, nextInBlock } = extractLineCommentText(rawLine, inBlock);
    inBlock = nextInBlock;
    if (!commentText) continue;

    const match = markerRe.exec(commentText);
    if (!match) continue;

    const marker = match[1].toLowerCase();
    let body = match[2].trim();
    if (body.endsWith('*/')) body = body.slice(0, -2).trim();
    if (!body) continue;

    hits.push({
      file: filePath,
      line: idx + 1,
      marker,
      raw: truncateUtf8(`${marker}: ${body}`, 320),
      body: truncateUtf8(body, 300),
    });
  }

  return hits;
}

function parseMarkerSegments(body) {
  const raw = String(body || '').trim();
  // Prefer explicit middot/semicolon separators if present, otherwise commas (preserving digit commas like 10,000).
  const normalizedForSplit = normalizeDigitCommas(raw);
  let parts;
  if (normalizedForSplit.includes('·')) {
    parts = normalizedForSplit.split('·').map((p) => p.trim()).filter(Boolean);
  } else if (normalizedForSplit.includes(';')) {
    parts = normalizedForSplit.split(';').map((p) => p.trim()).filter(Boolean);
  } else {
    parts = normalizedForSplit.split(',').map((p) => p.trim()).filter(Boolean);
  }

  const hazard = parts[0] || raw;
  let reason = '';
  let trigger = '';

  const extractedTrigger = extractTriggerClause(normalizedForSplit);
  if (extractedTrigger) {
    trigger = extractedTrigger;
  } else if (parts.length >= 3) {
    trigger = parts.slice(2).join(', ').trim();
  }

  if (parts.length >= 2) {
    const candidateReason = parts[1];
    // If segment 2 is actually the revisit trigger itself (e.g. `risk: cache, revisit at 100 rps`), reason is missing.
    if (trigger && (candidateReason === trigger || /^(?:revisit|when|until)\b/i.test(candidateReason))) {
      reason = '';
    } else {
      reason = candidateReason;
    }
  }

  // Handle inline `safe ... because ...` inside a single-clause comment.
  if (!reason && parts.length === 1) {
    const withoutTrigger = trigger ? normalizedForSplit.replace(trigger, '').trim() : normalizedForSplit;
    if (REASON_INDICATOR_RE.test(withoutTrigger)) {
      const m = /(?:safe\b|fine\b|because\b|ok\b|acceptable\b|bounded\b)[\s\S]*/i.exec(withoutTrigger);
      if (m) reason = m[0].trim();
    }
  }

  return { hazard, reason, trigger };
}

function checkMarkerLoadExpiry(body, parsedSegments, projectConfig) {
  if (!projectConfig || typeof projectConfig !== 'object') return { expired: false };
  const loadStrings = [];
  if (typeof projectConfig.load === 'string' && projectConfig.load.trim()) {
    loadStrings.push(projectConfig.load);
  }
  if (isPlainObject(projectConfig.boundaryLoad)) {
    for (const val of Object.values(projectConfig.boundaryLoad)) {
      if (typeof val === 'string' && val.trim()) loadStrings.push(val);
    }
  }
  if (loadStrings.length === 0) return { expired: false };

  const currentMetrics = parseExtendedLoadMetrics(loadStrings.join(' '));
  if (Object.keys(currentMetrics).length === 0) return { expired: false };

  // Evaluate explicit revisit trigger first; if absent, also check explicit upper-bound ceiling phrases (e.g. "safe below 100 rps").
  let triggerSource = parsedSegments.trigger || '';
  if (!triggerSource) {
    const ceilingMatch = CEILING_PHRASE_RE.exec(normalizeDigitCommas(body));
    if (ceilingMatch) {
      triggerSource = ceilingMatch[0];
    }
  }
  if (!triggerSource) return { expired: false };

  const triggerMetrics = parseExtendedLoadMetrics(triggerSource);
  if (Object.keys(triggerMetrics).length === 0) return { expired: false };

  for (const [unit, threshold] of Object.entries(triggerMetrics)) {
    const current = currentMetrics[unit];
    if (typeof current === 'number' && current >= threshold) {
      return {
        expired: true,
        unit,
        triggerValue: threshold,
        currentValue: current,
        reason: `current project load (${current} ${unit}) >= revisit trigger (${threshold} ${unit})`,
      };
    }
  }

  return { expired: false };
}

function tokenizeForDecisionMatch(text) {
  const words = String(text || '').toLowerCase().match(/[a-z0-9][a-z0-9_-]{2,}/g) || [];
  const tokens = new Set();
  for (const w of words) {
    if (w.length < 4) continue;
    if (DECISION_STOPWORDS.has(w)) continue;
    tokens.add(w);
  }
  return tokens;
}

function readAuditManifestDecisions(repoRoot) {
  const auditDir = path.join(repoRoot, '.ai-audit');
  const manifestPath = path.join(auditDir, 'manifest.json');

  const dirStat = assertNotSymlinkIfExists(auditDir, '.ai-audit');
  if (!dirStat) {
    return { manifestPresent: false, decisions: [] };
  }
  if (!dirStat.isDirectory()) {
    throw new Error('Refusing non-directory .ai-audit path');
  }

  assertNoAncestorSymlinks(manifestPath, '.ai-audit/manifest.json', repoRoot);
  const manifestStat = assertNotSymlinkIfExists(manifestPath, '.ai-audit/manifest.json');
  if (!manifestStat) {
    return { manifestPresent: false, decisions: [] };
  }

  const raw = readRegularFileBounded(manifestPath, MAX_MANIFEST_BYTES, '.ai-audit/manifest.json', repoRoot);
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Invalid JSON in .ai-audit/manifest.json: ${err.message}`);
  }
  if (!isPlainObject(parsed)) {
    throw new Error('Expected JSON object in .ai-audit/manifest.json');
  }

  const decisions = [];
  const pushDecision = (id, obj) => {
    if (!isPlainObject(obj)) return;
    const files = [];
    for (const fKey of ['file', 'file_path', 'filePath', 'path']) {
      if (typeof obj[fKey] === 'string' && obj[fKey].trim()) {
        files.push(obj[fKey].trim().replace(/\\/g, '/').replace(/^(?:\.\/)+/, ''));
      }
    }
    for (const listKey of ['files', 'paths', 'prompt_context_files']) {
      if (Array.isArray(obj[listKey])) {
        for (const item of obj[listKey]) {
          if (typeof item === 'string' && item.trim()) {
            files.push(item.trim().replace(/\\/g, '/').replace(/^(?:\.\/)+/, ''));
          }
        }
      }
    }

    const textParts = [];
    for (const tKey of ['decision_point', 'title', 'summary', 'selected', 'rationale', 'marker', 'risk', 'notes']) {
      if (typeof obj[tKey] === 'string' && obj[tKey].trim()) {
        textParts.push(obj[tKey].trim());
      }
    }
    if (Array.isArray(obj.tags)) {
      for (const tag of obj.tags) {
        if (typeof tag === 'string' && tag.trim()) textParts.push(tag.trim());
      }
    }

    const combinedText = textParts.join(' ');
    const normId = String(obj.id || obj.decision_id || id || '').trim();
    decisions.push({
      id: normId,
      files: [...new Set(files)],
      textLower: combinedText.toLowerCase(),
      tokens: tokenizeForDecisionMatch(combinedText),
    });
  };

  if (isPlainObject(parsed.entries)) {
    for (const [hash, entry] of Object.entries(parsed.entries)) {
      if (isPlainObject(entry) && String(entry.type || '').toLowerCase() === 'decision') {
        pushDecision(hash, entry);
      }
    }
  }
  if (Array.isArray(parsed.decisions)) {
    for (let i = 0; i < parsed.decisions.length; i += 1) {
      pushDecision(`DEC-${i + 1}`, parsed.decisions[i]);
    }
  }

  return { manifestPresent: true, decisions };
}

function matchDecisionRecord(markerHit, decisions) {
  if (!Array.isArray(decisions) || decisions.length === 0) return null;
  const fileLower = String(markerHit.file || '').toLowerCase();
  const bodyLower = String(markerHit.body || '').toLowerCase();
  const markerTokens = tokenizeForDecisionMatch(markerHit.body);

  for (const dec of decisions) {
    // 1. Explicit decision ID referenced inside the risk comment (e.g. DEC-03).
    if (dec.id && dec.id.length >= 4 && bodyLower.includes(dec.id.toLowerCase())) {
      return dec.id;
    }

    // 2. Explicit file match in decision metadata or text.
    if (fileLower) {
      const fileMatch = dec.files.some((f) => f.toLowerCase() === fileLower)
        || dec.textLower.includes(fileLower);
      if (fileMatch) {
        return dec.id || 'matched-file';
      }
    }

    // 3. Token overlap between risk description and decision record.
    let overlap = 0;
    for (const tok of markerTokens) {
      if (dec.tokens.has(tok)) overlap += 1;
    }
    const minRequired = markerTokens.size >= 2 ? 2 : 1;
    if (markerTokens.size > 0 && overlap >= minRequired) {
      return dec.id || 'matched-tokens';
    }
  }

  return null;
}

function classifyDebtMarker(hit, options = {}) {
  const projectConfig = options.projectConfig || null;
  const manifestPresent = Boolean(options.manifestPresent);
  const decisions = Array.isArray(options.decisions) ? options.decisions : [];

  const segments = parseMarkerSegments(hit.body);
  const tags = [];
  const illegalReasons = [];

  for (const [category, re] of ILLEGAL_DEFERRAL_RULES) {
    if (re.test(hit.body)) {
      illegalReasons.push(category);
    }
  }
  if (illegalReasons.length > 0) {
    tags.push('illegal-deferral');
  }

  const expiry = checkMarkerLoadExpiry(hit.body, segments, projectConfig);
  if (expiry.expired) {
    tags.push('expired-load-trigger');
  }

  const hasTrigger = Boolean(
    segments.trigger && (
      TRIGGER_INDICATOR_RE.test(segments.trigger) ||
      Object.keys(parseExtendedLoadMetrics(segments.trigger)).length > 0 ||
      segments.trigger.length >= 4
    )
  ) || CEILING_PHRASE_RE.test(normalizeDigitCommas(hit.body));
  if (!hasTrigger) {
    tags.push('no-trigger');
  }

  const hasReason = Boolean(
    segments.reason && (
      REASON_INDICATOR_RE.test(segments.reason) ||
      segments.reason.length >= 4
    )
  );
  if (!hasReason) {
    tags.push('no-reason');
  }

  let matchedDecisionId = null;
  if (manifestPresent) {
    matchedDecisionId = matchDecisionRecord(hit, decisions);
    if (!matchedDecisionId) {
      tags.push('unrecorded-decision');
    }
  }

  const priority = tags.includes('illegal-deferral')
    ? 0
    : tags.includes('expired-load-trigger')
      ? 1
      : 2;

  return {
    file: hit.file,
    line: hit.line,
    marker: hit.marker,
    text: hit.body,
    hazard: truncateUtf8(segments.hazard, 140),
    ...(segments.reason ? { reason: truncateUtf8(segments.reason, 120) } : {}),
    ...(segments.trigger ? { trigger: truncateUtf8(segments.trigger, 120) } : {}),
    tags,
    ...(illegalReasons.length > 0 ? { illegalReasons } : {}),
    ...(expiry.expired ? { expiry } : {}),
    ...(matchedDecisionId ? { matchedDecisionId } : {}),
    _priority: priority,
  };
}

function scanDebt(repoRoot, opts = {}, deps = {}) {
  const env = deps.env || process.env;
  const spawnImpl = deps.spawnSync || spawnSync;
  const resolvedRoot = validateRepoRoot(repoRoot);

  // Fail closed if .neckbeard.json itself is a symlink.
  assertNotSymlinkIfExists(path.join(resolvedRoot, '.neckbeard.json'), '.neckbeard.json');
  const projectConfig = readProjectConfig(resolvedRoot, env);
  const { manifestPresent, decisions } = readAuditManifestDecisions(resolvedRoot);

  const markerList = opts.marker ? [opts.marker] : DEFAULT_MARKERS;
  const maxFileBytes = Number.isInteger(opts.maxFileBytes) && opts.maxFileBytes >= MIN_FILE_BYTES
    ? opts.maxFileBytes
    : MAX_FILE_BYTES;
  const maxTotalBytes = Number.isInteger(opts.maxTotalBytes) && opts.maxTotalBytes > 0
    ? opts.maxTotalBytes
    : MAX_TOTAL_SCAN_BYTES;

  const scan = listDebtCandidateFiles(resolvedRoot, opts, env, spawnImpl);
  const classified = [];
  let filesScanned = 0;
  let skippedFiles = 0;
  let scannedBytes = 0;
  let byteCapHit = false;
  const deadline = Date.now() + (Number.isFinite(opts.timeoutMs) && opts.timeoutMs > 0 ? opts.timeoutMs : DEFAULT_DEBT_TIMEOUT_MS);

  for (const relFile of scan.files) {
    if (scannedBytes >= maxTotalBytes || classified.length >= MAX_DEBT_MARKERS || Date.now() > deadline) {
      byteCapHit = true;
      break;
    }
    const fullPath = resolveContainedRepoPath(resolvedRoot, relFile);
    if (!fullPath) {
      skippedFiles += 1;
      continue;
    }
    let text;
    try {
      text = readRegularFileBounded(fullPath, maxFileBytes, relFile, resolvedRoot);
    } catch {
      skippedFiles += 1;
      continue;
    }
    if (text.includes('\0')) {
      skippedFiles += 1;
      continue;
    }
    filesScanned += 1;
    scannedBytes += Buffer.byteLength(text, 'utf8');

    const hits = extractDebtMarkers(relFile, text, markerList);
    for (const hit of hits) {
      classified.push(
        classifyDebtMarker(hit, {
          projectConfig,
          manifestPresent,
          decisions,
        })
      );
    }
  }

  classified.sort((a, b) => (
    a._priority - b._priority ||
    (a.file < b.file ? -1 : a.file > b.file ? 1 : 0) ||
    a.line - b.line
  ));

  const markers = classified.map(({ _priority, ...rest }) => rest);
  const counts = {
    total: markers.length,
    illegalDeferral: 0,
    expiredLoadTrigger: 0,
    noTrigger: 0,
    noReason: 0,
    unrecordedDecision: 0,
  };
  let mustFixCount = 0;
  for (const m of markers) {
    const isIllegal = m.tags.includes('illegal-deferral');
    const isExpired = m.tags.includes('expired-load-trigger');
    if (isIllegal) counts.illegalDeferral += 1;
    if (isExpired) counts.expiredLoadTrigger += 1;
    if (isIllegal || isExpired) mustFixCount += 1;
    if (m.tags.includes('no-trigger')) counts.noTrigger += 1;
    if (m.tags.includes('no-reason')) counts.noReason += 1;
    if (m.tags.includes('unrecorded-decision')) counts.unrecordedDecision += 1;
  }

  const failed = Boolean(opts.failOnIllegal && mustFixCount > 0);

  return {
    exitCode: failed ? 1 : 0,
    payload: {
      status: failed ? 'fail' : 'ok',
      mode: 'debt',
      markersSearched: markerList,
      loadConfigured: Boolean(
        projectConfig && (
          projectConfig.load ||
          (isPlainObject(projectConfig.boundaryLoad) && Object.keys(projectConfig.boundaryLoad).length > 0)
        )
      ),
      manifestPresent,
      summary: {
        ...counts,
        mustFix: mustFixCount,
        filesScanned,
        skippedFiles,
        totalMatchingFiles: scan.totalMatchingFiles,
        ...(scan.truncated || byteCapHit ? { scanTruncated: true } : {}),
      },
      markers,
    },
  };
}

function emptyBoundaries() {
  return {
    external: { ingress: [], egress: [], supply: [] },
    internal: { auth: [], data: [], exec: [], ai: [] },
  };
}

function computeBoundaryDiff(baseline = {}, current = {}) {
  const baseExt = isPlainObject(baseline && baseline.external) ? baseline.external : {};
  const baseInt = isPlainObject(baseline && baseline.internal) ? baseline.internal : {};
  const curExt = isPlainObject(current && current.external) ? current.external : {};
  const curInt = isPlainObject(current && current.internal) ? current.internal : {};

  const diff = {
    external: {},
    internal: {},
  };
  const added = [];
  const removed = [];
  const addedSet = new Set();
  const removedSet = new Set();
  let externalAddedCount = 0;
  let externalRemovedCount = 0;
  let internalAddedCount = 0;
  let internalRemovedCount = 0;

  const diffCategory = (baseList, curList, tier, cat) => {
    const bArr = Array.isArray(baseList) ? baseList.filter((x) => typeof x === 'string') : [];
    const cArr = Array.isArray(curList) ? curList.filter((x) => typeof x === 'string') : [];
    const bSet = new Set(bArr);
    const cSet = new Set(cArr);

    const catAdded = cArr.filter((item) => !bSet.has(item)).sort();
    const catRemoved = [...bSet].filter((item) => !cSet.has(item)).sort();
    diff[tier][cat] = { added: catAdded, removed: catRemoved };

    for (const item of catAdded) {
      if (!addedSet.has(item)) {
        addedSet.add(item);
        added.push(item);
      }
    }
    for (const item of catRemoved) {
      if (!removedSet.has(item)) {
        removedSet.add(item);
        removed.push(item);
      }
    }
    if (tier === 'external') {
      externalAddedCount += catAdded.length;
      externalRemovedCount += catRemoved.length;
    } else {
      internalAddedCount += catAdded.length;
      internalRemovedCount += catRemoved.length;
    }
  };

  for (const cat of EXTERNAL_CATEGORIES) {
    diffCategory(baseExt[cat], curExt[cat], 'external', cat);
  }
  for (const cat of INTERNAL_CATEGORIES) {
    diffCategory(baseInt[cat], curInt[cat], 'internal', cat);
  }

  added.sort();
  removed.sort();

  return {
    diff,
    added,
    removed,
    summary: {
      addedCount: added.length,
      removedCount: removed.length,
      externalAddedCount,
      externalRemovedCount,
      internalAddedCount,
      internalRemovedCount,
      expanded: added.length > 0,
    },
  };
}

function getGitChangedFiles(repoRoot, opts = {}, env = process.env, spawnImpl = spawnSync) {
  const wtCheck = runGitSafe(repoRoot, ['rev-parse', '--is-inside-work-tree'], env, spawnImpl);
  if (!wtCheck.ok || wtCheck.stdout.trim() !== 'true') {
    throw new Error(`Cannot verify --out-of-scope: "${repoRoot}" is not a git work tree (${wtCheck.error || 'not a git repo'})`);
  }

  const changed = new Set();
  const collectNul = (stdout) => {
    for (const entry of String(stdout || '').split('\0')) {
      if (!entry) continue;
      const clean = entry.replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
      if (clean) changed.add(clean);
    }
  };

  if (opts.baseRef) {
    const ref = String(opts.baseRef);
    if (ref.startsWith('-') || !SAFE_GIT_REF_RE.test(ref)) {
      throw new Error(`Invalid --base ref "${ref}": must match ${SAFE_GIT_REF_RE.source} and not start with "-"`);
    }
    // Use --no-renames so git mv surfaces BOTH old and new paths (prevents out-of-scope rename bypass).
    const res = runGitSafe(repoRoot, ['diff', '--no-renames', '--name-only', '-z', ref, '--'], env, spawnImpl);
    if (!res.ok) {
      throw new Error(`git diff failed for --base "${ref}": ${res.error}`);
    }
    collectNul(res.stdout);
  } else {
    const headCheck = runGitSafe(repoRoot, ['rev-parse', '--verify', 'HEAD'], env, spawnImpl);
    if (headCheck.ok) {
      const res = runGitSafe(repoRoot, ['diff', '--no-renames', '--name-only', '-z', 'HEAD', '--'], env, spawnImpl);
      if (!res.ok) {
        throw new Error(`git diff failed: ${res.error}`);
      }
      collectNul(res.stdout);
    } else {
      const unstaged = runGitSafe(repoRoot, ['diff', '--no-renames', '--name-only', '-z', '--'], env, spawnImpl);
      if (!unstaged.ok) {
        throw new Error(`git diff failed: ${unstaged.error}`);
      }
      collectNul(unstaged.stdout);
      const staged = runGitSafe(repoRoot, ['diff', '--no-renames', '--name-only', '--cached', '-z', '--'], env, spawnImpl);
      if (!staged.ok) {
        throw new Error(`git diff --cached failed: ${staged.error}`);
      }
      collectNul(staged.stdout);
    }
  }

  // Also check newly created non-ignored untracked files so out-of-scope file creation is caught.
  const untracked = runGitSafe(repoRoot, ['ls-files', '--others', '--exclude-standard', '-z'], env, spawnImpl);
  if (untracked.ok) {
    collectNul(untracked.stdout);
  }

  return [...changed].sort();
}

function runBoundaryDiff(repoRoot, opts = {}, deps = {}) {
  const env = deps.env || process.env;
  const spawnImpl = deps.spawnSync || spawnSync;
  const resolvedRoot = validateRepoRoot(repoRoot);

  if (opts.failOnOutOfScope && !opts.outOfScope) {
    throw new Error('--fail-on-out-of-scope requires --out-of-scope <csv>');
  }

  // Fail closed if .neckbeard.json is a symlink.
  assertNotSymlinkIfExists(path.join(resolvedRoot, '.neckbeard.json'), '.neckbeard.json');

  const cfg = readProjectConfig(resolvedRoot, env);
  const baselinePresent = Boolean(cfg && isPlainObject(cfg.boundaries));
  const baseline = baselinePresent ? cfg.boundaries : emptyBoundaries();

  const scanOpts = {
    env,
    ...(opts.maxFiles ? { maxFiles: opts.maxFiles } : {}),
    ...(opts.uncapped ? { uncapped: true } : {}),
  };
  const current = buildBoundaryMap(resolvedRoot, 16, scanOpts);
  const result = computeBoundaryDiff(baseline, current);

  let outOfScope = null;
  if (opts.outOfScope !== null && opts.outOfScope !== undefined) {
    const patterns = parseOutOfScopeCsv(opts.outOfScope);
    const changedFiles = getGitChangedFiles(resolvedRoot, { baseRef: opts.baseRef }, env, spawnImpl);
    outOfScope = matchOutOfScope(changedFiles, patterns);
  }

  const expansionFailed = Boolean(opts.failOnExpansion && result.summary.expanded);
  const outOfScopeFailed = Boolean(opts.failOnOutOfScope && outOfScope && outOfScope.violated);
  const failed = expansionFailed || outOfScopeFailed;

  const payload = {
    status: failed ? 'fail' : 'ok',
    mode: 'boundary-diff',
    baselinePresent,
    summary: {
      ...result.summary,
      ...(outOfScope ? {
        changedFilesCount: outOfScope.changedFilesCount,
        outOfScopeViolationCount: outOfScope.violations.length,
        outOfScopeViolated: outOfScope.violated,
      } : {}),
      ...(current.truncated ? { scanTruncated: true } : {}),
    },
    added: result.added,
    removed: result.removed,
    diff: result.diff,
    ...(outOfScope ? { outOfScope } : {}),
  };

  return {
    exitCode: failed ? 1 : 0,
    payload,
  };
}

function capCompactJson(payload, maxBytes = MAX_STDOUT_BYTES) {
  const limit = Number.isInteger(maxBytes) && maxBytes >= 2 ? maxBytes : MAX_STDOUT_BYTES;
  const safePayload = isPlainObject(payload) ? payload : { value: payload };
  const full = JSON.stringify(safePayload);
  const originalBytes = Buffer.byteLength(full, 'utf8');
  if (originalBytes <= limit) return full;

  const base = {};
  const scalarKeys = ['status', 'mode', 'loadConfigured', 'manifestPresent', 'baselinePresent', 'fullReport'];
  for (const k of scalarKeys) {
    if (safePayload[k] !== undefined) {
      base[k] = typeof safePayload[k] === 'string' && k === 'fullReport'
        ? truncateUtf8(safePayload[k], 256)
        : safePayload[k];
    }
  }
  if (Array.isArray(safePayload.markersSearched)) {
    base.markersSearched = safePayload.markersSearched.slice(0, 8);
  }
  if (isPlainObject(safePayload.summary)) {
    base.summary = { ...safePayload.summary };
  }
  if (typeof safePayload.error === 'string') {
    base.error = truncateUtf8(safePayload.error, 512);
  }
  base.truncated = true;
  base.originalBytes = originalBytes;

  // For debt mode, pack as many highest-priority markers as fit within budget.
  if (Array.isArray(safePayload.markers)) {
    const allMarkers = safePayload.markers;
    let lo = 0;
    let hi = Math.min(allMarkers.length, Math.max(1, Math.floor(limit / 16)));
    let best = null;
    while (lo <= hi) {
      const mid = Math.floor((lo + hi) / 2);
      const attempt = {
        ...base,
        markersShown: mid,
        markersTotal: allMarkers.length,
        markers: allMarkers.slice(0, mid),
      };
      const serialized = JSON.stringify(attempt);
      if (Buffer.byteLength(serialized, 'utf8') <= limit) {
        best = serialized;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    if (best !== null) return best;
  }

  // For boundary-diff mode, pack added/removed and outOfScope violations within budget.
  if (Array.isArray(safePayload.added) || Array.isArray(safePayload.removed)) {
    const addedAll = Array.isArray(safePayload.added) ? safePayload.added : [];
    const removedAll = Array.isArray(safePayload.removed) ? safePayload.removed : [];
    const oos = isPlainObject(safePayload.outOfScope) ? safePayload.outOfScope : null;
    const violationsAll = oos && Array.isArray(oos.violations) ? oos.violations : [];

    const maxItems = Math.max(addedAll.length, removedAll.length, violationsAll.length);
    let lo = 0;
    let hi = Math.min(maxItems, Math.max(1, Math.floor(limit / 16)));
    let best = null;
    while (lo <= hi) {
      const mid = Math.floor((lo + hi) / 2);
      const attempt = {
        ...base,
        added: addedAll.slice(0, mid),
        removed: removedAll.slice(0, mid),
        ...(oos ? {
          outOfScope: {
            patternsCount: Array.isArray(oos.patterns) ? oos.patterns.length : 0,
            changedFilesCount: oos.changedFilesCount,
            violated: Boolean(oos.violated),
            violationsShown: Math.min(mid, violationsAll.length),
            violationsTotal: violationsAll.length,
            violations: violationsAll.slice(0, mid),
          },
        } : {}),
      };
      const serialized = JSON.stringify(attempt);
      if (Buffer.byteLength(serialized, 'utf8') <= limit) {
        best = serialized;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    if (best !== null) return best;
  }

  // Progressive fallback if still over limit.
  let candidate = JSON.stringify(base);
  if (Buffer.byteLength(candidate, 'utf8') <= limit) return candidate;

  for (const dropKey of ['markersSearched', 'fullReport', 'summary']) {
    if (Object.prototype.hasOwnProperty.call(base, dropKey)) {
      delete base[dropKey];
      candidate = JSON.stringify(base);
      if (Buffer.byteLength(candidate, 'utf8') <= limit) return candidate;
    }
  }

  const minimal = {
    status: typeof safePayload.status === 'string' ? truncateUtf8(safePayload.status, 32) : 'truncated',
    ...(typeof safePayload.mode === 'string' ? { mode: truncateUtf8(safePayload.mode, 32) } : {}),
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

function formatHelp() {
  return [
    'Usage: node engine/risk-diff.js <--debt [repo-root] | --boundary-diff [repo-root]> [options]',
    '',
    'Deterministic risk-debt scanner and trust-boundary diff engine (stdout <= 8 KiB JSON).',
    'Writes full overflow payloads to .local/neckbeard-risk-diff/ or explicit --out.',
    '',
    'Modes (choose one):',
    '  --debt [repo-root]          Scan source files for risk:/shortcut:/ponytail: deferrals',
    '  --boundary-diff [repo-root] Compare live buildBoundaryMap() against .neckbeard.json',
    '',
    'Debt mode options:',
    '  --marker <name>             Custom comment marker to scan (^[A-Za-z][A-Za-z0-9_-]{0,31}$)',
    '  --fail-on-illegal           Exit 1 if illegal-deferral or expired-load-trigger > 0',
    '',
    'Boundary-diff mode options:',
    '  --out-of-scope <csv>        Check git diff against INV-LLM-06 filesOutOfScope paths/globs',
    '  --base <git-ref>            Optional git ref to diff against (default: HEAD + untracked)',
    '  --fail-on-expansion         Exit 1 if any +added boundary sinks exist vs .neckbeard.json',
    '  --fail-on-out-of-scope      Exit 1 if any changed file matches --out-of-scope',
    '',
    'Shared options:',
    '  --repo, --cwd <path>        Repository root (default: cwd)',
    '  --out <path>                Write full JSON payload to path (symlink-rejected)',
    `  --max-files <int>           Bounded file scan cap (default: ${MAX_SCAN_FILES})`,
    `  --max-bytes <int>           Max bytes per scanned file (default: ${MAX_FILE_BYTES})`,
    '  --uncapped                  Scan beyond default file cap (or NECKBEARD_UNCAPPED=1)',
    '  --json                      Emit compact JSON output (default)',
    '  -h, --help                  Show this help message',
    '',
    'Exit codes: 0 = pass/ok, 1 = gate failure or validation/security error',
  ].join('\n');
}

function runRiskDiff(argv, deps = {}) {
  const env = deps.env || process.env;
  const cwd = deps.cwd || process.cwd();
  const spawnImpl = deps.spawnSync || spawnSync;
  const nowDate = deps.now ? new Date(deps.now) : new Date();
  const stdoutLimit = Number.isInteger(deps.maxStdoutBytes) && deps.maxStdoutBytes >= 64
    ? deps.maxStdoutBytes
    : MAX_STDOUT_BYTES - 1;

  const opts = parseCliArgs(argv);
  if (opts.help) {
    return { exitCode: 0, text: formatHelp() + '\n' };
  }
  if (!opts.mode) {
    throw new Error('Missing mode flag: specify either --debt [repo-root] or --boundary-diff [repo-root]');
  }

  const resolvedRepoRoot = validateRepoRoot(opts.repo || cwd);
  // Always validate explicit --out and default .local/neckbeard-risk-diff/ path upfront (fail-closed on symlinks).
  const artifact = validateOutPath(resolvedRepoRoot, opts.mode, opts.out, nowDate, env);

  const runResult = opts.mode === 'debt'
    ? scanDebt(resolvedRepoRoot, opts, { env, spawnSync: spawnImpl })
    : runBoundaryDiff(resolvedRepoRoot, opts, { env, spawnSync: spawnImpl });

  const fullPayload = runResult.payload;
  const fullJson = JSON.stringify(fullPayload);
  const needsOverflowFile = Buffer.byteLength(fullJson, 'utf8') > stdoutLimit;

  let writtenArtifactPath = null;
  if (artifact.explicit || needsOverflowFile) {
    writeAtomicNoFollow(
      artifact.resolved,
      JSON.stringify(fullPayload, null, 2) + '\n',
      'risk-diff report',
      0o600,
      artifact.insideRepo ? resolvedRepoRoot : null
    );
    fullPayload.fullReport = artifact.display;
    writtenArtifactPath = artifact.resolved;
  }

  if (
    opts.mode === 'boundary-diff' &&
    Array.isArray(fullPayload.added) &&
    fullPayload.added.length > 0 &&
    env.CREW_WINS_DISABLE !== '1' &&
    (deps.emitWins === true || deps.cli === true || Boolean(env.CREW_CONFIG_DIR))
  ) {
    try {
      emitBoundaryDriftWin({
        added: fullPayload.added,
        cwd: resolvedRepoRoot,
        env,
        artifactPath: writtenArtifactPath,
        diffPayload: fullPayload,
      });
    } catch { /* best-effort; fail-closed symlink rejection prevents unsafe writes */ }
  }

  return {
    exitCode: runResult.exitCode,
    payload: fullPayload,
  };
}

function main(argv = process.argv.slice(2)) {
  try {
    const result = runRiskDiff(argv, { cli: true });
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
  MAX_SCAN_FILES,
  MAX_FILE_BYTES,
  MAX_TOTAL_SCAN_BYTES,
  SCRUBBED_ENV_KEYS,
  DEFAULT_MARKERS,
  scrubChildEnv,
  normalizeDigitCommas,
  parseExtendedLoadMetrics,
  parseOutOfScopeCsv,
  matchOutOfScope,
  parseCliArgs,
  validateRepoRoot,
  validateOutPath,
  extractLineCommentText,
  extractDebtMarkers,
  classifyDebtMarker,
  readAuditManifestDecisions,
  matchDecisionRecord,
  scanDebt,
  computeBoundaryDiff,
  getGitChangedFiles,
  runBoundaryDiff,
  capCompactJson,
  formatHelp,
  runRiskDiff,
};

if (require.main === module) {
  main();
}
