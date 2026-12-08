#!/usr/bin/env node
'use strict';
// Deterministic structural Safe / Fast@Load gate & repo-wide variant scanner (`engine/gate-scan.js`).
// Zero third-party dependencies, zero outbound network I/O, never auto-installs tools.
// Reuses `engine/foundry-bridge.js` (ast-grep / shellcheck delegation) and `lib/fs-safe.js`
// (fail-closed symlink rejection, bounded O_NOFOLLOW reads, atomic no-follow writes).
//
// Modes:
// - Default gate scan: high-signal structural Safe & Fast@Load checks:
//     * Safe: dynamic .innerHTML/.outerHTML sinks, shell: true spawns, disabled TLS verification
//       (rejectUnauthorized: false / verify=False / InsecureSkipVerify: true / danger_accept_invalid_certs),
//       raw SQL template/string interpolation, shell-script quoting/injection flaws.
//     * Fast@Load: unbounded SELECT without LIMIT, await inside synchronous loops (N+1 candidates).
// - Variant search (`--variant <pattern> [--lang <js|ts|py|rs|go|sh>]`):
//     * Deterministic repo-wide variant search powering `/neckbeard-review` step 7 and `/neckbeard-audit` step 3.
// - Delegation & fallback:
//     * Delegates structural AST queries to `ast-grep` (`sg`) and shell checks to `shellcheck` via
//       `engine/foundry-bridge.js` when installed; falls back cleanly to a bounded pure-Node static
//       scan (`MAX_FILES`, `assertNoAncestorSymlinks`, binary/vendored skip) when binaries are absent.
// - Output cap:
//     * Compact JSON stdout strictly capped at <= 8192 UTF-8 bytes; full hit list written atomically
//       to `.local/neckbeard-gate-scan/` (on overflow) or explicit `--out <path>`.

const fs = require('fs');
const os = require('os');
const path = require('path');
const {
  assertNonEmptyPath,
  assertNotSymlinkIfExists,
  assertNoAncestorSymlinks,
  dirInodeKey,
  isPlainObject,
  readRegularFileBounded,
  trimTrailingChars,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');
const {
  MAX_STDOUT_BYTES,
  isEnclaveEnabled,
  validateRepoRoot,
  executeTool,
} = require('./foundry-bridge');
const { emitGateScanWins } = require('../hooks/wins');
const {
  MAX_FILES,
  findSensitiveMatch,
  sanitizeLoad,
} = require('../hooks/surface');

const DEFAULT_MAX_FILES = MAX_FILES;
const MAX_FILE_BYTES = 512 * 1024; // 512 KiB per source file
const MAX_TOTAL_BYTES = 32 * 1024 * 1024; // 32 MiB total scanned content
const MAX_WALK_DEPTH = 32;
const MINIFIED_OR_LOCK_FILE_RE = /\.(?:min|bundle|chunk)\.[a-z]+$|^(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|poetry\.lock|Gemfile\.lock|composer\.lock|go\.sum|uv\.lock)$/i;
const MAX_FINDINGS = 5000;
const MAX_VARIANT_PATTERN_LEN = 512;
const MAX_SNIPPET_CHARS = 180;
const MAX_SQL_CHECK_CHARS = 1024;
const BINARY_PEEK_BYTES = 512;
const SHEBANG_PEEK_BYTES = 160;
const SHELLCHECK_BATCH_SIZE = 48;
const DEFAULT_TOOL_TIMEOUT_MS = 30 * 1000;
const MIN_TOOL_TIMEOUT_MS = 1000;
const MAX_TOOL_TIMEOUT_MS = 300 * 1000;

const SUPPORTED_LANGS = Object.freeze(['js', 'ts', 'py', 'rs', 'go', 'sh']);
const LANG_ALIASES = Object.freeze({
  js: 'js',
  javascript: 'js',
  jsx: 'js',
  mjs: 'js',
  cjs: 'js',
  ts: 'ts',
  typescript: 'ts',
  tsx: 'ts',
  mts: 'ts',
  cts: 'ts',
  py: 'py',
  python: 'py',
  rs: 'rs',
  rust: 'rs',
  go: 'go',
  golang: 'go',
  sh: 'sh',
  shell: 'sh',
  bash: 'sh',
  zsh: 'sh',
  ksh: 'sh',
  posix: 'sh',
});

const AST_GREP_LANG_MAP = Object.freeze({
  js: 'javascript',
  ts: 'typescript',
  py: 'python',
  rs: 'rust',
  go: 'go',
});

const EXT_TO_LANG = Object.freeze({
  '.js': 'js',
  '.jsx': 'js',
  '.mjs': 'js',
  '.cjs': 'js',
  '.ts': 'ts',
  '.tsx': 'ts',
  '.mts': 'ts',
  '.cts': 'ts',
  '.py': 'py',
  '.pyi': 'py',
  '.rs': 'rs',
  '.go': 'go',
  '.sh': 'sh',
  '.bash': 'sh',
  '.zsh': 'sh',
  '.ksh': 'sh',
  '.sql': 'sql',
});

const SKIPPED_DIRS = new Set([
  '.git',
  '.hg',
  '.svn',
  'node_modules',
  'vendor',
  'third_party',
  'third-party',
  '3rdparty',
  'extern',
  'external',
  'bower_components',
  'jspm_packages',
  'Pods',
  'Carthage',
  '.yarn',
  '.pnp',
  'dist',
  'build',
  'target',
  'out',
  '.next',
  '.nuxt',
  '.turbo',
  '.cache',
  'coverage',
  '__pycache__',
  '.venv',
  'venv',
  '.local',
  '.ai-audit',
  '.crew',
  '.propellerhead-graph',
  'rustygraphify-out',
]);

const BINARY_EXTS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.icns', '.bmp', '.tiff', '.tif',
  '.psd', '.heic', '.avif', '.raw', '.cur', '.dds', '.tga', '.exr',
  '.mp3', '.wav', '.ogg', '.flac', '.aac', '.m4a', '.mp4', '.mov', '.avi', '.mkv', '.webm', '.wmv', '.m4v',
  '.woff', '.woff2', '.ttf', '.otf', '.eot',
  '.zip', '.tar', '.gz', '.tgz', '.bz2', '.xz', '.7z', '.rar', '.zst', '.dmg', '.pkg',
  '.exe', '.dll', '.so', '.dylib', '.a', '.o', '.obj', '.class', '.jar', '.war', '.ear',
  '.pyc', '.pyo', '.wasm', '.node', '.apk', '.ipa', '.deb', '.rpm', '.msi', '.bin', '.dat',
  '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
  '.sqlite', '.sqlite3', '.db', '.ldb', '.parquet', '.feather', '.arrow',
  '.h5', '.hdf5', '.pkl', '.pickle', '.pt', '.pth', '.onnx', '.safetensors', '.gguf', '.ckpt', '.pb', '.nib', '.car',
]);

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const CONTROL_OR_BIDI_RE = /[\x00-\x1f\x7f\u00AD\u034F\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/;
const UNSAFE_SCOPE_CHAR_RE = /[<>$`]/;
const ANSI_ESCAPE_RE = /\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])/g;
const BIDI_CONTROL_RE = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/g;
const SHELL_SHEBANG_RE = /^#!\s*(?:\/usr\/bin\/env\s+(?:-S\s+)?(?:ba|da|z|k|a)?sh\b|\/(?:usr\/)?(?:local\/)?bin\/(?:ba|da|z|k|a)?sh\b)/;

// ShellCheck codes that correspond directly to quoting/injection/command-execution risks
const SHELLCHECK_HIGH_SIGNAL_CODES = new Set([
  2006, // legacy backticks
  2029, // unexpanded client-side ssh variable
  2046, // quote command substitution to prevent word splitting
  2059, // variables in printf format string
  2068, // double quote array expansions
  2086, // double quote to prevent globbing and word splitting
  2091, // remove surrounding $() to avoid executing output
  2092, // remove backticks to avoid executing output
  2114, // warning: deletes a system directory
  2115, // use "${var:?}" to ensure non-empty rm target
  2145, // argument mixes string and array
  2155, // declare and assign separately
  2162, // read without -r mangles backslashes
  2164, // use cd ... || exit
]);

const GATE_RULES = Object.freeze([
  Object.freeze({
    id: 'safe-dom-html-sink',
    gate: 'Safe',
    severity: 'must-fix',
    cwe: 'CWE-79',
    title: 'Dynamic .innerHTML / .outerHTML assignment sink',
    langs: Object.freeze(['js', 'ts']),
    remediation: 'Use textContent, DOM element creation, or a vetted sanitizer instead of .innerHTML/.outerHTML.',
    astGrepPatterns: Object.freeze([
      Object.freeze({ lang: 'js', pattern: '$EL.innerHTML = $VAL' }),
      Object.freeze({ lang: 'js', pattern: '$EL.innerHTML += $VAL' }),
      Object.freeze({ lang: 'js', pattern: '$EL.outerHTML = $VAL' }),
      Object.freeze({ lang: 'js', pattern: '$EL.outerHTML += $VAL' }),
      Object.freeze({ lang: 'ts', pattern: '$EL.innerHTML = $VAL' }),
      Object.freeze({ lang: 'ts', pattern: '$EL.innerHTML += $VAL' }),
      Object.freeze({ lang: 'ts', pattern: '$EL.outerHTML = $VAL' }),
      Object.freeze({ lang: 'ts', pattern: '$EL.outerHTML += $VAL' }),
    ]),
  }),
  Object.freeze({
    id: 'safe-shell-spawn',
    gate: 'Safe',
    severity: 'must-fix',
    cwe: 'CWE-78',
    title: 'Process execution with shell enabled (shell: true / shell=True / os.system)',
    langs: Object.freeze(['js', 'ts', 'py']),
    remediation: 'Pass explicit argv arrays with shell: false / shell=False instead of invoking a shell.',
    astGrepPatterns: Object.freeze([
      Object.freeze({ lang: 'js', pattern: '{ $$$, shell: true, $$$ }' }),
      Object.freeze({ lang: 'ts', pattern: '{ $$$, shell: true, $$$ }' }),
      Object.freeze({ lang: 'py', pattern: '$FN($$$, shell=True, $$$)' }),
      Object.freeze({ lang: 'py', pattern: 'os.system($CMD)' }),
    ]),
  }),
  Object.freeze({
    id: 'safe-tls-disabled',
    gate: 'Safe',
    severity: 'must-fix',
    cwe: 'CWE-295',
    title: 'TLS certificate verification disabled',
    langs: Object.freeze(['js', 'ts', 'py', 'go', 'rs']),
    remediation: 'Keep TLS certificate verification enabled and configure trusted CA roots explicitly.',
    // Pure-Node supplements ast-grep for env-based (`NODE_TLS_REJECT_UNAUTHORIZED = "0"`) and stdlib (`ssl._create_unverified_context`) sinks.
    astGrepPartialCoverage: true,
    astGrepPatterns: Object.freeze([
      Object.freeze({ lang: 'js', pattern: '{ $$$, rejectUnauthorized: false, $$$ }' }),
      Object.freeze({ lang: 'ts', pattern: '{ $$$, rejectUnauthorized: false, $$$ }' }),
      Object.freeze({ lang: 'py', pattern: '$FN($$$, verify=False, $$$)' }),
      Object.freeze({ lang: 'go', pattern: 'InsecureSkipVerify: true' }),
      Object.freeze({ lang: 'rs', pattern: '$X.danger_accept_invalid_certs(true)' }),
    ]),
  }),
  Object.freeze({
    id: 'safe-sql-interpolation',
    gate: 'Safe',
    severity: 'must-fix',
    cwe: 'CWE-89',
    title: 'Raw SQL string interpolation or concatenation',
    langs: Object.freeze(['js', 'ts', 'py', 'go', 'rs']),
    remediation: 'Use parameterized SQL queries with bound placeholders instead of string interpolation.',
    astGrepPatterns: Object.freeze([]),
  }),
  Object.freeze({
    id: 'safe-shell-injection',
    gate: 'Safe',
    severity: 'must-fix',
    cwe: 'CWE-78',
    title: 'Shell script quoting or command-injection flaw',
    langs: Object.freeze(['sh']),
    remediation: 'Quote variable/command expansions ("$var") and avoid eval or piping remote downloads into a shell.',
    astGrepPatterns: Object.freeze([]),
  }),
  Object.freeze({
    id: 'fast-unbounded-sql',
    gate: 'Fast@Load',
    severity: 'should-fix',
    cwe: 'CWE-770',
    title: 'Unbounded SQL SELECT without LIMIT / FETCH / TOP',
    langs: Object.freeze(['js', 'ts', 'py', 'go', 'rs', 'sql']),
    remediation: 'Add an explicit LIMIT / FETCH FIRST bound (or pagination cursor) sized for the named load.',
    astGrepPatterns: Object.freeze([]),
  }),
  Object.freeze({
    id: 'fast-await-in-loop',
    gate: 'Fast@Load',
    severity: 'should-fix',
    cwe: 'CWE-1050',
    title: 'Sequential await inside synchronous loop (N+1 / latency multiplier candidate)',
    langs: Object.freeze(['js', 'ts', 'py', 'rs']),
    remediation: 'Batch queries/calls or use bounded concurrency outside the loop so work stays within the named load.',
    astGrepPatterns: Object.freeze([]),
  }),
]);

const RULE_BY_ID = new Map(GATE_RULES.map((r) => [r.id, r]));

// --- General Utilities ---

function cmpAscii(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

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

function sanitizeText(raw, maxChars = MAX_SNIPPET_CHARS) {
  const cleaned = String(raw || '')
    .replace(ANSI_ESCAPE_RE, '')
    .replace(BIDI_CONTROL_RE, '')
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, ' ')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\[((?:CREW|NECKBEARD)-[A-Z0-9_-]+)\]/gi, '($1)')
    .replace(/\s{2,}/g, ' ')
    .trim();
  if (!cleaned) return '';
  const clipped = cleaned.length > maxChars ? cleaned.slice(0, maxChars) : cleaned;
  if (findSensitiveMatch(clipped)) {
    const safe = sanitizeLoad(clipped);
    return safe.length > maxChars ? safe.slice(0, maxChars) : safe;
  }
  return clipped;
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
  const roots = new Set();
  const addRoot = (candidate) => {
    if (typeof candidate !== 'string' || !candidate.trim()) return;
    roots.add(path.resolve(candidate));
    try {
      roots.add(fs.realpathSync(candidate));
    } catch {
      // ignore non-existent temp root
    }
  };
  addRoot(os.tmpdir());
  if (env && typeof env === 'object' && env.CREW_TMP_DIR) {
    addRoot(env.CREW_TMP_DIR);
  }
  return [...roots];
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

function normalizeLang(rawLang) {
  if (rawLang === undefined || rawLang === null || rawLang === '') return null;
  if (typeof rawLang !== 'string' || CONTROL_CHAR_RE.test(rawLang)) {
    throw new Error(`Invalid --lang: expected one of ${SUPPORTED_LANGS.join(', ')}`);
  }
  const key = rawLang.trim().toLowerCase();
  const canonical = LANG_ALIASES[key];
  if (!canonical) {
    throw new Error(`Unsupported --lang "${rawLang}": expected one of ${SUPPORTED_LANGS.join(', ')}`);
  }
  return canonical;
}

function normalizeGateFilter(rawGate) {
  if (rawGate === undefined || rawGate === null || rawGate === '') return 'all';
  if (typeof rawGate !== 'string' || CONTROL_CHAR_RE.test(rawGate)) {
    throw new Error('Invalid --gate: expected safe, fast, or all');
  }
  const lowered = rawGate.trim().toLowerCase();
  if (lowered === 'all') return 'all';
  if (lowered === 'safe') return 'Safe';
  if (lowered === 'fast' || lowered === 'fast@load') return 'Fast@Load';
  throw new Error(`Unsupported --gate "${rawGate}": expected safe, fast, or all`);
}

// --- Path Containment & Symlink Validation (Fail-Closed) ---

function validateScopePath(repoRoot, rawScope) {
  const resolvedRoot = validateRepoRoot(repoRoot);
  const rootReal = fs.realpathSync(resolvedRoot);

  if (rawScope === undefined || rawScope === null || String(rawScope).trim() === '' || String(rawScope).trim() === '.') {
    return {
      repoRoot: resolvedRoot,
      rootReal,
      rel: '',
      resolved: resolvedRoot,
      isFile: false,
    };
  }

  const raw = String(rawScope).trim();
  if (CONTROL_OR_BIDI_RE.test(raw) || UNSAFE_SCOPE_CHAR_RE.test(raw)) {
    throw new Error('Invalid --scope path: contains disallowed control, bidi, or markup characters');
  }
  if (path.isAbsolute(raw) || raw.startsWith('/') || /^[A-Za-z]:/.test(raw) || raw.includes('\\')) {
    throw new Error(`Invalid --scope path "${raw}": must be a repo-relative POSIX path`);
  }

  const trimmedTrailing = trimTrailingChars(raw, '/');
  const parts = trimmedTrailing.split('/');
  if (parts.some((p) => !p || p === '.' || p === '..')) {
    throw new Error(`Invalid --scope path "${raw}": path traversal segments are forbidden`);
  }

  const cleanRel = parts.join('/');
  const resolved = path.resolve(resolvedRoot, cleanRel);
  if (resolved !== resolvedRoot && !isPathInsideBase(resolved, resolvedRoot)) {
    throw new Error(`Invalid --scope path "${raw}": escapes repository root`);
  }

  assertNoAncestorSymlinks(resolved, '--scope', resolvedRoot);
  const st = assertNotSymlinkIfExists(resolved, '--scope');
  if (!st) {
    throw new Error(`Invalid --scope path "${cleanRel}": does not exist inside repository`);
  }
  if (!st.isDirectory() && !st.isFile()) {
    throw new Error(`Invalid --scope path "${cleanRel}": must be a regular file or directory`);
  }

  const realTarget = fs.realpathSync(resolved);
  if (realTarget !== rootReal && !isPathInsideBase(realTarget, rootReal)) {
    throw new Error(`Refusing symlink escape at --scope: ${cleanRel}`);
  }

  return {
    repoRoot: resolvedRoot,
    rootReal,
    rel: cleanRel,
    resolved,
    isFile: st.isFile(),
  };
}

function validateOutPath(repoRoot, modeSlug, explicitOut, nowDate = new Date(), env = process.env) {
  const resolvedRoot = path.resolve(repoRoot);
  if (explicitOut !== undefined && explicitOut !== null && explicitOut !== '') {
    assertNonEmptyPath(explicitOut, '--out');
    if (CONTROL_OR_BIDI_RE.test(explicitOut)) {
      throw new Error('Invalid --out path: contains control or bidi characters');
    }
    const isAbs = path.isAbsolute(explicitOut) || /^[A-Za-z]:[\\/]/.test(explicitOut);
    const resolvedOut = isAbs
      ? path.resolve(explicitOut)
      : path.resolve(resolvedRoot, explicitOut);
    const rel = path.relative(resolvedRoot, resolvedOut);
    const insideRepo = Boolean(
      rel &&
      rel !== '.' &&
      rel !== '..' &&
      !rel.startsWith(`..${path.sep}`) &&
      !path.isAbsolute(rel)
    );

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
    return {
      resolved: resolvedOut,
      display,
      insideRepo,
      explicit: true,
    };
  }

  const ts = formatTimestamp(nowDate);
  const safeSlug = String(modeSlug || 'scan').replace(/[^a-z0-9_-]/gi, '') || 'scan';
  const dir = path.join(resolvedRoot, '.local', 'neckbeard-gate-scan');
  const fileName = `${safeSlug}-${ts}.json`;
  const resolvedArtifact = path.join(dir, fileName);
  assertNoAncestorSymlinks(resolvedArtifact, 'gate-scan artifact', resolvedRoot);
  const st = assertNotSymlinkIfExists(resolvedArtifact, 'gate-scan artifact');
  if (st && !st.isFile()) {
    throw new Error(`Refusing non-regular file at gate-scan artifact path: ${fileName}`);
  }
  return {
    resolved: resolvedArtifact,
    display: `.local/neckbeard-gate-scan/${fileName}`,
    insideRepo: true,
    explicit: false,
  };
}

// --- Safe Bounded Repo File Walker (O_NOFOLLOW, Symlink-Escape Fail-Closed) ---

function readPrefixNoFollow(filePath, maxBytes) {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0);
  let fd;
  try {
    fd = fs.openSync(filePath, flags);
  } catch (err) {
    if (err && err.code === 'ELOOP') {
      throw new Error(`Refusing symlink at ${filePath}`);
    }
    throw err;
  }
  try {
    const fst = fs.fstatSync(fd);
    if (!fst.isFile()) return null;
    const len = Math.min(fst.size, maxBytes);
    if (len <= 0) return Buffer.alloc(0);
    const buf = Buffer.alloc(len);
    const n = fs.readSync(fd, buf, 0, len, 0);
    return buf.subarray(0, n);
  } finally {
    fs.closeSync(fd);
  }
}

function detectFileLang(filePath, relPosix, size) {
  const ext = path.extname(relPosix).toLowerCase();
  if (BINARY_EXTS.has(ext)) {
    return { lang: null, isBinary: true };
  }
  if (Object.prototype.hasOwnProperty.call(EXT_TO_LANG, ext)) {
    if (size > 0) {
      const prefix = readPrefixNoFollow(filePath, BINARY_PEEK_BYTES);
      if (prefix && prefix.includes(0x00)) {
        return { lang: null, isBinary: true };
      }
    }
    return { lang: EXT_TO_LANG[ext], isBinary: false };
  }
  // Extensionless files: check for shell shebang via bounded O_NOFOLLOW peek.
  if (!ext && size > 0 && size <= MAX_FILE_BYTES) {
    const prefix = readPrefixNoFollow(filePath, SHEBANG_PEEK_BYTES);
    if (!prefix) return { lang: null, isBinary: true };
    if (prefix.includes(0x00)) return { lang: null, isBinary: true };
    const firstLine = prefix.toString('utf8').split(/\r?\n/, 1)[0];
    if (SHELL_SHEBANG_RE.test(firstLine)) {
      return { lang: 'sh', isBinary: false };
    }
  }
  return { lang: null, isBinary: false };
}

function handleWalkedSymlink(entryPath, relPosix, rootReal, stats) {
  let targetReal;
  try {
    targetReal = fs.realpathSync(entryPath);
  } catch {
    throw new Error(`Refusing symlink escape (dangling or unresolvable) at ${relPosix}`);
  }
  if (targetReal !== rootReal && !isPathInsideBase(targetReal, rootReal)) {
    throw new Error(`Refusing symlink escape outside repository root at ${relPosix}`);
  }
  // Internal symlink: never follow, skip safely.
  stats.skippedInternalSymlinks += 1;
}

function collectScanFiles(scopeInfo, options = {}) {
  const maxFiles = options.maxFiles || DEFAULT_MAX_FILES;
  const maxWalkedEntries = Math.max(maxFiles * 10, 100000);
  const maxDepth = Number.isInteger(options.maxDepth) && options.maxDepth >= 0 ? options.maxDepth : MAX_WALK_DEPTH;
  const deadline = Date.now() + (Number.isFinite(options.timeoutMs) && options.timeoutMs > 0 ? options.timeoutMs : DEFAULT_TOOL_TIMEOUT_MS);
  const langFilter = options.lang || null;
  const { repoRoot, rootReal, rel: scopeRel, resolved: scopeResolved, isFile: scopeIsFile } = scopeInfo;

  const files = [];
  const stats = {
    walkedEntries: 0,
    filesScanned: 0,
    bytesScanned: 0,
    skippedBinary: 0,
    skippedVendored: 0,
    skippedOversized: 0,
    skippedUnsupported: 0,
    skippedInternalSymlinks: 0,
    cappedByMaxFiles: false,
    cappedByMaxBytes: false,
    cappedByWalkEntries: false,
    cappedByDeadline: false,
  };

  const considerFile = (fullPath, relPosix, st) => {
    if (files.length >= maxFiles) {
      stats.cappedByMaxFiles = true;
      return false;
    }
    const baseName = path.posix.basename(relPosix);
    if (MINIFIED_OR_LOCK_FILE_RE.test(baseName)) {
      stats.skippedVendored += 1;
      return true;
    }
    if (st.size > MAX_FILE_BYTES) {
      stats.skippedOversized += 1;
      return true;
    }
    const { lang, isBinary } = detectFileLang(fullPath, relPosix, st.size);
    if (isBinary) {
      stats.skippedBinary += 1;
      return true;
    }
    if (!lang) {
      stats.skippedUnsupported += 1;
      return true;
    }
    if (langFilter && lang !== langFilter) {
      return true;
    }
    if (stats.bytesScanned + st.size > MAX_TOTAL_BYTES) {
      stats.cappedByMaxBytes = true;
      return false;
    }
    files.push({
      rel: relPosix,
      full: fullPath,
      lang,
      size: st.size,
    });
    stats.filesScanned += 1;
    stats.bytesScanned += st.size;
    return true;
  };

  if (scopeIsFile) {
    const st = fs.lstatSync(scopeResolved);
    considerFile(scopeResolved, scopeRel, st);
    return { files, stats };
  }

  const visitedDirs = new Set();
  try {
    const rootKey = dirInodeKey(fs.lstatSync(scopeResolved));
    if (rootKey) visitedDirs.add(rootKey);
  } catch { /* ignore */ }

  const queue = [{ dir: scopeResolved, rel: scopeRel, depth: 0 }];
  let qIdx = 0;
  while (qIdx < queue.length) {
    if (Date.now() > deadline) {
      stats.cappedByDeadline = true;
      return { files, stats };
    }
    const current = queue[qIdx];
    qIdx += 1;
    const names = fs.readdirSync(current.dir).sort(cmpAscii);
    for (const name of names) {
      if (stats.walkedEntries >= maxWalkedEntries) {
        stats.cappedByWalkEntries = true;
        return { files, stats };
      }
      stats.walkedEntries += 1;
      if (CONTROL_OR_BIDI_RE.test(name)) continue;
      const entryPath = path.join(current.dir, name);
      const entryRel = current.rel ? `${current.rel}/${name}` : name;

      let st;
      try {
        st = fs.lstatSync(entryPath);
      } catch {
        continue;
      }

      if (st.isSymbolicLink()) {
        // Never follow symlinks; fail closed on escapes outside repository root.
        if (SKIPPED_DIRS.has(name)) {
          stats.skippedVendored += 1;
          continue;
        }
        handleWalkedSymlink(entryPath, entryRel, rootReal, stats);
        continue;
      }

      if (st.isDirectory()) {
        if (SKIPPED_DIRS.has(name)) {
          stats.skippedVendored += 1;
          continue;
        }
        if (current.depth + 1 > maxDepth) {
          stats.skippedVendored += 1;
          continue;
        }
        const key = dirInodeKey(st);
        if (key && visitedDirs.has(key)) continue;
        if (key) visitedDirs.add(key);
        queue.push({ dir: entryPath, rel: entryRel, depth: current.depth + 1 });
        continue;
      }

      if (!st.isFile()) continue;

      const cont = considerFile(entryPath, entryRel, st);
      if (!cont) {
        return { files, stats };
      }
    }
  }

  return { files, stats };
}

// --- Linear-Time Lexical Stripper & String/Template Extractor (Zero ReDoS) ---

function stripCommentsAndExtractLiterals(source, lang) {
  const len = source.length;
  const codeChars = new Array(len);
  const literals = [];
  let line = 1;
  let noSlashBefore = -1;
  let noCloseBracketBefore = -1;

  const isPython = lang === 'py';
  const isSql = lang === 'sql';
  const isCStyle = lang === 'js' || lang === 'ts' || lang === 'go' || lang === 'rs';

  let i = 0;
  while (i < len) {
    const ch = source[i];
    const next = i + 1 < len ? source[i + 1] : '';

    // 1. Line comments
    if ((isCStyle && ch === '/' && next === '/') || (isSql && ch === '-' && next === '-') || (isPython && ch === '#')) {
      while (i < len && source[i] !== '\n') {
        codeChars[i] = ' ';
        i += 1;
      }
      continue;
    }

    // 2. Block comments (/* ... */)
    if ((isCStyle || isSql) && ch === '/' && next === '*') {
      codeChars[i] = ' ';
      codeChars[i + 1] = ' ';
      i += 2;
      while (i < len) {
        if (source[i] === '*' && i + 1 < len && source[i + 1] === '/') {
          codeChars[i] = ' ';
          codeChars[i + 1] = ' ';
          i += 2;
          break;
        }
        if (source[i] === '\n') {
          codeChars[i] = '\n';
          line += 1;
        } else {
          codeChars[i] = ' ';
        }
        i += 1;
      }
      continue;
    }

    // 3. Python triple-quoted strings (including f""" / r""")
    if (isPython && (ch === '"' || ch === "'") && source[i + 1] === ch && source[i + 2] === ch) {
      const prefixChar = i > 0 ? source[i - 1].toLowerCase() : '';
      const prefixChar2 = i > 1 ? source[i - 2].toLowerCase() : '';
      const isFString = prefixChar === 'f' || (prefixChar2 === 'f' && (prefixChar === 'r' || prefixChar === 'b'));
      const startLine = line;
      const startIdx = i;
      const quote = ch;
      codeChars[i] = quote;
      codeChars[i + 1] = ' ';
      codeChars[i + 2] = ' ';
      i += 3;
      const contentStart = i;
      while (i < len) {
        if (source[i] === '\\' && i + 1 < len) {
          codeChars[i] = ' ';
          codeChars[i + 1] = source[i + 1] === '\n' ? '\n' : ' ';
          if (source[i + 1] === '\n') line += 1;
          i += 2;
          continue;
        }
        if (source[i] === quote && source[i + 1] === quote && source[i + 2] === quote) {
          const text = source.slice(contentStart, i);
          codeChars[i] = ' ';
          codeChars[i + 1] = ' ';
          codeChars[i + 2] = quote;
          i += 3;
          literals.push({
            kind: isFString ? 'fstring' : 'triple',
            text,
            startIdx,
            endIdx: i,
            startLine,
            endLine: line,
            hasInterpolation: isFString && /\{[^{}]+\}/.test(text),
          });
          break;
        }
        if (source[i] === '\n') {
          codeChars[i] = '\n';
          line += 1;
        } else {
          codeChars[i] = ' ';
        }
        i += 1;
      }
      continue;
    }

    // 4. JS/TS template literals (`...${expr}...`)
    if ((lang === 'js' || lang === 'ts') && ch === '`') {
      const startLine = line;
      const startIdx = i;
      let hasInterpolation = false;
      codeChars[i] = '`';
      i += 1;
      const contentStart = i;
      while (i < len) {
        const c = source[i];
        if (c === '\\' && i + 1 < len) {
          codeChars[i] = ' ';
          codeChars[i + 1] = source[i + 1] === '\n' ? '\n' : ' ';
          if (source[i + 1] === '\n') line += 1;
          i += 2;
          continue;
        }
        if (c === '$' && i + 1 < len && source[i + 1] === '{') {
          hasInterpolation = true;
          // Preserve expression inside ${ ... } in codeChars so `await` / sinks inside expressions stay visible.
          codeChars[i] = ' ';
          codeChars[i + 1] = ' ';
          i += 2;
          let depth = 1;
          while (i < len && depth > 0) {
            const ec = source[i];
            if (ec === '\n') {
              codeChars[i] = '\n';
              line += 1;
              i += 1;
            } else if (ec === '{') {
              depth += 1;
              codeChars[i] = ec;
              i += 1;
            } else if (ec === '}') {
              depth -= 1;
              codeChars[i] = depth === 0 ? ' ' : ec;
              i += 1;
            } else if (ec === '"' || ec === "'") {
              // Skip inner quoted strings in ${...}
              const q = ec;
              codeChars[i] = q;
              i += 1;
              while (i < len) {
                if (source[i] === '\\' && i + 1 < len) {
                  codeChars[i] = ' ';
                  codeChars[i + 1] = source[i + 1] === '\n' ? '\n' : ' ';
                  if (source[i + 1] === '\n') line += 1;
                  i += 2;
                  continue;
                }
                if (source[i] === q) {
                  codeChars[i] = q;
                  i += 1;
                  break;
                }
                if (source[i] === '\n') {
                  codeChars[i] = '\n';
                  line += 1;
                } else {
                  codeChars[i] = ' ';
                }
                i += 1;
              }
            } else {
              codeChars[i] = ec;
              i += 1;
            }
          }
          continue;
        }
        if (c === '`') {
          const text = source.slice(contentStart, i);
          codeChars[i] = '`';
          i += 1;
          literals.push({
            kind: 'template',
            text,
            startIdx,
            endIdx: i,
            startLine,
            endLine: line,
            hasInterpolation,
          });
          break;
        }
        if (c === '\n') {
          codeChars[i] = '\n';
          line += 1;
        } else {
          codeChars[i] = ' ';
        }
        i += 1;
      }
      continue;
    }

    // 5. Go raw string literals (`...`)
    if (lang === 'go' && ch === '`') {
      const startLine = line;
      const startIdx = i;
      codeChars[i] = '`';
      i += 1;
      const contentStart = i;
      while (i < len) {
        if (source[i] === '`') {
          const text = source.slice(contentStart, i);
          codeChars[i] = '`';
          i += 1;
          literals.push({
            kind: 'raw',
            text,
            startIdx,
            endIdx: i,
            startLine,
            endLine: line,
            hasInterpolation: false,
          });
          break;
        }
        if (source[i] === '\n') {
          codeChars[i] = '\n';
          line += 1;
        } else {
          codeChars[i] = ' ';
        }
        i += 1;
      }
      continue;
    }

    // 6. Standard single/double quoted string literals
    // Note: in Rust, single quotes can be lifetimes ('a, 'static); only treat double quotes as strings in Rust.
    const isQuoteStart =
      ch === '"' ||
      (ch === "'" && lang !== 'rs');

    if (isQuoteStart) {
      const prefixChar = isPython && i > 0 ? source[i - 1].toLowerCase() : '';
      const prefixChar2 = isPython && i > 1 ? source[i - 2].toLowerCase() : '';
      const isFString = isPython && (prefixChar === 'f' || (prefixChar2 === 'f' && (prefixChar === 'r' || prefixChar === 'b')));
      const startLine = line;
      const startIdx = i;
      const quote = ch;
      codeChars[i] = quote;
      i += 1;
      const contentStart = i;
      while (i < len) {
        const c = source[i];
        if (c === '\\' && i + 1 < len) {
          codeChars[i] = ' ';
          codeChars[i + 1] = source[i + 1] === '\n' ? '\n' : ' ';
          if (source[i + 1] === '\n') line += 1;
          i += 2;
          continue;
        }
        if (c === quote) {
          const text = source.slice(contentStart, i);
          codeChars[i] = quote;
          i += 1;
          literals.push({
            kind: isFString ? 'fstring' : (quote === '"' ? 'double' : 'single'),
            text,
            startIdx,
            endIdx: i,
            startLine,
            endLine: line,
            hasInterpolation: isFString && /\{[^{}]+\}/.test(text),
          });
          break;
        }
        if (c === '\n') {
          // Unterminated single-line string; stop string scan to stay synchronized.
          codeChars[i] = '\n';
          line += 1;
          i += 1;
          break;
        }
        codeChars[i] = ' ';
        i += 1;
      }
      continue;
    }

    // 7. JS/TS regex literals (linear-time O(N) heuristic so `/shell: true/` isn't flagged as code)
    if ((lang === 'js' || lang === 'ts') && ch === '/' && next !== '/' && next !== '*' && i >= noSlashBefore) {
      let j = i - 1;
      while (j >= 0 && (source[j] === ' ' || source[j] === '\t')) j -= 1;
      const prev = j >= 0 ? source[j] : '';
      const canStartRegex =
        !prev ||
        '=(,[!:&|?{};\n'.includes(prev) ||
        /\b(?:return|throw|case|in|of|typeof|void|delete)$/.test(source.slice(Math.max(0, j - 8), j + 1));
      if (canStartRegex) {
        let k = i + 1;
        let inClass = false;
        let closed = false;
        let hitKnownUnclosedClass = false;
        while (k < len && source[k] !== '\n') {
          if (source[k] === '\\' && k + 1 < len) {
            k += 2;
            continue;
          }
          if (source[k] === '[') {
            if (k < noCloseBracketBefore) {
              hitKnownUnclosedClass = true;
              break;
            }
            inClass = true;
          } else if (source[k] === ']') {
            inClass = false;
          } else if (source[k] === '/' && !inClass) {
            closed = true;
            break;
          }
          k += 1;
        }
        if (closed) {
          codeChars[i] = '/';
          for (let p = i + 1; p < k; p += 1) codeChars[p] = ' ';
          codeChars[k] = '/';
          i = k + 1;
          while (i < len && /[a-z]/i.test(source[i])) {
            codeChars[i] = source[i];
            i += 1;
          }
          continue;
        }
        if (!hitKnownUnclosedClass) {
          if (inClass) {
            noCloseBracketBefore = k;
          } else {
            noSlashBefore = k;
          }
        }
      }
    }

    if (ch === '\n') line += 1;
    codeChars[i] = ch;
    i += 1;
  }

  return {
    codeOnly: codeChars.join(''),
    literals,
  };
}

// --- Pure-Node Structural Rule Evaluators ---

function makeFinding(ruleId, file, line, column, snippet, sourceEngine, extraMessage) {
  const rule = RULE_BY_ID.get(ruleId);
  return {
    ruleId,
    gate: rule ? rule.gate : 'Safe',
    severity: rule ? rule.severity : 'should-fix',
    cwe: rule ? rule.cwe : null,
    file,
    line: Math.max(1, Number(line) || 1),
    column: Math.max(1, Number(column) || 1),
    message: sanitizeText(extraMessage || (rule ? rule.title : ruleId), 200),
    snippet: sanitizeText(snippet, MAX_SNIPPET_CHARS),
    engine: sourceEngine,
  };
}

function looksLikeSqlStatement(rawText) {
  const text = String(rawText || '').slice(0, MAX_SQL_CHECK_CHARS);
  if (text.length < 10) return null;
  const upper = text.toUpperCase();
  if (/\bSELECT\b/.test(upper) && /\bFROM\b/.test(upper)) {
    const selIdx = upper.search(/\bSELECT\b/);
    const fromIdx = upper.search(/\bFROM\b/);
    if (selIdx >= 0 && fromIdx > selIdx && fromIdx - selIdx < 600) {
      return 'SELECT';
    }
  }
  if (/\bINSERT\s+INTO\s+[A-Z_`"\[\]]/.test(upper)) return 'INSERT';
  if (/\bUPDATE\s+[A-Z_`"\[\]][\w.`"\[\]]*\s+SET\b/.test(upper)) return 'UPDATE';
  if (/\bDELETE\s+FROM\s+[A-Z_`"\[\]]/.test(upper)) return 'DELETE';
  return null;
}

function isBoundedSelectSql(rawText) {
  const upper = String(rawText || '').slice(0, MAX_SQL_CHECK_CHARS).toUpperCase();
  if (/\bLIMIT\b/.test(upper)) return true;
  if (/\bFETCH\s+(?:FIRST|NEXT)\b/.test(upper)) return true;
  if (/\bSELECT\s+(?:DISTINCT\s+)?TOP\s+\d+\b/.test(upper)) return true;
  if (/\bROWNUM\b/.test(upper)) return true;
  // Pure scalar aggregate without GROUP BY returns at most 1 row
  if (
    /^\s*SELECT\s+(?:COUNT|SUM|AVG|MIN|MAX|EXISTS)\s*\(/i.test(upper) &&
    !/\bGROUP\s+BY\b/.test(upper)
  ) {
    return true;
  }
  return false;
}

function scanAwaitInLoopsJsTs(codeOnly, origLines, fileRel, findings) {
  // Single-pass token/brace scanner for synchronous `for (...)`, `while (...)`, `do { ... }`
  const tokenRe = /\b(?:for\s+await|for|while|do|await|async|function)\b|=>|[{}()]/g;
  const braceStack = []; // entries: { kind: 'loop'|'fn'|'other', prevLoopDepth: number }
  let pendingLoop = null; // { kind: 'for'|'while'|'do', waitParen: boolean, parenDepth: number, expectBody: boolean }
  let pendingFn = false;
  let singleStmtLoopDepth = 0;
  let activeLoopDepth = 0;

  let line = 1;
  let lastPos = 0;

  const advanceLine = (toPos) => {
    for (let k = lastPos; k < toPos; k += 1) {
      if (codeOnly[k] === '\n') {
        line += 1;
        if (singleStmtLoopDepth > 0) singleStmtLoopDepth = 0;
      }
    }
    lastPos = toPos;
  };

  const inSyncLoop = () => singleStmtLoopDepth > 0 || activeLoopDepth > 0;

  let match;
  while ((match = tokenRe.exec(codeOnly)) !== null) {
    const tok = match[0];
    const idx = match.index;
    advanceLine(idx);

    if (tok === '(') {
      if (pendingLoop && pendingLoop.waitParen) {
        pendingLoop.parenDepth += 1;
      }
      continue;
    }

    if (tok === ')') {
      if (pendingLoop && pendingLoop.waitParen && pendingLoop.parenDepth > 0) {
        pendingLoop.parenDepth -= 1;
        if (pendingLoop.parenDepth === 0) {
          pendingLoop.waitParen = false;
          pendingLoop.expectBody = true;
        }
      }
      continue;
    }

    if (tok === '{') {
      if (pendingLoop && pendingLoop.expectBody) {
        braceStack.push({ kind: 'loop', prevLoopDepth: activeLoopDepth });
        activeLoopDepth += 1;
        pendingLoop = null;
      } else if (pendingFn) {
        braceStack.push({ kind: 'fn', prevLoopDepth: activeLoopDepth });
        activeLoopDepth = 0;
        pendingFn = false;
      } else {
        braceStack.push({ kind: 'other', prevLoopDepth: activeLoopDepth });
      }
      continue;
    }

    if (tok === '}') {
      if (braceStack.length > 0) {
        activeLoopDepth = braceStack.pop().prevLoopDepth;
      }
      continue;
    }

    // If a loop header finished `)` and the next non-brace token isn't `{`, treat as single-statement loop body.
    if (pendingLoop && pendingLoop.expectBody) {
      singleStmtLoopDepth = 1;
      pendingLoop = null;
    }

    if (/^for\s+await$/.test(tok)) {
      // Async iteration is intentional; do not mark as synchronous loop.
      pendingLoop = null;
      continue;
    }

    if (tok === 'for' || tok === 'while') {
      pendingLoop = { kind: tok, waitParen: true, parenDepth: 0, expectBody: false };
      continue;
    }

    if (tok === 'do') {
      pendingLoop = { kind: 'do', waitParen: false, parenDepth: 0, expectBody: true };
      continue;
    }

    if (tok === 'function' || tok === '=>') {
      pendingFn = true;
      continue;
    }

    if (tok === 'await' && inSyncLoop()) {
      const origLine = origLines[line - 1] || '';
      const col = origLine.indexOf('await') >= 0 ? origLine.indexOf('await') + 1 : 1;
      findings.push(
        makeFinding(
          'fast-await-in-loop',
          fileRel,
          line,
          col,
          origLine,
          'pure-node',
          'Sequential await inside synchronous loop (N+1 query/RPC candidate)'
        )
      );
    }
  }
}

function scanAwaitInLoopsPython(codeOnly, origLines, fileRel, findings) {
  const lines = codeOnly.split('\n');
  // stack entries: { indent: number, kind: 'loop'|'fn' }
  const blockStack = [];
  let pendingLoopIndent = null;
  let pendingParenDepth = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed) continue;

    let indent = 0;
    while (indent < raw.length && (raw[indent] === ' ' || raw[indent] === '\t')) {
      indent += raw[indent] === '\t' ? 4 : 1;
    }

    if (pendingLoopIndent !== null) {
      for (const ch of trimmed) {
        if (ch === '(' || ch === '[' || ch === '{') pendingParenDepth += 1;
        else if (ch === ')' || ch === ']' || ch === '}') pendingParenDepth = Math.max(0, pendingParenDepth - 1);
      }
      if (pendingParenDepth === 0 && trimmed.endsWith(':')) {
        blockStack.push({ indent: pendingLoopIndent, kind: 'loop' });
        pendingLoopIndent = null;
        continue;
      }
      if (pendingParenDepth === 0 && !trimmed.endsWith('\\')) {
        pendingLoopIndent = null;
      } else {
        continue;
      }
    }

    while (blockStack.length > 0 && indent <= blockStack[blockStack.length - 1].indent) {
      blockStack.pop();
    }

    if (/^(?:async\s+)?def\s+/.test(trimmed)) {
      blockStack.push({ indent, kind: 'fn' });
      continue;
    }
    if (/^async\s+for\b/.test(trimmed)) {
      continue;
    }
    if (/^(?:for|while)\b.*:\s*$/.test(trimmed)) {
      blockStack.push({ indent, kind: 'loop' });
      continue;
    }
    if (/^(?:for|while)\b/.test(trimmed)) {
      let depth = 0;
      for (const ch of trimmed) {
        if (ch === '(' || ch === '[' || ch === '{') depth += 1;
        else if (ch === ')' || ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
      }
      if (depth > 0 || trimmed.endsWith('\\')) {
        pendingLoopIndent = indent;
        pendingParenDepth = depth;
        continue;
      }
    }

    const inLoop = (() => {
      for (let k = blockStack.length - 1; k >= 0; k -= 1) {
        if (blockStack[k].kind === 'fn') return false;
        if (blockStack[k].kind === 'loop') return true;
      }
      return false;
    })();

    if (inLoop && /\bawait\b/.test(trimmed)) {
      const origLine = origLines[i] || '';
      const col = origLine.indexOf('await') >= 0 ? origLine.indexOf('await') + 1 : 1;
      findings.push(
        makeFinding(
          'fast-await-in-loop',
          fileRel,
          i + 1,
          col,
          origLine,
          'pure-node',
          'Sequential await inside synchronous Python loop (N+1 candidate)'
        )
      );
    }
  }
}

function scanAwaitInLoopsRust(codeOnly, origLines, fileRel, findings) {
  const tokenRe = /\b(?:for|while|loop|fn)\b|\.await\b|[{}]/g;
  const braceStack = [];
  let pendingKind = null;
  let line = 1;
  let lastPos = 0;

  const advanceLine = (toPos) => {
    for (let k = lastPos; k < toPos; k += 1) {
      if (codeOnly[k] === '\n') line += 1;
    }
    lastPos = toPos;
  };

  const inLoop = () => {
    for (let k = braceStack.length - 1; k >= 0; k -= 1) {
      if (braceStack[k] === 'fn') return false;
      if (braceStack[k] === 'loop') return true;
    }
    return false;
  };

  let match;
  while ((match = tokenRe.exec(codeOnly)) !== null) {
    const tok = match[0];
    advanceLine(match.index);
    if (tok === 'for' || tok === 'while' || tok === 'loop') {
      pendingKind = 'loop';
    } else if (tok === 'fn') {
      pendingKind = 'fn';
    } else if (tok === '{') {
      braceStack.push(pendingKind || 'other');
      pendingKind = null;
    } else if (tok === '}') {
      if (braceStack.length > 0) braceStack.pop();
    } else if (tok === '.await' && inLoop()) {
      const origLine = origLines[line - 1] || '';
      const col = origLine.indexOf('.await') >= 0 ? origLine.indexOf('.await') + 1 : 1;
      findings.push(
        makeFinding(
          'fast-await-in-loop',
          fileRel,
          line,
          col,
          origLine,
          'pure-node',
          'Sequential .await inside synchronous Rust loop (N+1 candidate)'
        )
      );
    }
  }
}

function scanShellPureNode(source, fileRel, options = {}) {
  const findings = [];
  const rawLines = source.split(/\r?\n/);
  // Join backslash-continued shell lines outside comments and heredocs while preserving start line numbers.
  const logicalLines = [];
  let heredocEnd = null;
  let acc = '';
  let accStartLine = 0;

  const flushAcc = () => {
    if (accStartLine > 0) {
      logicalLines.push({ lineNum: accStartLine, text: acc });
      acc = '';
      accStartLine = 0;
    }
  };

  for (let i = 0; i < rawLines.length; i += 1) {
    const rawLine = rawLines[i];
    const trimmed = rawLine.trim();

    if (heredocEnd) {
      if (trimmed === heredocEnd) heredocEnd = null;
      continue;
    }

    if (!accStartLine && (!trimmed || trimmed.startsWith('#'))) continue;

    // Detect heredoc start `<<EOF` / `<<'EOF'` / `<<-EOF`
    const hdMatch = /<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?/.exec(rawLine);
    if (hdMatch) {
      heredocEnd = hdMatch[1];
    }

    if (!accStartLine) accStartLine = i + 1;
    const trimmedRight = trimTrailingChars(rawLine, ' \t');
    // Count trailing consecutive backslashes; an odd count indicates line continuation.
    let bsCount = 0;
    for (let b = trimmedRight.length - 1; b >= 0 && trimmedRight[b] === '\\'; b -= 1) {
      bsCount += 1;
    }
    if (bsCount % 2 === 1 && !heredocEnd) {
      acc += (acc ? ' ' : '') + trimmedRight.slice(0, -1);
      continue;
    }
    acc += (acc ? ' ' : '') + rawLine;
    flushAcc();
  }
  flushAcc();

  for (let i = 0; i < logicalLines.length; i += 1) {
    const { lineNum, text: rawLine } = logicalLines[i];
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    // Strip inline unquoted # comments
    let active = '';
    let inSingle = false;
    let inDouble = false;
    for (let k = 0; k < rawLine.length; k += 1) {
      const c = rawLine[k];
      if (c === '\\' && !inSingle && k + 1 < rawLine.length) {
        active += c + rawLine[k + 1];
        k += 1;
        continue;
      }
      if (c === "'" && !inDouble) {
        inSingle = !inSingle;
        active += c;
        continue;
      }
      if (c === '"' && !inSingle) {
        inDouble = !inDouble;
        active += c;
        continue;
      }
      if (c === '#' && !inSingle && !inDouble && (k === 0 || /\s/.test(rawLine[k - 1]))) {
        break;
      }
      active += c;
    }

    let flagged = false;

    // 1. Pipe remote download directly to shell (linear O(L), zero ReDoS)
    if (active.includes('|') && (active.includes('curl') || active.includes('wget'))) {
      const pipeSegments = active.split('|');
      for (let s = 0; s < pipeSegments.length - 1; s += 1) {
        if (
          /\b(?:curl|wget)\b/.test(pipeSegments[s]) &&
          /^\s*(?:sudo\s+)?(?:ba|da|z|k|a)?sh\b/.test(pipeSegments[s + 1])
        ) {
          findings.push(
            makeFinding(
              'safe-shell-injection',
              fileRel,
              lineNum,
              1,
              rawLine,
              'pure-node',
              'Piping remote download directly into a shell interpreter'
            )
          );
          flagged = true;
          break;
        }
      }
    }

    // 2. Dynamic eval with variable or command substitution (linear O(L), zero ReDoS)
    if (!flagged && active.includes('eval') && (active.includes('$') || active.includes('`'))) {
      const cmdSegments = active.split(/[;&|]/);
      for (const seg of cmdSegments) {
        if (/^\s*eval\s+/.test(seg) && (seg.includes('$') || seg.includes('`'))) {
          findings.push(
            makeFinding(
              'safe-shell-injection',
              fileRel,
              lineNum,
              active.indexOf('eval') + 1,
              rawLine,
              'pure-node',
              'Dynamic eval with variable or command expansion risks shell injection'
            )
          );
          flagged = true;
          break;
        }
      }
    }

    if (flagged || options.skipQuotingCheck) continue;

    // 3. Unquoted $VAR / ${VAR} / $(...) in command arguments (outside double/single quotes, [[ ]], (( )))
    let qSingle = false;
    let qDouble = false;
    let inDoubleBracket = false;
    let inArith = false;
    const isSimpleAssign = /^\s*(?:export\s+|local\s+|readonly\s+)?[A-Za-z_][A-Za-z0-9_]*=/.test(active);
    const eqIdx = isSimpleAssign ? active.indexOf('=') : -1;
    let seenSpaceAfterEq = false;

    for (let k = 0; k < active.length; k += 1) {
      const c = active[k];
      const next = active[k + 1] || '';
      if (isSimpleAssign && k > eqIdx && !seenSpaceAfterEq && (c === ' ' || c === '\t')) {
        seenSpaceAfterEq = true;
      }
      if (c === '\\' && !qSingle) {
        k += 1;
        continue;
      }
      if (c === "'" && !qDouble) {
        qSingle = !qSingle;
        continue;
      }
      if (c === '"' && !qSingle) {
        qDouble = !qDouble;
        continue;
      }
      if (qSingle || qDouble) continue;

      if (c === '[' && next === '[') {
        inDoubleBracket = true;
        k += 1;
        continue;
      }
      if (c === ']' && next === ']') {
        inDoubleBracket = false;
        k += 1;
        continue;
      }
      if (c === '(' && next === '(') {
        inArith = true;
        k += 1;
        continue;
      }
      if (c === ')' && next === ')') {
        inArith = false;
        k += 1;
        continue;
      }
      if (inDoubleBracket || inArith) continue;

      if (c === '$' && (next === '(' || next === '{' || /[A-Za-z_@]/.test(next))) {
        // Allow simple `VAR=$OTHER` RHS without whitespace splitting (unless `$(...)` or `$@`)
        if (isSimpleAssign && next !== '(' && next !== '@' && k > eqIdx && !seenSpaceAfterEq) {
          continue;
        }
        // Skip arithmetic $(( ... ))
        if (next === '(' && active[k + 2] === '(') {
          k += 2;
          continue;
        }
        findings.push(
          makeFinding(
            'safe-shell-injection',
            fileRel,
            lineNum,
            k + 1,
            rawLine,
            'pure-node',
            'Unquoted shell variable or command expansion risks word splitting/globbing injection'
          )
        );
        break;
      }
    }
  }

  return findings;
}

function scanSourcePureNode(source, fileRel, lang, options = {}) {
  const findings = [];
  const skipRules = options.skipRules instanceof Set ? options.skipRules : new Set();
  const gateFilter = options.gateFilter || 'all';
  const ruleEnabled = (id) => {
    if (skipRules.has(id)) return false;
    const rule = RULE_BY_ID.get(id);
    if (!rule) return false;
    if (gateFilter !== 'all' && rule.gate !== gateFilter) return false;
    return rule.langs.includes(lang);
  };

  if (lang === 'sh') {
    if (ruleEnabled('safe-shell-injection')) {
      findings.push(...scanShellPureNode(source, fileRel));
    }
    return findings;
  }

  const origLines = source.split(/\r?\n/);

  if (lang === 'sql') {
    if (ruleEnabled('fast-unbounded-sql')) {
      const { codeOnly: sqlCode } = stripCommentsAndExtractLiterals(source, 'sql');
      const stmts = sqlCode.split(';');
      let lineCursor = 1;
      for (const stmt of stmts) {
        if (looksLikeSqlStatement(stmt) === 'SELECT' && !isBoundedSelectSql(stmt)) {
          const offset = stmt.search(/\bSELECT\b/i);
          const leadingNewlines = offset >= 0 ? (stmt.slice(0, offset).match(/\n/g) || []).length : 0;
          const hitLine = lineCursor + leadingNewlines;
          findings.push(
            makeFinding(
              'fast-unbounded-sql',
              fileRel,
              hitLine,
              1,
              origLines[hitLine - 1] || stmt.trim().slice(0, MAX_SNIPPET_CHARS),
              'pure-node'
            )
          );
        }
        lineCursor += (stmt.match(/\n/g) || []).length;
      }
    }
    return findings;
  }

  const { codeOnly, literals } = stripCommentsAndExtractLiterals(source, lang);
  const codeLines = codeOnly.split('\n');
  const lineStarts = [0];
  for (let p = 0; p < codeOnly.length; p += 1) {
    if (codeOnly[p] === '\n') lineStarts.push(p + 1);
  }
  const indexToLineCol = (idx) => {
    let lo = 0;
    let hi = lineStarts.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >>> 1;
      if (lineStarts[mid] <= idx) lo = mid + 1;
      else hi = mid - 1;
    }
    const lineIdx = Math.max(0, hi);
    return { line: lineIdx + 1, col: idx - lineStarts[lineIdx] + 1 };
  };

  // 1. Safe: dynamic .innerHTML / .outerHTML sinks (js, ts) — supports single-line and multi-line assignments
  if (ruleEnabled('safe-dom-html-sink')) {
    const domRe = /\.(?:innerHTML|outerHTML)\s*\+?=(?!=)/g;
    let m;
    while ((m = domRe.exec(codeOnly)) !== null) {
      const afterCode = codeOnly.slice(m.index + m[0].length, m.index + m[0].length + 128);
      // Allow explicit static empty reset `.innerHTML = ''` / `""` / `` ``
      if (/^\s*(?:''|""|``)[ \t]*(?:;|$|\r?\n|\})/.test(afterCode)) continue;
      const { line, col } = indexToLineCol(m.index);
      findings.push(makeFinding('safe-dom-html-sink', fileRel, line, col, origLines[line - 1] || '', 'pure-node'));
    }
  }

  // 2. Safe: shell: true process spawns (js, ts, py) — supports multi-line option/arg formatting
  if (ruleEnabled('safe-shell-spawn')) {
    const re = lang === 'py' ? /\bshell\s*=\s*True\b|\bos\.system\s*\(/g : /\bshell\s*:\s*true\b/g;
    let m;
    while ((m = re.exec(codeOnly)) !== null) {
      const { line, col } = indexToLineCol(m.index);
      findings.push(makeFinding('safe-shell-spawn', fileRel, line, col, origLines[line - 1] || '', 'pure-node'));
    }
  }

  // 3. Safe: disabled TLS verification (js, ts, py, go, rs) — supports multi-line config formatting
  if (ruleEnabled('safe-tls-disabled')) {
    let re = null;
    if (lang === 'js' || lang === 'ts') {
      re = /\brejectUnauthorized\s*:\s*false\b/g;
    } else if (lang === 'py') {
      re = /\bverify\s*=\s*False\b|\bssl\._create_unverified_context\b/g;
    } else if (lang === 'go') {
      re = /\bInsecureSkipVerify\s*:\s*true\b/g;
    } else if (lang === 'rs') {
      re = /\bdanger_accept_invalid_certs\s*\(\s*true\s*\)/g;
    }
    if (re) {
      let m;
      while ((m = re.exec(codeOnly)) !== null) {
        const { line, col } = indexToLineCol(m.index);
        findings.push(makeFinding('safe-tls-disabled', fileRel, line, col, origLines[line - 1] || '', 'pure-node'));
      }
    }
    if (lang === 'js' || lang === 'ts') {
      for (let i = 0; i < codeLines.length; i += 1) {
        if (/\bNODE_TLS_REJECT_UNAUTHORIZED\s*=/.test(codeLines[i])) {
          const orig = origLines[i] || '';
          const m = /\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0['"]?/.exec(orig);
          if (m) {
            findings.push(makeFinding('safe-tls-disabled', fileRel, i + 1, m.index + 1, orig, 'pure-node'));
          }
        }
      }
    }
  }

  // 4 & 5. SQL rules from extracted string/template literals
  const checkSqlInterp = ruleEnabled('safe-sql-interpolation');
  const checkUnboundedSql = ruleEnabled('fast-unbounded-sql');

  if (checkSqlInterp || checkUnboundedSql) {
    for (const lit of literals) {
      const sqlKind = looksLikeSqlStatement(lit.text);
      if (!sqlKind) continue;

      const origLine = origLines[lit.startLine - 1] || '';

      if (checkSqlInterp) {
        const beforeCtx = codeOnly.slice(Math.max(0, lit.startIdx - 128), lit.startIdx);
        const afterCtx = codeOnly.slice(lit.endIdx, Math.min(codeOnly.length, lit.endIdx + 128));
        let interpolated = false;
        let reason = 'Raw SQL string interpolation or concatenation';

        if ((lang === 'js' || lang === 'ts') && lit.kind === 'template' && lit.hasInterpolation) {
          interpolated = true;
          reason = 'Raw SQL template literal with ${...} interpolation';
        } else if (lang === 'py' && lit.kind === 'fstring' && lit.hasInterpolation) {
          interpolated = true;
          reason = 'Raw SQL Python f-string interpolation';
        } else if (lang === 'py' && (/^\s*\.format\s*\(/.test(afterCtx) || /^\s*%(?!=)/.test(afterCtx))) {
          interpolated = true;
          reason = 'Raw SQL Python string formatting (.format / %)';
        } else if (lang === 'go' && /\bfmt\.S?printf\s*\(\s*$/.test(beforeCtx) && /%[vsqdxf]/i.test(lit.text)) {
          interpolated = true;
          reason = 'Raw SQL constructed with fmt.Sprintf';
        } else if (lang === 'rs' && /\bformat!\s*\(\s*$/.test(beforeCtx) && /\{[^{}]*\}/.test(lit.text)) {
          interpolated = true;
          reason = 'Raw SQL constructed with format! macro';
        } else if (/^\s*\+\s*[A-Za-z_$]/.test(afterCtx) || /[A-Za-z0-9_$]\s*\+\s*$/.test(beforeCtx)) {
          interpolated = true;
          reason = 'Raw SQL string concatenation with variable';
        }

        if (interpolated) {
          findings.push(makeFinding('safe-sql-interpolation', fileRel, lit.startLine, 1, origLine, 'pure-node', reason));
        }
      }

      if (checkUnboundedSql && sqlKind === 'SELECT' && !isBoundedSelectSql(lit.text)) {
        findings.push(makeFinding('fast-unbounded-sql', fileRel, lit.startLine, 1, origLine, 'pure-node'));
      }
    }
  }

  // 6. Fast@Load: await inside synchronous loops
  if (ruleEnabled('fast-await-in-loop')) {
    if (lang === 'js' || lang === 'ts') {
      scanAwaitInLoopsJsTs(codeOnly, origLines, fileRel, findings);
    } else if (lang === 'py') {
      scanAwaitInLoopsPython(codeOnly, origLines, fileRel, findings);
    } else if (lang === 'rs') {
      scanAwaitInLoopsRust(codeOnly, origLines, fileRel, findings);
    }
  }

  return findings;
}

// --- Foundry-Bridge Delegation Parsers (`ast-grep` & `shellcheck`) ---

function normalizeToolFilePath(rawFile, repoRoot, rootReal) {
  if (typeof rawFile !== 'string' || !rawFile.trim()) return null;
  const trimmed = rawFile.trim();
  if (CONTROL_OR_BIDI_RE.test(trimmed)) return null;
  const resolved = path.isAbsolute(trimmed)
    ? path.resolve(trimmed)
    : path.resolve(repoRoot, trimmed);
  if (resolved !== repoRoot && !isPathInsideBase(resolved, repoRoot)) return null;
  try {
    const st = fs.lstatSync(resolved);
    if (st.isSymbolicLink() || !st.isFile()) return null;
    const real = fs.realpathSync(resolved);
    if (real !== rootReal && !isPathInsideBase(real, rootReal)) return null;
  } catch {
    return null;
  }
  return path.relative(repoRoot, resolved).split(path.sep).join('/');
}

function parseAstGrepJsonOutput(rawStdout, repoRoot, rootReal) {
  const trimmed = String(rawStdout || '').trim();
  if (!trimmed) return { ok: true, matches: [] };

  let rawItems = [];
  if (trimmed.startsWith('[')) {
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return { ok: false, matches: [] };
    }
    if (!Array.isArray(parsed)) return { ok: false, matches: [] };
    rawItems = parsed;
  } else {
    // Handle --json=stream NDJSON format
    for (const line of trimmed.split(/\r?\n/)) {
      const s = line.trim();
      if (!s) continue;
      let parsed;
      try {
        parsed = JSON.parse(s);
      } catch {
        return { ok: false, matches: [] };
      }
      if (isPlainObject(parsed)) rawItems.push(parsed);
    }
  }

  const matches = [];
  for (const item of rawItems) {
    if (!isPlainObject(item)) continue;
    const rel = normalizeToolFilePath(item.file, repoRoot, rootReal);
    if (!rel) continue;
    const start = item.range && isPlainObject(item.range.start) ? item.range.start : null;
    const line = start && Number.isInteger(start.line)
      ? start.line + 1
      : (Number.isInteger(item.line) ? item.line : 1);
    const column = start && Number.isInteger(start.column)
      ? start.column + 1
      : (Number.isInteger(item.column) ? item.column : 1);
    const snippet = typeof item.lines === 'string' && item.lines.trim()
      ? item.lines
      : (typeof item.text === 'string' ? item.text : '');
    matches.push({
      file: rel,
      line,
      column,
      snippet: sanitizeText(snippet, MAX_SNIPPET_CHARS),
      text: typeof item.text === 'string' ? item.text : '',
    });
  }

  return { ok: true, matches };
}

function parseShellcheckJsonOutput(rawStdout, repoRoot, rootReal) {
  const trimmed = String(rawStdout || '').trim();
  if (!trimmed) return { ok: true, findings: [] };

  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return { ok: false, findings: [] };
  }

  const comments = Array.isArray(parsed)
    ? parsed
    : (isPlainObject(parsed) && Array.isArray(parsed.comments) ? parsed.comments : null);
  if (!comments) return { ok: false, findings: [] };

  const findings = [];
  for (const c of comments) {
    if (!isPlainObject(c)) continue;
    const level = String(c.level || '').toLowerCase();
    const code = Number(c.code);
    const keep =
      level === 'error' ||
      level === 'warning' ||
      SHELLCHECK_HIGH_SIGNAL_CODES.has(code);
    if (!keep) continue;

    const rel = normalizeToolFilePath(c.file, repoRoot, rootReal);
    if (!rel) continue;

    const line = Number.isInteger(c.line) && c.line > 0 ? c.line : 1;
    const column = Number.isInteger(c.column) && c.column > 0 ? c.column : 1;
    const scCode = Number.isInteger(code) ? `SC${code}` : 'SC';
    const msg = `${scCode} (${level || 'warning'}): ${String(c.message || '')}`;
    findings.push(
      makeFinding('safe-shell-injection', rel, line, column, msg, 'shellcheck', msg)
    );
  }

  return { ok: true, findings };
}

function runAstGrepQuery(pattern, canonicalLang, targetRel, options, deps) {
  const sgLang = AST_GREP_LANG_MAP[canonicalLang];
  if (!sgLang) {
    return { status: 'unsupported-lang', matches: [] };
  }
  const targetArg = targetRel || '.';
  const args = ['run', '--pattern', pattern, '--lang', sgLang, '--json=compact', '--', targetArg];
  let res;
  try {
    res = executeTool(
      'ast-grep',
      args,
      {
        repo: options.repoRoot,
        enclave: options.enclave,
        localOnly: options.localOnly,
        timeoutMs: options.timeoutMs,
        writeOverflowArtifact: false,
      },
      deps
    );
  } catch (err) {
    return { status: 'error', error: err && err.message ? err.message : String(err), matches: [] };
  }

  if (res.exitCode === 2 || (res.payload && res.payload.status === 'tool-missing')) {
    return { status: 'tool-missing', matches: [] };
  }
  if (res.payload && res.payload.timedOut) {
    return { status: 'timeout', matches: [] };
  }
  if (res.exitCode !== 0 && res.exitCode !== 1) {
    return { status: 'tool-error', matches: [] };
  }

  // ast-grep exits 0 on matches or 1 on zero matches; parse stdout JSON when present.
  const rawOut = String(res.rawStdout || '').trim();
  if (!rawOut) {
    const rawErr = String(res.rawStderr || '');
    if (res.exitCode === 1 && /error|invalid|cannot parse/i.test(rawErr)) {
      return { status: 'pattern-error', error: sanitizeText(rawErr, 200), matches: [] };
    }
    return { status: 'ok', matches: [] };
  }

  const parsed = parseAstGrepJsonOutput(rawOut, options.repoRoot, options.rootReal);
  if (!parsed.ok) {
    return { status: 'parse-error', matches: [] };
  }
  return { status: 'ok', matches: parsed.matches };
}

function runShellcheckOnFiles(shFiles, options, deps) {
  if (!shFiles || shFiles.length === 0) {
    return { status: 'not-needed', findings: [] };
  }
  const findings = [];
  for (let i = 0; i < shFiles.length; i += SHELLCHECK_BATCH_SIZE) {
    const batch = shFiles.slice(i, i + SHELLCHECK_BATCH_SIZE).map((f) => f.rel);
    const args = ['--format=json1', '--', ...batch];
    let res;
    try {
      res = executeTool(
        'shellcheck',
        args,
        {
          repo: options.repoRoot,
          enclave: options.enclave,
          localOnly: options.localOnly,
          timeoutMs: options.timeoutMs,
          writeOverflowArtifact: false,
        },
        deps
      );
    } catch (err) {
      return { status: 'error', error: err && err.message ? err.message : String(err), findings: [] };
    }

    if (res.exitCode === 2 || (res.payload && res.payload.status === 'tool-missing')) {
      return { status: 'tool-missing', findings: [] };
    }
    if (res.payload && res.payload.timedOut) {
      return { status: 'timeout', findings: [] };
    }
    // ShellCheck exits 0 (clean) or 1 (findings present); any other code (e.g. 2/3/4/127) fails closed to pure-Node fallback.
    if (res.exitCode !== 0 && res.exitCode !== 1) {
      return { status: 'tool-error', findings: [] };
    }

    const parsed = parseShellcheckJsonOutput(res.rawStdout, options.repoRoot, options.rootReal);
    if (!parsed.ok) {
      return { status: 'parse-error', findings: [] };
    }
    findings.push(...parsed.findings);
  }
  return { status: 'ok', findings };
}

// --- Deterministic Linear-Time Variant Matcher (Pure-Node, Zero ReDoS) ---

function normalizeWhitespace(text) {
  return String(text || '').replace(/\s+/g, ' ').trim();
}

function compileVariantPattern(rawPattern) {
  if (typeof rawPattern !== 'string' || rawPattern.trim().length === 0) {
    throw new Error('Invalid --variant pattern: expected a non-empty code pattern');
  }
  if (rawPattern.length > MAX_VARIANT_PATTERN_LEN) {
    throw new Error(`Invalid --variant pattern: exceeds max length of ${MAX_VARIANT_PATTERN_LEN} chars`);
  }
  if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(rawPattern)) {
    throw new Error('Invalid --variant pattern: contains control characters or null bytes');
  }

  const trimmed = rawPattern.trim();
  // Tokenize ast-grep metavariables: `$$$NAME`, `$$$`, `$NAME`, `$_`
  const metaRe = /\$\$\$[A-Z0-9_]*|\$[A-Z_][A-Z0-9_]*/g;
  const parts = [];
  let hasMeta = false;
  let last = 0;
  let m;

  while ((m = metaRe.exec(trimmed)) !== null) {
    hasMeta = true;
    const lit = trimmed.slice(last, m.index);
    if (lit.length > 0) {
      parts.push({ type: 'lit', raw: lit, norm: normalizeWhitespace(lit) });
    }
    parts.push({ type: 'meta', token: m[0], multi: m[0].startsWith('$$$') });
    last = m.index + m[0].length;
  }
  if (last < trimmed.length) {
    const tail = trimmed.slice(last);
    parts.push({ type: 'lit', raw: tail, norm: normalizeWhitespace(tail) });
  }

  const literalAnchors = parts
    .filter((p) => p.type === 'lit' && p.norm.length > 0)
    .map((p) => p.norm);

  if (literalAnchors.length === 0) {
    throw new Error('Invalid --variant pattern: must include at least one literal token (pure metavariables are refused)');
  }

  return {
    raw: trimmed,
    norm: normalizeWhitespace(trimmed),
    hasMeta,
    leadingMeta: parts.length > 0 && parts[0].type === 'meta',
    trailingMeta: parts.length > 0 && parts[parts.length - 1].type === 'meta',
    anchors: literalAnchors,
    startsWithComment: /^(?:\/\/|#|\/\*|--)/.test(trimmed),
  };
}

function matchAnchorsLinear(haystack, compiled) {
  let cursor = 0;
  let firstIdx = -1;
  const maxGap = 240;

  for (let a = 0; a < compiled.anchors.length; a += 1) {
    const anchor = compiled.anchors[a];
    const found = haystack.indexOf(anchor, cursor);
    if (found < 0) return -1;
    if (a === 0) {
      if (compiled.leadingMeta && haystack.slice(0, found).trim().length === 0) {
        // Try searching further right where a leading expression exists
        const retry = haystack.indexOf(anchor, found + 1);
        if (retry < 0) return -1;
        firstIdx = retry;
        cursor = retry + anchor.length;
        continue;
      }
      firstIdx = found;
    } else if (found - cursor > maxGap) {
      return -1;
    }
    cursor = found + anchor.length;
  }

  if (compiled.trailingMeta && haystack.slice(cursor).trim().length === 0) {
    return -1;
  }

  return firstIdx;
}

function searchVariantInSource(source, compiled, fileRel, lang, maxMatches = MAX_FINDINGS) {
  const matches = [];
  const origLines = source.split(/\r?\n/);

  // Strip comments when pattern is not explicitly searching comments
  let scanLines = origLines;
  if (!compiled.startsWithComment && lang && lang !== 'sh') {
    const stripped = stripCommentsAndExtractLiterals(source, lang).codeOnly.split('\n');
    // Keep string literal text visible for literal patterns (e.g. searching `"SELECT"` or `shell: true`),
    // while blanking out comment-only lines.
    scanLines = origLines.map((orig, idx) => {
      const code = stripped[idx] || '';
      return code.trim().length === 0 ? '' : orig;
    });
  } else if (!compiled.startsWithComment && lang === 'sh') {
    scanLines = origLines.map((l) => (l.trim().startsWith('#') ? '' : l));
  }

  for (let i = 0; i < scanLines.length; i += 1) {
    if (matches.length >= maxMatches) break;
    const lineText = scanLines[i];
    if (!lineText) continue;

    let hitCol = -1;
    if (!compiled.hasMeta) {
      const exactIdx = lineText.indexOf(compiled.raw);
      if (exactIdx >= 0) {
        hitCol = exactIdx + 1;
      } else {
        const normLine = normalizeWhitespace(lineText);
        const normIdx = normLine.indexOf(compiled.norm);
        if (normIdx >= 0) hitCol = 1;
      }
    } else {
      const normLine = normalizeWhitespace(lineText);
      const anchorIdx = matchAnchorsLinear(normLine, compiled);
      if (anchorIdx >= 0) {
        const rawIdx = lineText.indexOf(compiled.anchors[0]);
        hitCol = rawIdx >= 0 ? rawIdx + 1 : 1;
      }
    }

    if (hitCol > 0) {
      matches.push({
        file: fileRel,
        line: i + 1,
        column: hitCol,
        lang,
        snippet: sanitizeText(origLines[i], MAX_SNIPPET_CHARS),
        engine: 'pure-node',
      });
    }
  }

  return matches;
}

// --- Deduplication, Sorting & Compact <= 8192B JSON Cap ---

const GATE_ORDER = Object.freeze({ Safe: 0, 'Fast@Load': 1 });
const SEVERITY_ORDER = Object.freeze({ 'must-fix': 0, 'should-fix': 1 });
const ENGINE_PRIORITY = Object.freeze({ 'ast-grep': 0, shellcheck: 0, 'pure-node': 1 });

function deduplicateAndSortFindings(rawFindings) {
  const byKey = new Map();
  for (const f of rawFindings) {
    const key = `${f.ruleId}\0${f.file}\0${f.line}`;
    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, f);
    } else {
      const pNew = ENGINE_PRIORITY[f.engine] !== undefined ? ENGINE_PRIORITY[f.engine] : 9;
      const pOld = ENGINE_PRIORITY[existing.engine] !== undefined ? ENGINE_PRIORITY[existing.engine] : 9;
      if (pNew < pOld) {
        byKey.set(key, f);
      }
    }
  }

  const deduped = [...byKey.values()];
  deduped.sort((a, b) => {
    const gDiff = (GATE_ORDER[a.gate] ?? 9) - (GATE_ORDER[b.gate] ?? 9);
    if (gDiff !== 0) return gDiff;
    const sDiff = (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9);
    if (sDiff !== 0) return sDiff;
    const fDiff = cmpAscii(a.file, b.file);
    if (fDiff !== 0) return fDiff;
    if (a.line !== b.line) return a.line - b.line;
    if (a.column !== b.column) return a.column - b.column;
    return cmpAscii(a.ruleId, b.ruleId);
  });

  return deduped.slice(0, MAX_FINDINGS);
}

function deduplicateAndSortMatches(rawMatches) {
  const byKey = new Map();
  for (const m of rawMatches) {
    const key = `${m.file}\0${m.line}\0${m.column}`;
    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, m);
    } else if (m.engine === 'ast-grep' && existing.engine !== 'ast-grep') {
      byKey.set(key, m);
    }
  }
  const deduped = [...byKey.values()];
  deduped.sort((a, b) => {
    const fDiff = cmpAscii(a.file, b.file);
    if (fDiff !== 0) return fDiff;
    if (a.line !== b.line) return a.line - b.line;
    return a.column - b.column;
  });
  return deduped.slice(0, MAX_FINDINGS);
}

function capCompactJson(payload, maxBytes = MAX_STDOUT_BYTES) {
  const limit = Number.isInteger(maxBytes) && maxBytes >= 2 ? maxBytes : MAX_STDOUT_BYTES;
  const safePayload = isPlainObject(payload) ? payload : { value: payload };
  const full = JSON.stringify(safePayload);
  const originalBytes = Buffer.byteLength(full, 'utf8');
  if (originalBytes <= limit) return full;

  const listKey = Array.isArray(safePayload.findings)
    ? 'findings'
    : (Array.isArray(safePayload.matches) ? 'matches' : null);

  const core = {};
  const scalarKeys = [
    'status', 'mode', 'scope', 'lang', 'gate', 'pattern', 'enclave', 'pureNode',
  ];
  for (const k of scalarKeys) {
    if (safePayload[k] !== undefined) core[k] = safePayload[k];
  }
  if (typeof safePayload.fullReport === 'string') {
    core.fullReport = truncateUtf8(safePayload.fullReport, 256);
  }
  if (typeof safePayload.error === 'string') {
    core.error = truncateUtf8(safePayload.error, 512);
  }
  if (isPlainObject(safePayload.backends)) core.backends = safePayload.backends;
  if (isPlainObject(safePayload.summary)) core.summary = safePayload.summary;
  core.truncated = true;
  core.originalBytes = originalBytes;

  if (listKey) {
    const items = safePayload[listKey];
    const totalKey = `${listKey}Total`;
    const shownKey = `${listKey}Shown`;
    core[totalKey] = items.length;

    // Binary search for max prefix of items that fits inside `limit` UTF-8 bytes.
    let lo = 0;
    let hi = items.length;
    let best = null;
    while (lo <= hi) {
      const mid = (lo + hi) >>> 1;
      core[shownKey] = mid;
      core[listKey] = items.slice(0, mid);
      const serialized = JSON.stringify(core);
      if (Buffer.byteLength(serialized, 'utf8') <= limit) {
        best = serialized;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    if (best !== null) return best;

    delete core[listKey];
    delete core[shownKey];
  }

  let candidate = JSON.stringify(core);
  if (Buffer.byteLength(candidate, 'utf8') <= limit) return candidate;

  for (const dropKey of ['backends', 'summary', 'pattern', 'scope', 'fullReport']) {
    if (Object.prototype.hasOwnProperty.call(core, dropKey)) {
      delete core[dropKey];
      candidate = JSON.stringify(core);
      if (Buffer.byteLength(candidate, 'utf8') <= limit) return candidate;
    }
  }

  const minimal = {
    status: typeof safePayload.status === 'string' ? truncateUtf8(safePayload.status, 24) : 'truncated',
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

// --- Orchestration: Gate Scan & Variant Search ---

function maybeWriteFullReport(payload, artifact, repoRoot, stdoutLimit) {
  const fullJson = JSON.stringify(payload, null, 2) + '\n';
  const compactBytes = Buffer.byteLength(JSON.stringify(payload), 'utf8');
  const needsWrite = artifact.explicit || compactBytes > stdoutLimit;
  if (!needsWrite) {
    return null;
  }
  writeAtomicNoFollow(
    artifact.resolved,
    fullJson,
    'gate-scan report',
    0o600,
    artifact.insideRepo ? repoRoot : null
  );
  payload.fullReport = artifact.display;
  return artifact.resolved;
}

function runGateScan(options = {}, deps = {}) {
  const env = deps.env || process.env;
  const cwd = deps.cwd || process.cwd();
  const nowDate = deps.now ? new Date(deps.now) : new Date();
  const stdoutLimit = Number.isInteger(deps.maxStdoutBytes) && deps.maxStdoutBytes >= 64
    ? deps.maxStdoutBytes
    : MAX_STDOUT_BYTES - 1;

  const enclave = isEnclaveEnabled(options, env);
  const localOnly = Boolean(options.localOnly);
  const pureNode = Boolean(options.pureNode);
  const failOnFindings = Boolean(options.failOnFindings);
  const langFilter = normalizeLang(options.lang);
  const gateFilter = normalizeGateFilter(options.gate);
  const maxFiles = options.maxFiles !== undefined && options.maxFiles !== null
    ? parseBoundedInt(options.maxFiles, '--max-files', 1, DEFAULT_MAX_FILES)
    : DEFAULT_MAX_FILES;
  const timeoutMs = options.timeoutMs !== undefined && options.timeoutMs !== null
    ? parseBoundedInt(options.timeoutMs, '--timeout-ms', MIN_TOOL_TIMEOUT_MS, MAX_TOOL_TIMEOUT_MS)
    : DEFAULT_TOOL_TIMEOUT_MS;

  const scopeInfo = validateScopePath(options.repo || cwd, options.scope);
  const artifact = validateOutPath(scopeInfo.repoRoot, 'gate-scan', options.out, nowDate, env);

  const { files, stats } = collectScanFiles(scopeInfo, { maxFiles, lang: langFilter });
  const filesByRel = new Map(files.map((f) => [f.rel, f]));
  const presentLangs = new Set(files.map((f) => f.lang));

  const backends = {
    astGrep: pureNode ? 'disabled-pure-node' : 'not-needed',
    shellcheck: pureNode ? 'disabled-pure-node' : 'not-needed',
    pureNodeFallback: true,
  };

  const rawFindings = [];
  const astGrepCoveredRulesByLang = new Map(); // lang -> Set(ruleId)
  let shellcheckCovered = false;

  // 1. Delegate AST structural rules to ast-grep via foundry-bridge when available and not --pure-node.
  if (!pureNode) {
    const astRules = GATE_RULES.filter((r) => (
      r.astGrepPatterns.length > 0 &&
      (gateFilter === 'all' || r.gate === gateFilter)
    ));
    let astGrepAvailable = null;

    for (const rule of astRules) {
      // Track per-lang success/failure across ALL patterns for this rule; only skip pure-Node
      // when every pattern for (rule, lang) succeeds AND the rule has full AST coverage.
      const langPatternStats = new Map(); // lang -> { ok: number, failed: number }
      for (const patSpec of rule.astGrepPatterns) {
        if (!presentLangs.has(patSpec.lang)) continue;
        if (astGrepAvailable === false) break;

        if (!langPatternStats.has(patSpec.lang)) {
          langPatternStats.set(patSpec.lang, { ok: 0, failed: 0 });
        }
        const st = langPatternStats.get(patSpec.lang);

        const qRes = runAstGrepQuery(
          patSpec.pattern,
          patSpec.lang,
          scopeInfo.rel,
          { repoRoot: scopeInfo.repoRoot, rootReal: scopeInfo.rootReal, enclave, localOnly, timeoutMs },
          deps
        );

        if (qRes.status === 'tool-missing') {
          astGrepAvailable = false;
          backends.astGrep = 'missing-fallback-pure-node';
          st.failed += 1;
          break;
        }
        if (qRes.status === 'timeout') {
          // Short-circuit immediately on subprocess timeout so we don't multiply latency across every remaining pattern.
          astGrepAvailable = false;
          backends.astGrep = 'fallback-timeout';
          st.failed += 1;
          break;
        }
        if (qRes.status === 'ok') {
          astGrepAvailable = true;
          st.ok += 1;
          if (!backends.astGrep.startsWith('fallback-')) {
            backends.astGrep = 'foundry-bridge';
          }

          for (const m of qRes.matches) {
            // Only keep matches on files that passed our symlink/vendored/scope filter
            if (!filesByRel.has(m.file)) continue;
            // Filter static empty `.innerHTML = ''` / `""` resets for safe-dom-html-sink
            if (rule.id === 'safe-dom-html-sink' && /=\s*(?:''|""|``)\s*;?$/.test(String(m.text || m.snippet || '').trimEnd())) {
              continue;
            }
            rawFindings.push(
              makeFinding(rule.id, m.file, m.line, m.column, m.snippet, 'ast-grep')
            );
          }
        } else {
          st.failed += 1;
          backends.astGrep = `fallback-${qRes.status}`;
        }
      }
      if (!rule.astGrepPartialCoverage) {
        for (const [lang, st] of langPatternStats.entries()) {
          if (st.ok > 0 && st.failed === 0) {
            if (!astGrepCoveredRulesByLang.has(lang)) {
              astGrepCoveredRulesByLang.set(lang, new Set());
            }
            astGrepCoveredRulesByLang.get(lang).add(rule.id);
          }
        }
      }
      if (astGrepAvailable === false) break;
    }

    // 2. Delegate shell script checks to shellcheck via foundry-bridge when .sh files are in scope.
    const shFiles = files.filter((f) => f.lang === 'sh');
    if (shFiles.length > 0 && (gateFilter === 'all' || gateFilter === 'Safe')) {
      const scRes = runShellcheckOnFiles(
        shFiles,
        { repoRoot: scopeInfo.repoRoot, rootReal: scopeInfo.rootReal, enclave, localOnly, timeoutMs },
        deps
      );
      if (scRes.status === 'ok') {
        shellcheckCovered = true;
        backends.shellcheck = 'foundry-bridge';
        rawFindings.push(...scRes.findings);
      } else if (scRes.status === 'tool-missing') {
        backends.shellcheck = 'missing-fallback-pure-node';
      } else {
        backends.shellcheck = `fallback-${scRes.status}`;
      }
    }
  }

  // 3. Run bounded pure-Node structural scan for uncovered rules / fallback languages.
  for (const fileInfo of files) {
    const source = readRegularFileBounded(
      fileInfo.full,
      MAX_FILE_BYTES,
      fileInfo.rel,
      scopeInfo.repoRoot
    );

    if (fileInfo.lang === 'sh' && shellcheckCovered) {
      // Supplement ShellCheck with pipe-to-shell and dynamic eval checks (which ShellCheck may not flag).
      rawFindings.push(...scanShellPureNode(source, fileInfo.rel, { skipQuotingCheck: true }));
      continue;
    }

    const covered = astGrepCoveredRulesByLang.get(fileInfo.lang);
    const fileFindings = scanSourcePureNode(source, fileInfo.rel, fileInfo.lang, {
      skipRules: covered,
      gateFilter,
    });
    rawFindings.push(...fileFindings);
  }

  const findings = deduplicateAndSortFindings(rawFindings);
  const byGate = { Safe: 0, 'Fast@Load': 0 };
  const byRule = {};
  for (const f of findings) {
    if (f.gate === 'Safe') byGate.Safe += 1;
    else if (f.gate === 'Fast@Load') byGate['Fast@Load'] += 1;
    byRule[f.ruleId] = (byRule[f.ruleId] || 0) + 1;
  }

  const status = failOnFindings && findings.length > 0 ? 'fail' : 'ok';
  const payload = {
    status,
    mode: 'gate-scan',
    scope: scopeInfo.rel || '.',
    ...(langFilter ? { lang: langFilter } : {}),
    gate: gateFilter,
    enclave,
    pureNode,
    backends,
    summary: {
      totalFindings: findings.length,
      safeFindings: byGate.Safe,
      fastFindings: byGate['Fast@Load'],
      byRule,
      filesScanned: stats.filesScanned,
      bytesScanned: stats.bytesScanned,
      skippedBinary: stats.skippedBinary,
      skippedVendored: stats.skippedVendored,
      skippedOversized: stats.skippedOversized,
      capped: stats.cappedByMaxFiles || stats.cappedByMaxBytes || rawFindings.length > MAX_FINDINGS,
    },
    findings,
  };

  const fullReportPath = maybeWriteFullReport(payload, artifact, scopeInfo.repoRoot, stdoutLimit);

  if (
    findings.length > 0 &&
    env.CREW_WINS_DISABLE !== '1' &&
    (deps.emitWins === true || deps.cli === true || Boolean(env.CREW_CONFIG_DIR))
  ) {
    try {
      emitGateScanWins({
        findings,
        cwd: scopeInfo.repoRoot,
        env,
        artifactPath: fullReportPath,
      });
    } catch { /* best-effort; fail-closed symlink rejection prevents unsafe writes */ }
  }

  return {
    exitCode: status === 'fail' ? 1 : 0,
    fullReportPath,
    payload,
  };
}

function runVariantSearch(options = {}, deps = {}) {
  const env = deps.env || process.env;
  const cwd = deps.cwd || process.cwd();
  const nowDate = deps.now ? new Date(deps.now) : new Date();
  const stdoutLimit = Number.isInteger(deps.maxStdoutBytes) && deps.maxStdoutBytes >= 64
    ? deps.maxStdoutBytes
    : MAX_STDOUT_BYTES - 1;

  const enclave = isEnclaveEnabled(options, env);
  const localOnly = Boolean(options.localOnly);
  const pureNode = Boolean(options.pureNode);
  const failOnFindings = Boolean(options.failOnFindings);
  const langFilter = normalizeLang(options.lang);
  const compiled = compileVariantPattern(options.variant);
  const maxFiles = options.maxFiles !== undefined && options.maxFiles !== null
    ? parseBoundedInt(options.maxFiles, '--max-files', 1, DEFAULT_MAX_FILES)
    : DEFAULT_MAX_FILES;
  const timeoutMs = options.timeoutMs !== undefined && options.timeoutMs !== null
    ? parseBoundedInt(options.timeoutMs, '--timeout-ms', MIN_TOOL_TIMEOUT_MS, MAX_TOOL_TIMEOUT_MS)
    : DEFAULT_TOOL_TIMEOUT_MS;

  const scopeInfo = validateScopePath(options.repo || cwd, options.scope);
  const artifact = validateOutPath(scopeInfo.repoRoot, 'variant', options.out, nowDate, env);

  const { files, stats } = collectScanFiles(scopeInfo, { maxFiles, lang: langFilter });
  const filesByRel = new Map(files.map((f) => [f.rel, f]));
  const presentLangs = new Set(files.map((f) => f.lang));

  const backends = {
    astGrep: pureNode ? 'disabled-pure-node' : 'not-needed',
    pureNodeFallback: false,
  };

  const rawMatches = [];
  const astGrepCoveredLangs = new Set();

  if (!pureNode) {
    const candidateLangs = langFilter
      ? [langFilter]
      : [...presentLangs].filter((l) => Boolean(AST_GREP_LANG_MAP[l]));

    for (const lang of candidateLangs) {
      if (!AST_GREP_LANG_MAP[lang]) continue;
      const qRes = runAstGrepQuery(
        compiled.raw,
        lang,
        scopeInfo.rel,
        { repoRoot: scopeInfo.repoRoot, rootReal: scopeInfo.rootReal, enclave, localOnly, timeoutMs },
        deps
      );
      if (qRes.status === 'tool-missing') {
        backends.astGrep = 'missing-fallback-pure-node';
        break;
      }
      if (qRes.status === 'timeout') {
        backends.astGrep = 'fallback-timeout';
        break;
      }
      if (qRes.status === 'ok') {
        backends.astGrep = 'foundry-bridge';
        astGrepCoveredLangs.add(lang);
        for (const m of qRes.matches) {
          const info = filesByRel.get(m.file);
          if (!info) continue;
          rawMatches.push({
            file: m.file,
            line: m.line,
            column: m.column,
            lang: info.lang,
            snippet: m.snippet,
            engine: 'ast-grep',
          });
        }
      } else {
        // e.g. partial text snippet not valid as standalone tree-sitter AST -> clean pure-Node fallback
        backends.astGrep = `fallback-${qRes.status}`;
      }
    }
  }

  for (const fileInfo of files) {
    if (astGrepCoveredLangs.has(fileInfo.lang)) continue;
    backends.pureNodeFallback = true;
    const source = readRegularFileBounded(
      fileInfo.full,
      MAX_FILE_BYTES,
      fileInfo.rel,
      scopeInfo.repoRoot
    );
    const hits = searchVariantInSource(source, compiled, fileInfo.rel, fileInfo.lang, MAX_FINDINGS - rawMatches.length);
    rawMatches.push(...hits);
    if (rawMatches.length >= MAX_FINDINGS) break;
  }

  const matches = deduplicateAndSortMatches(rawMatches);
  const filesWithMatches = new Set(matches.map((m) => m.file)).size;
  const status = failOnFindings && matches.length > 0 ? 'fail' : 'ok';

  const payload = {
    status,
    mode: 'variant',
    pattern: sanitizeText(compiled.raw, 200),
    scope: scopeInfo.rel || '.',
    ...(langFilter ? { lang: langFilter } : {}),
    enclave,
    pureNode,
    backends,
    summary: {
      totalMatches: matches.length,
      filesMatched: filesWithMatches,
      filesScanned: stats.filesScanned,
      bytesScanned: stats.bytesScanned,
      skippedBinary: stats.skippedBinary,
      skippedVendored: stats.skippedVendored,
      skippedOversized: stats.skippedOversized,
      capped: stats.cappedByMaxFiles || stats.cappedByMaxBytes || rawMatches.length >= MAX_FINDINGS,
    },
    matches,
  };

  const fullReportPath = maybeWriteFullReport(payload, artifact, scopeInfo.repoRoot, stdoutLimit);

  return {
    exitCode: status === 'fail' ? 1 : 0,
    fullReportPath,
    payload,
  };
}

// --- CLI Parsing & Entrypoint ---

function parseCliArgs(argv = []) {
  if (!Array.isArray(argv)) {
    throw new Error('parseCliArgs expected an argv array');
  }

  const parsed = {
    help: false,
    variant: null,
    lang: null,
    gate: 'all',
    scope: null,
    repo: null,
    out: null,
    json: true,
    enclave: false,
    localOnly: false,
    pureNode: false,
    failOnFindings: false,
    maxFiles: DEFAULT_MAX_FILES,
    timeoutMs: DEFAULT_TOOL_TIMEOUT_MS,
  };

  const requireValue = (flag, idx) => {
    if (idx + 1 >= argv.length) {
      throw new Error(`Missing value for ${flag}`);
    }
    return argv[idx + 1];
  };

  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (tok === '-h' || tok === '--help') {
      parsed.help = true;
    } else if (tok === '--variant') {
      parsed.variant = requireValue('--variant', i);
      i += 1;
    } else if (tok.startsWith('--variant=')) {
      parsed.variant = tok.slice('--variant='.length);
    } else if (tok === '--lang') {
      parsed.lang = requireValue('--lang', i);
      i += 1;
    } else if (tok.startsWith('--lang=')) {
      parsed.lang = tok.slice('--lang='.length);
    } else if (tok === '--gate') {
      parsed.gate = requireValue('--gate', i);
      i += 1;
    } else if (tok.startsWith('--gate=')) {
      parsed.gate = tok.slice('--gate='.length);
    } else if (tok === '--scope') {
      parsed.scope = requireValue('--scope', i);
      i += 1;
    } else if (tok.startsWith('--scope=')) {
      parsed.scope = tok.slice('--scope='.length);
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
    } else if (tok === '--max-files') {
      parsed.maxFiles = parseBoundedInt(requireValue('--max-files', i), '--max-files', 1, DEFAULT_MAX_FILES);
      i += 1;
    } else if (tok.startsWith('--max-files=')) {
      parsed.maxFiles = parseBoundedInt(tok.slice('--max-files='.length), '--max-files', 1, DEFAULT_MAX_FILES);
    } else if (tok === '--timeout-ms') {
      parsed.timeoutMs = parseBoundedInt(requireValue('--timeout-ms', i), '--timeout-ms', MIN_TOOL_TIMEOUT_MS, MAX_TOOL_TIMEOUT_MS);
      i += 1;
    } else if (tok.startsWith('--timeout-ms=')) {
      parsed.timeoutMs = parseBoundedInt(tok.slice('--timeout-ms='.length), '--timeout-ms', MIN_TOOL_TIMEOUT_MS, MAX_TOOL_TIMEOUT_MS);
    } else if (tok === '--enclave') {
      parsed.enclave = true;
    } else if (tok === '--local-only') {
      parsed.localOnly = true;
    } else if (tok === '--pure-node' || tok === '--no-tools') {
      parsed.pureNode = true;
    } else if (tok === '--fail-on-findings') {
      parsed.failOnFindings = true;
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
    '  node engine/gate-scan.js [--scope <rel-path>] [--gate safe|fast|all] [--lang <js|ts|py|rs|go|sh>] [--out <path>] [--json]',
    '  node engine/gate-scan.js --variant <pattern> [--lang <js|ts|py|rs|go|sh>] [--scope <rel-path>] [--out <path>] [--json]',
    '',
    'Deterministic structural Safe / Fast@Load gate & repo-wide variant scanner.',
    'Zero third-party deps, zero network I/O, never auto-installs tools.',
    'Delegates to ast-grep (sg) and shellcheck via engine/foundry-bridge.js when installed;',
    'falls back cleanly to a bounded pure-Node static scanner when absent.',
    '',
    'Options:',
    '  --variant <pattern>      Run deterministic repo-wide variant search (literal or $VAR/$$$ pattern)',
    `  --lang <lang>            Restrict scan to language: ${SUPPORTED_LANGS.join(' | ')}`,
    '  --gate <safe|fast|all>   Filter gate scan rules (default: all)',
    '  --scope <rel-path>       Repo-relative file or directory to scan (fail-closed on traversal/symlinks)',
    '  --repo, --cwd <path>     Repository root directory (default: process.cwd())',
    '  --out <path>             Write full untruncated JSON report to path (atomic O_NOFOLLOW)',
    '  --pure-node, --no-tools  Force pure-Node static fallback scanner without invoking local binaries',
    '  --enclave                Pass enclave mode through to foundry-bridge (zero network either way)',
    '  --local-only             Bypass crew Foundry delegation when invoking ast-grep/shellcheck',
    '  --fail-on-findings       Exit 1 if one or more findings/matches are found (default: exit 0)',
    `  --max-files <int>        Cap scanned files (default/max: ${DEFAULT_MAX_FILES})`,
    `  --timeout-ms <int>       Subprocess timeout in ms (default: ${DEFAULT_TOOL_TIMEOUT_MS})`,
    '  --json                   Emit compact JSON output (default; <= 8192 UTF-8 bytes)',
    '  -h, --help               Show this help message',
    '',
    'Exit codes: 0 = ok, 1 = validation/security error or --fail-on-findings hit',
  ].join('\n');
}

function runScan(argv, deps = {}) {
  const opts = parseCliArgs(argv);
  if (opts.help) {
    return { exitCode: 0, text: formatHelp() + '\n' };
  }
  if (opts.variant !== null) {
    return runVariantSearch(opts, deps);
  }
  return runGateScan(opts, deps);
}

function main(argv = process.argv.slice(2)) {
  try {
    const result = runScan(argv, { cli: true });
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
  DEFAULT_MAX_FILES,
  MAX_FILE_BYTES,
  MAX_TOTAL_BYTES,
  MAX_FINDINGS,
  SUPPORTED_LANGS,
  GATE_RULES,
  normalizeLang,
  normalizeGateFilter,
  validateScopePath,
  validateOutPath,
  collectScanFiles,
  stripCommentsAndExtractLiterals,
  compileVariantPattern,
  scanSourcePureNode,
  scanShellPureNode,
  searchVariantInSource,
  parseAstGrepJsonOutput,
  parseShellcheckJsonOutput,
  capCompactJson,
  parseCliArgs,
  formatHelp,
  runGateScan,
  runVariantSearch,
  runScan,
};

if (require.main === module) {
  main();
}
