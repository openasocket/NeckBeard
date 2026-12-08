#!/usr/bin/env node
'use strict';

// Cross-platform (Windows, macOS, Linux) auto-discovery installer & updater for NeckBeard.
// Finds all installed local AI coding agent harnesses compatible with NeckBeard (Claude Code,
// Codex, GitHub Copilot CLI, Grok CLI, Antigravity CLI, Gemini CLI, Pi, Oh My Pi, OpenCode,
// Kilo Code, Cursor), updates their plugins/caches to the current NeckBeard release, registers
// NeckBeard in the Crew Registry, and hands off dashboards and CLI status/config bars to CrewFlashMob.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { migrateCodexConfig } = require('./codex-config');
const { syncCursorHarness, mergeCursorHooksJson } = require('./cursor-sync');
const {
  assertNotSymlinkIfExists,
  assertNoAncestorSymlinks,
  assertNoSymlinksInTree,
  readRegularFileBounded,
  readJsonObjectBounded,
  isPlainObject,
  writeAtomicNoFollow,
  appendNoFollow,
  copyTreeSafe,
  filterWindowsPathext,
  assertSafeWindowsCmdArg,
  getHomeDir,
} = require('../lib/fs-safe');
const {
  getCrewConfigDir,
  getPersonasRegistryDir,
  getPresenceLogPath,
  validatePersonaDescriptor,
} = require('../hooks/ensemble');
const {
  normalizeToolingMode,
  resolveToolingInstallOptions,
  persistToolingConfig,
} = require('../hooks/tooling');
const {
  normalizeAntigravityMode,
  resolveAntigravityMode,
  applyAntigravityPluginMode,
  syncAntigravityGlobalRule,
} = require('./antigravity-mode');

const ROOT = path.resolve(__dirname, '..');
const REPO_SLUG = 'openasocket/NeckBeard';
const REPO_URL = 'https://github.com/openasocket/NeckBeard';
const PERSONA_MANIFEST_FILE = path.join(ROOT, 'crew-persona.json');
const MAX_PRESENCE_LINE_BYTES = 4096;
const MAX_CONFIG_BYTES = 1024 * 1024; // 1 MiB
const MAX_MANIFEST_BYTES = 256 * 1024; // 256 KiB

const SUPPORTED_HARNESSES = Object.freeze([
  'claude',
  'codex',
  'copilot',
  'grok',
  'antigravity',
  'gemini',
  'pi',
  'opencode',
  'cursor',
]);

const HARNESS_ALLOWLIST = new Set(SUPPORTED_HARNESSES);

const HARNESS_LABELS = Object.freeze({
  claude: 'Claude Code',
  codex: 'OpenAI Codex',
  copilot: 'GitHub Copilot CLI',
  grok: 'Grok CLI',
  antigravity: 'Antigravity CLI',
  gemini: 'Gemini CLI',
  pi: 'Pi / Oh My Pi',
  opencode: 'OpenCode / Kilo',
  cursor: 'Cursor',
});

const SYNC_ITEMS = [
  'AGENTS.md',
  'README.md',
  'INSTALL.md',
  'SPEC.md',
  'LICENSE',
  'crew-persona.json',
  'package.json',
  'plugin.json',
  'gemini-extension.json',
  'lib',
  'engine',
  '.crew',
  '.claude-plugin',
  '.cursor-plugin',
  'rules',
  '.codex-plugin',
  '.github',
  '.grok-plugin',
  '.opencode',
  'pi-extension',
  'agents',
  'skills',
  'hooks',
  'assets',
  'docs',
];

function pathExistsOrSymlink(targetPath) {
  try {
    fs.lstatSync(targetPath);
    return true;
  } catch (err) {
    if (err && err.code === 'ENOENT') return false;
    return fs.existsSync(targetPath);
  }
}

function readCurrentVersion() {
  try {
    const pkg = readJsonObjectBounded(path.join(ROOT, 'package.json'), MAX_MANIFEST_BYTES, 'package.json');
    return typeof pkg.version === 'string' && pkg.version.trim() ? pkg.version.trim() : '0.3.0';
  } catch {
    return '0.3.0';
  }
}

function findBinaryOnPath(binaryName, env = process.env, options = {}) {
  if (typeof binaryName !== 'string' || !binaryName.trim()) return null;
  const platform = (options && options.platform) || process.platform;
  const isWin = platform === 'win32';
  const home = getHomeDir(env);
  const pathSep = isWin ? ';' : ':';
  const rawDirs = (env.PATH || '').split(pathSep).filter(Boolean);
  const extraDirs = isWin
    ? [
        path.join(home, '.grok', 'bin'),
        path.join(home, 'AppData', 'Roaming', 'npm'),
        path.join(home, 'AppData', 'Local', 'Programs'),
      ]
    : [
        path.join(home, '.grok', 'bin'),
        path.join(home, '.local', 'bin'),
        '/opt/homebrew/bin',
        '/usr/local/bin',
      ];
  const searchDirs = [...new Set([...rawDirs, ...extraDirs])];
  const exts = isWin ? filterWindowsPathext(env.PATHEXT) : [''];

  for (const dir of searchDirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, isWin ? `${binaryName}${ext}` : binaryName);
      try {
        const st = fs.statSync(candidate);
        if (!st.isFile()) continue;
        if (!isWin) {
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

function buildWindowsCmdInvocation(binPath, args = [], env = process.env) {
  if (typeof binPath !== 'string' || !binPath.trim()) {
    throw new Error('Invalid Windows command path: expected non-empty string');
  }
  if (!Array.isArray(args)) {
    throw new Error('Invalid Windows command arguments: expected array');
  }
  assertSafeWindowsCmdArg(binPath, 'Windows command path');
  for (let i = 0; i < args.length; i += 1) {
    assertSafeWindowsCmdArg(args[i], `Windows command argument[${i}]`);
  }
  const command = (env && (env.ComSpec || env.COMSPEC)) || 'cmd.exe';
  const commandLine = '"' + [binPath, ...args].map((s) => '"' + s + '"').join(' ') + '"';
  return {
    command,
    args: ['/d', '/s', '/c', commandLine],
  };
}

function runCliSafe(binPath, args, env = process.env, timeoutMs = 25000, options = {}) {
  if (typeof binPath !== 'string' || !binPath.trim() || !Array.isArray(args)) {
    return { ok: false, status: -1, stdout: '', stderr: 'invalid command' };
  }
  const platform = (options && options.platform) || process.platform;
  const cwd = (options && options.cwd) || ROOT;
  const isWinCmd = platform === 'win32' && /\.(cmd|bat)$/i.test(binPath);
  let res;
  if (isWinCmd) {
    let inv;
    try {
      inv = buildWindowsCmdInvocation(binPath, args, env);
    } catch (err) {
      return { ok: false, status: 1, stdout: '', stderr: err.message };
    }
    res = spawnSync(inv.command, inv.args, {
      cwd,
      env,
      encoding: 'utf8',
      timeout: timeoutMs,
      shell: false,
      windowsVerbatimArguments: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } else {
    res = spawnSync(binPath, args, {
      cwd,
      env,
      encoding: 'utf8',
      timeout: timeoutMs,
      shell: false,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  }
  return {
    ok: res.status === 0,
    status: res.status ?? -1,
    stdout: String(res.stdout || '').trim(),
    stderr: String(res.stderr || '').trim(),
  };
}

function createSyncFilter(srcRoot) {
  const resolvedSrc = path.resolve(srcRoot);
  return function syncFilter(srcPath) {
    if (path.basename(srcPath) === '.DS_Store') return false;
    const rel = path.relative(resolvedSrc, srcPath);
    if (!rel) return true;
    const norm = rel.split(path.sep).join('/');
    if (norm === '.crew/flashmob' || norm.startsWith('.crew/flashmob/')) return false;
    if (norm === '.github/workflows' || norm.startsWith('.github/workflows/')) return false;
    if (norm.startsWith('assets/') && /\.png$/i.test(norm)) return false;
    return true;
  };
}

function copyTreeFiltered(srcRoot, destDir, label = 'plugin sync directory') {
  const filter = createSyncFilter(srcRoot);
  return copyTreeSafe(srcRoot, destDir, {
    items: SYNC_ITEMS,
    filter,
    label,
  });
}

function getLatestCommitSha(env = process.env) {
  const gitBin = findBinaryOnPath('git', env);
  if (!gitBin) return '';
  const res = runCliSafe(gitBin, ['rev-parse', 'HEAD'], env, 5000);
  return res.ok ? res.stdout.slice(0, 40) : '';
}

function tryAutoPull(gitBin, repoDir, env = process.env) {
  if (!gitBin) {
    return { attempted: false, pulled: false, skipped: true, reason: 'git_not_found' };
  }
  if (!repoDir || !fs.existsSync(path.join(repoDir, '.git'))) {
    return { attempted: false, pulled: false, skipped: true, reason: 'not_a_git_repo' };
  }

  const branchRes = runCliSafe(gitBin, ['rev-parse', '--abbrev-ref', 'HEAD'], env, 5000, { cwd: repoDir });
  if (!branchRes.ok || branchRes.stdout !== 'main') {
    return {
      attempted: false,
      pulled: false,
      skipped: true,
      reason: 'non_main_branch',
      branch: branchRes.ok ? branchRes.stdout : null,
    };
  }

  const remoteRes = runCliSafe(gitBin, ['remote', 'get-url', 'origin'], env, 5000, { cwd: repoDir });
  if (!remoteRes.ok || !remoteRes.stdout) {
    return {
      attempted: false,
      pulled: false,
      skipped: true,
      reason: 'missing_origin_remote',
      branch: 'main',
    };
  }

  const statusRes = runCliSafe(gitBin, ['status', '--porcelain'], env, 5000, { cwd: repoDir });
  if (!statusRes.ok || statusRes.stdout !== '') {
    return {
      attempted: false,
      pulled: false,
      skipped: true,
      reason: 'dirty_worktree',
      branch: 'main',
    };
  }

  const pullRes = runCliSafe(gitBin, ['pull', '--ff-only', 'origin', 'main', '--tags'], env, 15000, { cwd: repoDir });
  if (!pullRes.ok) {
    return {
      attempted: true,
      pulled: false,
      skipped: false,
      reason: 'pull_failed',
      branch: 'main',
      status: pullRes.status,
      error: pullRes.stderr || pullRes.stdout || `git pull exited with status ${pullRes.status}`,
    };
  }

  return {
    attempted: true,
    pulled: true,
    skipped: false,
    reason: 'pulled',
    branch: 'main',
    stdout: pullRes.stdout,
  };
}

// ---------------------------------------------------------------------------
// Character-level TOML scanning helpers (Grok [plugins].enabled & Codex TOML)
// ---------------------------------------------------------------------------

function skipHorizontalWs(text, pos) {
  let i = pos;
  while (i < text.length && (text[i] === ' ' || text[i] === '\t' || text[i] === '\r')) {
    i += 1;
  }
  return i;
}

function skipWsAndComments(text, pos) {
  let i = pos;
  while (i < text.length) {
    const ch = text[i];
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
      i += 1;
      continue;
    }
    if (ch === '#') {
      while (i < text.length && text[i] !== '\n') i += 1;
      continue;
    }
    break;
  }
  return i;
}

function skipToAfterLineEnd(text, pos) {
  let i = pos;
  while (i < text.length && text[i] !== '\n') i += 1;
  if (i < text.length && text[i] === '\n') i += 1;
  return i;
}

function parseTomlBasicString(text, pos, label = 'TOML') {
  if (text.startsWith('"""', pos)) {
    let i = pos + 3;
    if (text[i] === '\r' && text[i + 1] === '\n') i += 2;
    else if (text[i] === '\n') i += 1;
    let out = '';
    while (i < text.length) {
      if (text.startsWith('"""', i)) {
        return { value: out, nextIndex: i + 3 };
      }
      const ch = text[i];
      if (ch === '\\') {
        i += 1;
        if (i >= text.length) throw new Error(`Unterminated multiline basic string in ${label}`);
        if (text[i] === ' ' || text[i] === '\t' || text[i] === '\r' || text[i] === '\n') {
          while (i < text.length && (text[i] === ' ' || text[i] === '\t' || text[i] === '\r' || text[i] === '\n')) {
            i += 1;
          }
          continue;
        }
        const esc = decodeTomlEscape(text, i, label);
        out += esc.value;
        i = esc.nextIndex;
        continue;
      }
      out += ch;
      i += 1;
    }
    throw new Error(`Unterminated multiline basic string in ${label}`);
  }

  let i = pos + 1;
  let out = '';
  while (i < text.length) {
    const ch = text[i];
    if (ch === '"') {
      return { value: out, nextIndex: i + 1 };
    }
    if (ch === '\n' || ch === '\r') {
      throw new Error(`Unterminated basic string in ${label}`);
    }
    if (ch === '\\') {
      i += 1;
      if (i >= text.length) throw new Error(`Unterminated basic string escape in ${label}`);
      const esc = decodeTomlEscape(text, i, label);
      out += esc.value;
      i = esc.nextIndex;
      continue;
    }
    out += ch;
    i += 1;
  }
  throw new Error(`Unterminated basic string in ${label}`);
}

function decodeTomlEscape(text, pos, label) {
  const ch = text[pos];
  switch (ch) {
    case '"': return { value: '"', nextIndex: pos + 1 };
    case '\\': return { value: '\\', nextIndex: pos + 1 };
    case 'b': return { value: '\b', nextIndex: pos + 1 };
    case 'f': return { value: '\f', nextIndex: pos + 1 };
    case 'n': return { value: '\n', nextIndex: pos + 1 };
    case 'r': return { value: '\r', nextIndex: pos + 1 };
    case 't': return { value: '\t', nextIndex: pos + 1 };
    case 'u': {
      const hex = text.slice(pos + 1, pos + 5);
      if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
        throw new Error(`Invalid \\u escape sequence in ${label}`);
      }
      const code = parseInt(hex, 16);
      if (code >= 0xd800 && code <= 0xdfff) {
        throw new Error(`Invalid surrogate \\u escape in ${label}`);
      }
      return { value: String.fromCodePoint(code), nextIndex: pos + 5 };
    }
    case 'U': {
      const hex = text.slice(pos + 1, pos + 9);
      if (!/^[0-9a-fA-F]{8}$/.test(hex)) {
        throw new Error(`Invalid \\U escape sequence in ${label}`);
      }
      const code = parseInt(hex, 16);
      if (code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) {
        throw new Error(`Invalid Unicode scalar value in ${label}`);
      }
      return { value: String.fromCodePoint(code), nextIndex: pos + 9 };
    }
    default:
      throw new Error(`Invalid escape sequence \\${ch} in ${label}`);
  }
}

function parseTomlLiteralString(text, pos, label = 'TOML') {
  if (text.startsWith("'''", pos)) {
    let i = pos + 3;
    if (text[i] === '\r' && text[i + 1] === '\n') i += 2;
    else if (text[i] === '\n') i += 1;
    const end = text.indexOf("'''", i);
    if (end === -1) throw new Error(`Unterminated multiline literal string in ${label}`);
    return { value: text.slice(i, end), nextIndex: end + 3 };
  }

  let i = pos + 1;
  while (i < text.length) {
    const ch = text[i];
    if (ch === "'") {
      return { value: text.slice(pos + 1, i), nextIndex: i + 1 };
    }
    if (ch === '\n' || ch === '\r') {
      throw new Error(`Unterminated literal string in ${label}`);
    }
    i += 1;
  }
  throw new Error(`Unterminated literal string in ${label}`);
}

function parseTomlDottedKey(text, pos) {
  let p = pos;
  const segments = [];
  while (p < text.length) {
    p = skipHorizontalWs(text, p);
    if (p >= text.length || text[p] === '\n' || text[p] === '\r') return null;
    if (text[p] === '"') {
      try {
        const res = parseTomlBasicString(text, p, 'TOML key');
        segments.push(res.value);
        p = res.nextIndex;
      } catch {
        return null;
      }
    } else if (text[p] === "'") {
      try {
        const res = parseTomlLiteralString(text, p, 'TOML key');
        segments.push(res.value);
        p = res.nextIndex;
      } catch {
        return null;
      }
    } else {
      const start = p;
      while (p < text.length && /[A-Za-z0-9_-]/.test(text[p])) p += 1;
      if (p === start) return null;
      segments.push(text.slice(start, p));
    }
    p = skipHorizontalWs(text, p);
    if (text[p] === '.') {
      p += 1;
      continue;
    }
    break;
  }
  if (segments.length === 0) return null;
  return { segments, nextIndex: p };
}

function parseTomlTableHeader(text, pos) {
  let p = skipHorizontalWs(text, pos);
  if (text[p] !== '[') return null;
  const isArrayTable = text[p + 1] === '[';
  p += isArrayTable ? 2 : 1;

  const keyRes = parseTomlDottedKey(text, p);
  if (!keyRes) return null;
  p = skipHorizontalWs(text, keyRes.nextIndex);

  const closeToken = isArrayTable ? ']]' : ']';
  if (!text.startsWith(closeToken, p)) return null;
  p += closeToken.length;
  p = skipHorizontalWs(text, p);

  if (p < text.length && text[p] !== '\n' && text[p] !== '#') {
    return null;
  }
  const nextIndex = skipToAfterLineEnd(text, p);
  return {
    isArrayTable,
    segments: keyRes.segments,
    nextIndex,
  };
}

function skipTomlValue(text, pos) {
  let p = skipHorizontalWs(text, pos);
  if (p >= text.length || text[p] === '\n') {
    return skipToAfterLineEnd(text, p);
  }
  if (text.startsWith('"""', p)) {
    p += 3;
    while (p < text.length) {
      if (text.startsWith('"""', p)) {
        p += 3;
        break;
      }
      if (text[p] === '\\') {
        p += 2;
        continue;
      }
      p += 1;
    }
    return skipToAfterLineEnd(text, p);
  }
  if (text.startsWith("'''", p)) {
    const end = text.indexOf("'''", p + 3);
    p = end === -1 ? text.length : end + 3;
    return skipToAfterLineEnd(text, p);
  }
  if (text[p] === '[') {
    let depth = 1;
    p += 1;
    while (p < text.length && depth > 0) {
      const ch = text[p];
      if (ch === '#') {
        while (p < text.length && text[p] !== '\n') p += 1;
        continue;
      }
      if (text.startsWith('"""', p)) {
        p += 3;
        while (p < text.length && !text.startsWith('"""', p)) {
          p += text[p] === '\\' ? 2 : 1;
        }
        p = Math.min(text.length, p + 3);
        continue;
      }
      if (text.startsWith("'''", p)) {
        const end = text.indexOf("'''", p + 3);
        p = end === -1 ? text.length : end + 3;
        continue;
      }
      if (ch === '"') {
        p += 1;
        while (p < text.length && text[p] !== '"' && text[p] !== '\n') {
          p += text[p] === '\\' ? 2 : 1;
        }
        if (p < text.length && text[p] === '"') p += 1;
        continue;
      }
      if (ch === "'") {
        p += 1;
        while (p < text.length && text[p] !== "'" && text[p] !== '\n') p += 1;
        if (p < text.length && text[p] === "'") p += 1;
        continue;
      }
      if (ch === '[') depth += 1;
      else if (ch === ']') depth -= 1;
      p += 1;
    }
    return skipToAfterLineEnd(text, p);
  }
  return skipToAfterLineEnd(text, p);
}

function parseTomlStringArrayStatement(text, valueStart, label) {
  let p = skipHorizontalWs(text, valueStart);
  if (p >= text.length || text[p] !== '[') {
    throw new Error(`Invalid ${label}: expected TOML string array starting with "["`);
  }
  p += 1;
  const items = [];

  while (true) {
    p = skipWsAndComments(text, p);
    if (p >= text.length) {
      throw new Error(`Unclosed array in ${label}: missing closing "]"`);
    }
    if (text[p] === ']') {
      p += 1;
      break;
    }
    let parsed;
    if (text[p] === '"') {
      parsed = parseTomlBasicString(text, p, label);
    } else if (text[p] === "'") {
      parsed = parseTomlLiteralString(text, p, label);
    } else {
      throw new Error(`Invalid item in ${label}: expected string element`);
    }
    items.push(parsed.value);
    p = skipWsAndComments(text, parsed.nextIndex);
    if (p >= text.length) {
      throw new Error(`Unclosed array in ${label}: missing closing "]"`);
    }
    if (text[p] === ',') {
      p += 1;
      continue;
    }
    if (text[p] === ']') {
      p += 1;
      break;
    }
    throw new Error(`Unexpected token in ${label}: expected "," or "]"`);
  }

  p = skipHorizontalWs(text, p);
  if (p < text.length && text[p] === '#') {
    while (p < text.length && text[p] !== '\n') p += 1;
  } else if (p < text.length && text[p] !== '\n') {
    throw new Error(`Unexpected trailing token after array in ${label}`);
  }

  let hadNewline = false;
  if (p < text.length && text[p] === '\n') {
    hadNewline = true;
    p += 1;
  }

  return { items, end: p, hadNewline };
}

// Safely merges a validated plugin ID (^[a-z0-9-]+$) into the single `[plugins]` `enabled = [...]`
// array in Grok's config.toml using a character-level TOML scanner. Fails closed on malformed or
// non-array `enabled` values inside `[plugins]`.
function mergeGrokEnabledPluginsToml(tomlContent, pluginId) {
  const safeId = String(pluginId || '').trim();
  if (!/^[a-z0-9-]+$/.test(safeId)) {
    throw new Error(`Invalid Grok plugin ID "${safeId}": must match ^[a-z0-9-]+$`);
  }
  const text = String(tomlContent || '');
  const enabledSpans = [];
  let hasPluginsSection = false;
  let inPlugins = false;
  let pluginsInsertPos = -1;

  let pos = 0;
  while (pos < text.length) {
    const lineStart = pos;
    const p = skipHorizontalWs(text, pos);

    if (p >= text.length) break;
    if (text[p] === '\n') {
      pos = p + 1;
      continue;
    }
    if (text[p] === '#') {
      pos = skipToAfterLineEnd(text, p);
      if (inPlugins) pluginsInsertPos = pos;
      continue;
    }

    const header = parseTomlTableHeader(text, lineStart);
    if (header) {
      inPlugins = !header.isArrayTable && header.segments.length === 1 && header.segments[0] === 'plugins';
      if (inPlugins) {
        hasPluginsSection = true;
        if (pluginsInsertPos === -1) pluginsInsertPos = header.nextIndex;
      }
      pos = header.nextIndex;
      continue;
    }

    const keyRes = parseTomlDottedKey(text, p);
    if (keyRes) {
      const eqPos = skipHorizontalWs(text, keyRes.nextIndex);
      if (eqPos < text.length && text[eqPos] === '=') {
        if (inPlugins && keyRes.segments.length === 1 && keyRes.segments[0] === 'enabled') {
          const parsedArray = parseTomlStringArrayStatement(
            text,
            eqPos + 1,
            '[plugins].enabled in Grok config.toml'
          );
          enabledSpans.push({
            start: lineStart,
            end: parsedArray.end,
            items: parsedArray.items,
            hadNewline: parsedArray.hadNewline,
          });
          pos = parsedArray.end;
          pluginsInsertPos = pos;
          continue;
        }
        pos = skipTomlValue(text, eqPos + 1);
        if (inPlugins) pluginsInsertPos = pos;
        continue;
      }
    }

    pos = skipToAfterLineEnd(text, p);
    if (inPlugins) pluginsInsertPos = pos;
  }

  const collected = new Set();
  for (const span of enabledSpans) {
    for (const item of span.items) {
      const clean = String(item).trim();
      if (clean) collected.add(clean);
    }
  }
  collected.add(safeId);
  const formattedArray = `enabled = [${[...collected].map((item) => JSON.stringify(item)).join(', ')}]`;

  if (!hasPluginsSection) {
    if (text.trim().length === 0) {
      return `[plugins]\n${formattedArray}\n`;
    }
    return `${text.trimEnd()}\n\n[plugins]\n${formattedArray}\n`;
  }

  if (enabledSpans.length > 0) {
    let out = '';
    let cursor = 0;
    for (let i = 0; i < enabledSpans.length; i += 1) {
      const span = enabledSpans[i];
      out += text.slice(cursor, span.start);
      if (i === 0) {
        out += formattedArray + (span.hadNewline ? '\n' : '');
      }
      cursor = span.end;
    }
    out += text.slice(cursor);
    return out;
  }

  const insertAt = pluginsInsertPos >= 0 ? pluginsInsertPos : text.length;
  const needsLeadingNl = insertAt > 0 && text[insertAt - 1] !== '\n';
  return text.slice(0, insertAt) + (needsLeadingNl ? '\n' : '') + formattedArray + '\n' + text.slice(insertAt);
}

function mergeCodexConfigToml(existingToml, { removePonytail = true, repoUrl = REPO_URL } = {}) {
  const text = String(existingToml || '');
  let currentSection = null;
  let hasMarketplace = false;
  let hasNeckbeardPlugin = false;
  let neckbeardHasEnabled = false;
  let neckbeardInsertPos = -1;
  let disabledPonytail = false;
  const edits = [];

  let pos = 0;
  while (pos < text.length) {
    const lineStart = pos;
    const p = skipHorizontalWs(text, pos);

    if (p >= text.length) break;
    if (text[p] === '\n') {
      pos = p + 1;
      continue;
    }
    if (text[p] === '#') {
      pos = skipToAfterLineEnd(text, p);
      if (currentSection === 'neckbeard') neckbeardInsertPos = pos;
      continue;
    }

    const header = parseTomlTableHeader(text, lineStart);
    if (header) {
      if (!header.isArrayTable && header.segments.length === 2 && header.segments[0] === 'marketplaces' && header.segments[1] === 'neckbeard') {
        hasMarketplace = true;
        currentSection = 'marketplace';
      } else if (!header.isArrayTable && header.segments.length === 2 && header.segments[0] === 'plugins' && header.segments[1] === 'neckbeard@neckbeard') {
        hasNeckbeardPlugin = true;
        currentSection = 'neckbeard';
        if (neckbeardInsertPos === -1) neckbeardInsertPos = header.nextIndex;
      } else if (!header.isArrayTable && header.segments.length === 2 && header.segments[0] === 'plugins' && header.segments[1] === 'ponytail@ponytail') {
        currentSection = 'ponytail';
      } else {
        currentSection = null;
      }
      pos = header.nextIndex;
      continue;
    }

    const keyRes = parseTomlDottedKey(text, p);
    if (keyRes) {
      const eqPos = skipHorizontalWs(text, keyRes.nextIndex);
      if (eqPos < text.length && text[eqPos] === '=') {
        if ((currentSection === 'ponytail' || currentSection === 'neckbeard') && keyRes.segments.length === 1 && keyRes.segments[0] === 'enabled') {
          const valStart = skipHorizontalWs(text, eqPos + 1);
          let valEnd = valStart;
          while (valEnd < text.length && /[A-Za-z0-9_-]/.test(text[valEnd])) valEnd += 1;
          const token = text.slice(valStart, valEnd);
          const afterVal = skipHorizontalWs(text, valEnd);
          const cleanBoundary = afterVal >= text.length || text[afterVal] === '\n' || text[afterVal] === '#';
          if (currentSection === 'neckbeard') {
            neckbeardHasEnabled = true;
            if (cleanBoundary && token === 'false') {
              edits.push({ start: valStart, end: valEnd, replacement: 'true' });
            }
          } else if (currentSection === 'ponytail' && removePonytail && cleanBoundary && token === 'true') {
            edits.push({ start: valStart, end: valEnd, replacement: 'false' });
            disabledPonytail = true;
          }
        }
        pos = skipTomlValue(text, eqPos + 1);
        if (currentSection === 'neckbeard') neckbeardInsertPos = pos;
        continue;
      }
    }

    pos = skipToAfterLineEnd(text, p);
    if (currentSection === 'neckbeard') neckbeardInsertPos = pos;
  }

  let out = text;
  let changed = false;

  if (edits.length > 0) {
    let built = '';
    let cursor = 0;
    for (const edit of edits) {
      built += out.slice(cursor, edit.start) + edit.replacement;
      cursor = edit.end;
    }
    built += out.slice(cursor);
    out = built;
    changed = true;
  }

  if (hasNeckbeardPlugin && !neckbeardHasEnabled) {
    // Recompute insertion offset adjusted by earlier inline edits before neckbeardInsertPos
    let delta = 0;
    for (const edit of edits) {
      if (edit.end <= neckbeardInsertPos) {
        delta += edit.replacement.length - (edit.end - edit.start);
      }
    }
    const insertAt = Math.max(0, Math.min(out.length, neckbeardInsertPos + delta));
    const needsLeadingNl = insertAt > 0 && out[insertAt - 1] !== '\n';
    out = out.slice(0, insertAt) + (needsLeadingNl ? '\n' : '') + 'enabled = true\n' + out.slice(insertAt);
    changed = true;
  }

  if (!hasMarketplace) {
    const block = `[marketplaces.neckbeard]\nsource_type = "git"\nsource = "${repoUrl}.git"\n`;
    out = out.trim().length === 0 ? block : `${out.trimEnd()}\n\n${block}`;
    changed = true;
  }

  if (!hasNeckbeardPlugin) {
    const block = '[plugins."neckbeard@neckbeard"]\nenabled = true\n';
    out = out.trim().length === 0 ? block : `${out.trimEnd()}\n\n${block}`;
    changed = true;
  }

  return { content: out, changed, disabledPonytail };
}

// ---------------------------------------------------------------------------
// Per-harness sync functions
// ---------------------------------------------------------------------------

function syncClaudeCode(binPath, home, version, commitSha, opts) {
  const claudeRoot = opts.env.CLAUDE_CONFIG_DIR || path.join(home, '.claude');
  const pluginsRoot = path.join(claudeRoot, 'plugins');
  const hasDir = pathExistsOrSymlink(claudeRoot);
  if (!binPath && !hasDir) {
    return { id: 'claude', harness: HARNESS_LABELS.claude, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return { id: 'claude', harness: HARNESS_LABELS.claude, detected: true, binary: binPath || claudeRoot, action: `would update to v${version}` };
  }

  assertNoAncestorSymlinks(claudeRoot, 'Claude config directory');
  assertNoAncestorSymlinks(pluginsRoot, 'Claude plugins directory');
  const mpDir = path.join(pluginsRoot, 'marketplaces', 'neckbeard');
  const cacheParent = path.join(pluginsRoot, 'cache', 'neckbeard', 'neckbeard');
  const targetCacheDir = path.join(cacheParent, version);
  const knownMpFile = path.join(pluginsRoot, 'known_marketplaces.json');
  const installedFile = path.join(pluginsRoot, 'installed_plugins.json');
  const settingsFile = path.join(claudeRoot, 'settings.json');

  // Pre-flight symlink & config validation BEFORE invoking external CLI so it cannot follow planted symlinks.
  assertNoSymlinksInTree(mpDir, 'Claude marketplace directory');
  assertNoSymlinksInTree(targetCacheDir, 'Claude plugin cache directory');
  const preKnownStat = assertNotSymlinkIfExists(knownMpFile, 'Claude known_marketplaces.json');
  if (preKnownStat) readJsonObjectBounded(knownMpFile, MAX_CONFIG_BYTES, 'Claude known_marketplaces.json');
  const preInstalledStat = assertNotSymlinkIfExists(installedFile, 'Claude installed_plugins.json');
  if (preInstalledStat) {
    const preInstalled = readJsonObjectBounded(installedFile, MAX_CONFIG_BYTES, 'Claude installed_plugins.json');
    if ('plugins' in preInstalled && !isPlainObject(preInstalled.plugins)) {
      throw new Error('Expected plain object for plugins in Claude installed_plugins.json');
    }
  }
  const preSettingsStat = assertNotSymlinkIfExists(settingsFile, 'Claude settings.json');
  if (preSettingsStat) {
    const preSettings = readJsonObjectBounded(settingsFile, MAX_CONFIG_BYTES, 'Claude settings.json');
    if ('enabledPlugins' in preSettings && !isPlainObject(preSettings.enabledPlugins)) {
      throw new Error('Expected plain object for enabledPlugins in Claude settings.json');
    }
    if ('extraKnownMarketplaces' in preSettings && !isPlainObject(preSettings.extraKnownMarketplaces)) {
      throw new Error('Expected plain object for extraKnownMarketplaces in Claude settings.json');
    }
  }

  const actions = [];
  if (binPath) {
    runCliSafe(binPath, ['plugin', 'marketplace', 'add', REPO_SLUG], opts.env);
    runCliSafe(binPath, ['plugin', 'marketplace', 'update', 'neckbeard'], opts.env);
    const up = runCliSafe(binPath, ['plugin', 'update', 'neckbeard@neckbeard'], opts.env);
    if (!up.ok) {
      runCliSafe(binPath, ['plugin', 'install', 'neckbeard@neckbeard'], opts.env);
    }
    actions.push('CLI updated');
  }

  fs.mkdirSync(pluginsRoot, { recursive: true });
  copyTreeFiltered(ROOT, mpDir, 'Claude marketplace directory');
  copyTreeFiltered(ROOT, targetCacheDir, 'Claude plugin cache directory');

  if (fs.existsSync(cacheParent)) {
    assertNoAncestorSymlinks(cacheParent, 'Claude plugin cache parent');
    for (const sub of fs.readdirSync(cacheParent)) {
      if (sub === version) continue;
      const subPath = path.join(cacheParent, sub);
      const st = fs.lstatSync(subPath);
      if (!st.isSymbolicLink() && st.isDirectory()) {
        fs.rmSync(subPath, { recursive: true, force: true });
      }
    }
  }

  const nowIso = new Date().toISOString();

  const knownMpStat = assertNotSymlinkIfExists(knownMpFile, 'Claude known_marketplaces.json');
  const known = knownMpStat
    ? readJsonObjectBounded(knownMpFile, MAX_CONFIG_BYTES, 'Claude known_marketplaces.json')
    : {};
  known.neckbeard = {
    source: { source: 'github', repo: REPO_SLUG },
    installLocation: mpDir,
    lastUpdated: nowIso,
  };
  writeAtomicNoFollow(knownMpFile, JSON.stringify(known, null, 2) + '\n', 'Claude known_marketplaces.json', 0o600);

  const installedStat = assertNotSymlinkIfExists(installedFile, 'Claude installed_plugins.json');
  const data = installedStat
    ? readJsonObjectBounded(installedFile, MAX_CONFIG_BYTES, 'Claude installed_plugins.json')
    : { version: 2, plugins: {} };
  if ('plugins' in data && !isPlainObject(data.plugins)) {
    throw new Error('Expected plain object for plugins in Claude installed_plugins.json');
  }
  if (!('plugins' in data)) data.plugins = {};
  const prevList = data.plugins['neckbeard@neckbeard'];
  const prevEntry = Array.isArray(prevList) && isPlainObject(prevList[0]) ? prevList[0] : null;
  data.plugins['neckbeard@neckbeard'] = [
    {
      scope: (prevEntry && prevEntry.scope) || 'user',
      installPath: targetCacheDir,
      version,
      installedAt: (prevEntry && prevEntry.installedAt) || nowIso,
      lastUpdated: nowIso,
      ...(commitSha ? { gitCommitSha: commitSha } : {}),
    },
  ];
  if (opts.removePonytail && 'ponytail@ponytail' in data.plugins) {
    delete data.plugins['ponytail@ponytail'];
  }
  writeAtomicNoFollow(installedFile, JSON.stringify(data, null, 2) + '\n', 'Claude installed_plugins.json', 0o600);

  const settingsStat = assertNotSymlinkIfExists(settingsFile, 'Claude settings.json');
  const s = settingsStat
    ? readJsonObjectBounded(settingsFile, MAX_CONFIG_BYTES, 'Claude settings.json')
    : {};
  if ('enabledPlugins' in s && !isPlainObject(s.enabledPlugins)) {
    throw new Error('Expected plain object for enabledPlugins in Claude settings.json');
  }
  if ('extraKnownMarketplaces' in s && !isPlainObject(s.extraKnownMarketplaces)) {
    throw new Error('Expected plain object for extraKnownMarketplaces in Claude settings.json');
  }
  if (!('enabledPlugins' in s)) s.enabledPlugins = {};
  if (!('extraKnownMarketplaces' in s)) s.extraKnownMarketplaces = {};
  s.enabledPlugins['neckbeard@neckbeard'] = true;
  s.extraKnownMarketplaces.neckbeard = {
    source: { source: 'github', repo: REPO_SLUG },
  };
  if (opts.removePonytail && 'ponytail@ponytail' in s.enabledPlugins) {
    s.enabledPlugins['ponytail@ponytail'] = false;
  }
  writeAtomicNoFollow(settingsFile, JSON.stringify(s, null, 2) + '\n', 'Claude settings.json', 0o600);

  actions.push(`cache synced -> v${version}`);
  return { id: 'claude', harness: HARNESS_LABELS.claude, detected: true, binary: binPath || claudeRoot, action: actions.join(' · ') };
}

function syncCodex(binPath, home, version, opts) {
  const codexRoot = opts.env.CODEX_HOME || path.join(home, '.codex');
  const hasDir = pathExistsOrSymlink(codexRoot);
  if (!binPath && !hasDir) {
    return { id: 'codex', harness: HARNESS_LABELS.codex, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return { id: 'codex', harness: HARNESS_LABELS.codex, detected: true, binary: binPath || codexRoot, action: `would update to v${version}` };
  }

  assertNoAncestorSymlinks(codexRoot, 'Codex config directory');
  const cacheParent = path.join(codexRoot, 'plugins', 'cache', 'neckbeard', 'neckbeard');
  const targetCacheDir = path.join(cacheParent, version);
  const configToml = path.join(codexRoot, 'config.toml');

  // Pre-flight symlink & boundedness checks BEFORE invoking external Codex CLI.
  assertNoSymlinksInTree(targetCacheDir, 'Codex plugin cache directory');
  const preConfigStat = assertNotSymlinkIfExists(configToml, 'Codex config.toml');
  if (preConfigStat) readRegularFileBounded(configToml, MAX_CONFIG_BYTES, 'Codex config.toml');

  migrateCodexConfig({ home, env: opts.env, binary: binPath, dryRun: opts.dryRun });

  const actions = [];
  if (binPath) {
    runCliSafe(binPath, ['plugin', 'marketplace', 'add', REPO_SLUG], opts.env);
    runCliSafe(binPath, ['plugin', 'add', 'neckbeard@neckbeard'], opts.env);
  }

  fs.mkdirSync(codexRoot, { recursive: true });
  copyTreeFiltered(ROOT, targetCacheDir, 'Codex plugin cache directory');

  if (fs.existsSync(cacheParent)) {
    assertNoAncestorSymlinks(cacheParent, 'Codex plugin cache parent');
    for (const sub of fs.readdirSync(cacheParent)) {
      if (sub === version) continue;
      const subPath = path.join(cacheParent, sub);
      const st = fs.lstatSync(subPath);
      if (!st.isSymbolicLink() && st.isDirectory()) {
        fs.rmSync(subPath, { recursive: true, force: true });
      }
    }
  }
  actions.push(`cache synced -> v${version}`);

  const configStat = assertNotSymlinkIfExists(configToml, 'Codex config.toml');
  const existingToml = configStat
    ? readRegularFileBounded(configToml, MAX_CONFIG_BYTES, 'Codex config.toml')
    : '';
  const merged = mergeCodexConfigToml(existingToml, {
    removePonytail: opts.removePonytail,
    repoUrl: REPO_URL,
  });
  if (merged.disabledPonytail) {
    actions.push('disabled ponytail@ponytail collision');
  }
  if (merged.changed || !configStat) {
    writeAtomicNoFollow(configToml, merged.content, 'Codex config.toml', 0o600);
  }

  return { id: 'codex', harness: HARNESS_LABELS.codex, detected: true, binary: binPath || codexRoot, action: actions.join(' · ') || `updated to v${version}` };
}

function syncGrok(binPath, home, version, commitSha, opts) {
  const grokRoot = path.join(home, '.grok');
  const hasDir = pathExistsOrSymlink(grokRoot);
  if (!binPath && !hasDir) {
    return { id: 'grok', harness: HARNESS_LABELS.grok, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return { id: 'grok', harness: HARNESS_LABELS.grok, detected: true, binary: binPath || grokRoot, action: `would update to v${version}` };
  }

  assertNoAncestorSymlinks(grokRoot, 'Grok config directory');
  const installedDir = path.join(grokRoot, 'installed-plugins');
  assertNoAncestorSymlinks(installedDir, 'Grok installed-plugins directory');
  const regFile = path.join(installedDir, 'registry.json');
  const cfgFile = path.join(grokRoot, 'config.toml');

  // Pre-flight symlink & boundedness checks BEFORE invoking external Grok CLI.
  const preRegStat = assertNotSymlinkIfExists(regFile, 'Grok registry.json');
  if (preRegStat) {
    const preReg = readJsonObjectBounded(regFile, MAX_CONFIG_BYTES, 'Grok registry.json');
    if ('repos' in preReg && !isPlainObject(preReg.repos)) {
      throw new Error('Expected plain object for repos in Grok registry.json');
    }
  }
  const preCfgStat = assertNotSymlinkIfExists(cfgFile, 'Grok config.toml');
  if (preCfgStat) readRegularFileBounded(cfgFile, MAX_CONFIG_BYTES, 'Grok config.toml');

  const actions = [];
  if (binPath) {
    runCliSafe(binPath, ['plugin', 'install', REPO_SLUG, '--trust'], opts.env);
  }

  fs.mkdirSync(installedDir, { recursive: true });

  const entries = fs.readdirSync(installedDir).filter((e) => {
    if (!e.startsWith('neckbeard')) return false;
    try {
      const st = fs.lstatSync(path.join(installedDir, e));
      return !st.isSymbolicLink() && st.isDirectory();
    } catch {
      return false;
    }
  });
  const targetFolder = entries[0] || 'neckbeard-local';
  const targetPath = path.join(installedDir, targetFolder);
  copyTreeFiltered(ROOT, targetPath, 'Grok installed plugin directory');

  const regStat = assertNotSymlinkIfExists(regFile, 'Grok registry.json');
  const reg = regStat
    ? readJsonObjectBounded(regFile, MAX_CONFIG_BYTES, 'Grok registry.json')
    : { version: 1, repos: {} };
  if ('repos' in reg && !isPlainObject(reg.repos)) {
    throw new Error('Expected plain object for repos in Grok registry.json');
  }
  if (!('repos' in reg)) reg.repos = {};
  const nowIso = new Date().toISOString();
  const existing = isPlainObject(reg.repos[targetFolder]) ? reg.repos[targetFolder] : null;
  reg.repos[targetFolder] = {
    kind: {
      type: 'Git',
      url: REPO_URL,
      commit: commitSha || (existing && isPlainObject(existing.kind) && existing.kind.commit) || 'HEAD',
    },
    installed_at: (existing && existing.installed_at) || nowIso,
    updated_at: nowIso,
    path: targetPath,
    plugins: { neckbeard: {} },
  };
  writeAtomicNoFollow(regFile, JSON.stringify(reg, null, 2) + '\n', 'Grok registry.json', 0o600);
  actions.push(`synced ${targetFolder} -> v${version}`);

  const cfgStat = assertNotSymlinkIfExists(cfgFile, 'Grok config.toml');
  const cfg = cfgStat
    ? readRegularFileBounded(cfgFile, MAX_CONFIG_BYTES, 'Grok config.toml')
    : '';
  const updated = mergeGrokEnabledPluginsToml(cfg, 'neckbeard');
  if (!cfgStat || updated !== cfg) {
    writeAtomicNoFollow(cfgFile, updated, 'Grok config.toml', 0o600);
    actions.push('enabled in config.toml');
  }

  return { id: 'grok', harness: HARNESS_LABELS.grok, detected: true, binary: binPath || grokRoot, action: actions.join(' · ') || `updated to v${version}` };
}

function syncAntigravity(binPath, home, version, opts) {
  const agyPluginsRoot = path.join(home, '.gemini', 'config', 'plugins');
  const agyPluginDir = path.join(agyPluginsRoot, 'neckbeard');
  const hasDir = pathExistsOrSymlink(agyPluginsRoot);
  if (!binPath && !hasDir) {
    return { id: 'antigravity', harness: HARNESS_LABELS.antigravity, detected: false, action: 'skipped (not installed)' };
  }
  const antigravityMode = opts.antigravityMode || resolveAntigravityMode({}, opts.env);
  if (opts.dryRun) {
    return {
      id: 'antigravity',
      harness: HARNESS_LABELS.antigravity,
      detected: true,
      binary: binPath || agyPluginDir,
      action: `would update to v${version} (mode=${antigravityMode})`,
    };
  }

  assertNoAncestorSymlinks(agyPluginDir, 'Antigravity plugin directory');
  assertNotSymlinkIfExists(agyPluginDir, 'Antigravity plugin directory');
  assertNoSymlinksInTree(agyPluginDir, 'Antigravity plugin directory');

  if (binPath) {
    runCliSafe(binPath, ['plugin', 'install', REPO_URL], opts.env);
  }
  const hasPluginDir = hasDir || pathExistsOrSymlink(agyPluginDir);
  if (hasPluginDir) {
    assertNoAncestorSymlinks(agyPluginDir, 'Antigravity plugin directory');
    assertNotSymlinkIfExists(agyPluginDir, 'Antigravity plugin directory');
    copyTreeFiltered(ROOT, agyPluginDir, 'Antigravity plugin directory');
    applyAntigravityPluginMode(agyPluginDir, antigravityMode);
    syncAntigravityGlobalRule(home, antigravityMode);
    return {
      id: 'antigravity',
      harness: HARNESS_LABELS.antigravity,
      detected: true,
      binary: binPath || agyPluginDir,
      action: `synced ~/.gemini/config/plugins/neckbeard -> v${version} (mode=${antigravityMode})`,
    };
  }
  return {
    id: 'antigravity',
    harness: HARNESS_LABELS.antigravity,
    detected: true,
    binary: binPath || agyPluginDir,
    action: `CLI updated -> v${version} (mode=${antigravityMode})`,
  };
}

function syncGeminiCli(binPath, home, version, opts) {
  const geminiExtRoot = path.join(home, '.gemini', 'extensions');
  const hasDir = pathExistsOrSymlink(geminiExtRoot);
  if (!binPath && !hasDir) {
    return { id: 'gemini', harness: HARNESS_LABELS.gemini, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return { id: 'gemini', harness: HARNESS_LABELS.gemini, detected: true, binary: binPath || geminiExtRoot, action: `would update to v${version}` };
  }

  const extDir = path.join(geminiExtRoot, 'neckbeard');
  assertNoAncestorSymlinks(extDir, 'Gemini extension directory');
  copyTreeFiltered(ROOT, extDir, 'Gemini extension directory');
  return { id: 'gemini', harness: HARNESS_LABELS.gemini, detected: true, binary: binPath || extDir, action: `synced ~/.gemini/extensions/neckbeard -> v${version}` };
}

function syncCopilotCli(binPath, version, opts) {
  if (!binPath) {
    return { id: 'copilot', harness: HARNESS_LABELS.copilot, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return { id: 'copilot', harness: HARNESS_LABELS.copilot, detected: true, binary: binPath, action: `would update to v${version}` };
  }
  runCliSafe(binPath, ['plugin', 'marketplace', 'add', REPO_SLUG], opts.env);
  const up = runCliSafe(binPath, ['plugin', 'update', 'neckbeard@neckbeard'], opts.env);
  if (!up.ok) runCliSafe(binPath, ['plugin', 'install', 'neckbeard@neckbeard'], opts.env);
  return { id: 'copilot', harness: HARNESS_LABELS.copilot, detected: true, binary: binPath, action: `CLI updated -> v${version}` };
}

function syncPi(bins, home, version, opts) {
  const piBin = bins.pi || bins.omp;
  const piDir = path.join(home, '.pi', 'agent', 'extensions');
  const hasDir = pathExistsOrSymlink(piDir);
  if (!piBin && !hasDir) {
    return { id: 'pi', harness: HARNESS_LABELS.pi, detected: false, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    if (piBin) {
      return { id: 'pi', harness: HARNESS_LABELS.pi, detected: true, binary: piBin, action: `would sync pi-extension -> v${version}` };
    }
    return { id: 'pi', harness: HARNESS_LABELS.pi, detected: true, synced: false, binary: piDir, action: 'detected ~/.pi but pi CLI not on PATH' };
  }
  if (!piBin) {
    return { id: 'pi', harness: HARNESS_LABELS.pi, detected: true, synced: false, binary: piDir, action: 'detected ~/.pi but pi CLI not on PATH' };
  }
  const res = runCliSafe(piBin, ['install', ROOT], opts.env);
  if (!res.ok) {
    const detail = res.stderr || res.stdout || `exit ${res.status}`;
    return {
      id: 'pi',
      harness: HARNESS_LABELS.pi,
      detected: true,
      synced: false,
      error: `pi install failed: ${detail}`,
      binary: piBin,
      action: `error: pi install failed: ${detail}`,
    };
  }
  return { id: 'pi', harness: HARNESS_LABELS.pi, detected: true, synced: true, binary: piBin, action: `synced pi-extension -> v${version}` };
}

function syncOpenCode(bins, home, version, opts) {
  const ocBin = bins.opencode || bins.kilo;
  const ocRoot = path.join(home, '.config', 'opencode');
  const ocDir = path.join(ocRoot, 'plugins');
  if (ocBin || pathExistsOrSymlink(ocRoot)) {
    if (opts.dryRun) {
      return { id: 'opencode', harness: HARNESS_LABELS.opencode, detected: true, binary: ocBin || ocDir, action: `would sync neckbeard.mjs -> v${version}` };
    }
    assertNoAncestorSymlinks(ocDir, 'OpenCode plugins directory');
    const srcPlugin = path.join(ROOT, '.opencode', 'plugins', 'neckbeard.mjs');
    const destPlugin = path.join(ocDir, 'neckbeard.mjs');
    const pluginContent = readRegularFileBounded(srcPlugin, MAX_CONFIG_BYTES, 'OpenCode plugin source');
    writeAtomicNoFollow(destPlugin, pluginContent, 'OpenCode plugin file', 0o644);
    return { id: 'opencode', harness: HARNESS_LABELS.opencode, detected: true, binary: ocBin || ocDir, action: `synced neckbeard.mjs -> v${version}` };
  }
  return { id: 'opencode', harness: HARNESS_LABELS.opencode, detected: false, action: 'skipped (not installed)' };
}

// §4.5 Atomic Drop-In Presence Registration:
// Reads & validates crew-persona.json, then unless --dry-run atomically writes ONLY
// $CREW_CONFIG_DIR/registry/personas/neckbeard.json and appends one <4096B LF-only
// presence record to $CREW_CONFIG_DIR/registry/presence.jsonl.
function registerPersonaPresence(options = {}) {
  const env = options.env || process.env;
  const dryRun = Boolean(options.dryRun);
  const manifestPath = options.manifestPath || PERSONA_MANIFEST_FILE;

  const rawManifest = readRegularFileBounded(manifestPath, MAX_MANIFEST_BYTES, 'crew-persona.json');
  const validated = validatePersonaDescriptor(rawManifest, { fromRegistry: false });
  if (!validated.valid) {
    throw new Error(`Invalid crew-persona.json: ${validated.reason}`);
  }
  const manifestObj = JSON.parse(rawManifest);
  if (!isPlainObject(manifestObj)) {
    throw new Error('Invalid crew-persona.json: expected JSON object');
  }
  // Strip installerTargets before writing drop-in JSON so Rust #[serde(deny_unknown_fields)] accepts it cleanly.
  delete manifestObj.installerTargets;
  const desc = validated.descriptor;

  const crewDir = getCrewConfigDir(env);
  const personasDir = getPersonasRegistryDir(env);
  const targetPath = path.join(personasDir, `${desc.id}.json`);
  const presencePath = getPresenceLogPath(env);

  if (dryRun) {
    return {
      registered: false,
      dryRun: true,
      id: desc.id,
      crewConfigDir: crewDir,
      targetPath,
      presencePath,
      action: `would register ${targetPath} + append ${presencePath}`,
    };
  }

  assertNoAncestorSymlinks(targetPath, 'Crew persona descriptor');
  assertNoAncestorSymlinks(presencePath, 'Crew presence log');

  fs.mkdirSync(personasDir, { recursive: true, mode: 0o700 });
  const serialized = JSON.stringify(manifestObj, null, 2) + '\n';
  writeAtomicNoFollow(targetPath, serialized, 'Crew persona descriptor', 0o600);

  const presenceRecord = {
    tsIso: new Date().toISOString(),
    event: 'installed',
    id: desc.id,
    handle: desc.handle,
    version: desc.version,
    pipelinePriority: desc.pipelinePriority,
    storeFile: desc.storeFile,
  };
  const presenceLine = JSON.stringify(presenceRecord).replace(/\r/g, '') + '\n';
  if (Buffer.byteLength(presenceLine, 'utf8') >= MAX_PRESENCE_LINE_BYTES) {
    throw new Error(`Presence event exceeds < ${MAX_PRESENCE_LINE_BYTES} UTF-8 bytes`);
  }
  appendNoFollow(presencePath, presenceLine, 'Crew presence log', 0o600);

  return {
    registered: true,
    dryRun: false,
    id: desc.id,
    crewConfigDir: crewDir,
    targetPath,
    presencePath,
    event: presenceRecord,
    action: `registered ${targetPath}`,
  };
}

function parseHarnessTokens(rawValue, flagName = '--harness') {
  if (typeof rawValue !== 'string' || !rawValue.trim()) {
    throw new Error(
      `Invalid ${flagName}: expected a non-empty harness ID or comma-separated list (${SUPPORTED_HARNESSES.join(', ')})`
    );
  }
  const parts = rawValue.split(',');
  if (parts.some((p) => !p.trim())) {
    throw new Error(`Invalid ${flagName}: empty harness ID in "${rawValue.slice(0, 80)}"`);
  }
  const ids = [];
  for (const part of parts) {
    const id = part.trim().toLowerCase();
    if (!HARNESS_ALLOWLIST.has(id)) {
      throw new Error(
        `Invalid ${flagName} "${part.trim().slice(0, 64)}": allowed harnesses are ${SUPPORTED_HARNESSES.join(', ')}`
      );
    }
    ids.push(id);
  }
  return ids;
}

function normalizeSelectedHarnesses(harnesses) {
  if (harnesses === undefined || harnesses === null) return null;
  const rawList = typeof harnesses === 'string' ? parseHarnessTokens(harnesses, '--harness') : harnesses;
  if (!Array.isArray(rawList) || rawList.length === 0) {
    throw new Error(`Invalid harnesses selection: expected a non-empty list (${SUPPORTED_HARNESSES.join(', ')})`);
  }
  const unique = [];
  for (const entry of rawList) {
    if (typeof entry !== 'string' || !entry.trim()) {
      throw new Error(`Invalid harness ID: allowed harnesses are ${SUPPORTED_HARNESSES.join(', ')}`);
    }
    for (const id of parseHarnessTokens(entry, '--harness')) {
      if (!unique.includes(id)) unique.push(id);
    }
  }
  return unique;
}

function parseCliArgs(argv = []) {
  const opts = {
    dryRun: false,
    removePonytail: true,
    autoPull: false,
    json: false,
    help: false,
    harnesses: null,
    sloptimizeMode: undefined,
    graphNavigationMode: undefined,
    antigravityMode: undefined,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = String(argv[i]);
    if (arg === '--dry-run') opts.dryRun = true;
    else if (arg === '--keep-ponytail') opts.removePonytail = false;
    else if (arg === '--json') opts.json = true;
    else if (arg === '--pull') opts.autoPull = true;
    else if (arg === '--no-pull') opts.autoPull = false;
    else if (arg === '--help' || arg === '-h') opts.help = true;
    else if (
      arg === '--harness' ||
      arg === '--harnesses' ||
      arg.startsWith('--harness=') ||
      arg.startsWith('--harnesses=')
    ) {
      const hasEq = arg.includes('=');
      const flagName = hasEq ? arg.slice(0, arg.indexOf('=')) : arg;
      const rawVal = hasEq ? arg.slice(arg.indexOf('=') + 1) : argv[++i];
      const parsedIds = parseHarnessTokens(rawVal, flagName);
      opts.harnesses = opts.harnesses || [];
      for (const id of parsedIds) {
        if (!opts.harnesses.includes(id)) opts.harnesses.push(id);
      }
    } else if (arg === '--sloptimize') opts.sloptimizeMode = 'enabled';
    else if (arg === '--no-sloptimize') opts.sloptimizeMode = 'disabled';
    else if (arg.startsWith('--sloptimize=')) {
      opts.sloptimizeMode = normalizeToolingMode(
        arg.slice('--sloptimize='.length),
        '--sloptimize',
        { requireValue: true }
      );
    } else if (arg === '--graph-nav') opts.graphNavigationMode = 'enabled';
    else if (arg === '--no-graph-nav') opts.graphNavigationMode = 'disabled';
    else if (arg.startsWith('--graph-nav=')) {
      opts.graphNavigationMode = normalizeToolingMode(
        arg.slice('--graph-nav='.length),
        '--graph-nav',
        { requireValue: true }
      );
    } else if (arg === '--antigravity-skills') opts.antigravityMode = 'skills';
    else if (arg === '--antigravity-agents') opts.antigravityMode = 'agents';
    else if (arg.startsWith('--antigravity-mode=')) {
      opts.antigravityMode = normalizeAntigravityMode(
        arg.slice('--antigravity-mode='.length),
        '--antigravity-mode',
        { requireValue: true }
      );
    } else {
      throw new Error(`Unknown installer option: ${arg.slice(0, 80)}`);
    }
  }
  return opts;
}

function formatUsage() {
  return [
    'Usage: node scripts/install-all.js [options]',
    '',
    'Options:',
    '  --harness <id[,id...]>                 Target only selected harness(es): claude, codex, copilot, grok, antigravity, gemini, pi, opencode, cursor (repeatable; alias: --harnesses)',
    '  --dry-run                              Inspect detected harnesses and tooling without writing files',
    '  --keep-ponytail                        Keep legacy ponytail@ponytail enabled if installed',
    '  --pull                                 Run git pull --ff-only origin main --tags before syncing (opt-in; default: off)',
    '  --no-pull                              Skip git pull before syncing (default; kept for compatibility)',
    '  --sloptimize[=auto|enabled|disabled]   Configure SlopTimize (st) token savings (default: env or auto)',
    '  --no-sloptimize                        Disable SlopTimize (st) shell prefixing',
    '  --graph-nav[=auto|enabled|disabled]    Configure CrewGraph (crew-graph) graph navigation (default: env or auto)',
    '  --no-graph-nav                         Disable CrewGraph (crew-graph) graph navigation',
    '  --antigravity-mode=<skills|agents>     Configure Antigravity 1x skills vs 4x custom agents (default: env or skills)',
    '  --antigravity-skills                   Use 1x skills mode on Antigravity (disable custom plugin agents)',
    '  --antigravity-agents                   Restore 4x native custom plugin agents on Antigravity',
    '  --json                                 Emit machine-readable JSON output',
    '  -h, --help                             Show this help message',
  ].join('\n');
}

function detectCrewFlashMob(env = process.env) {
  const fmBin = findBinaryOnPath('crew-flashmob', env);
  const crewDir = getCrewConfigDir(env);
  const home = getHomeDir(env);
  const hasFmRegistry = pathExistsOrSymlink(path.join(crewDir, 'registry', 'personas', 'crew-flashmob.json'));
  const hasFmConfig = pathExistsOrSymlink(path.join(home, '.config', 'crew-flashmob'));
  const crewFlashMobInstalled = Boolean(fmBin || hasFmRegistry || hasFmConfig);
  const winsLogPath = path.join(crewDir, 'telemetry', 'wins.jsonl');
  return {
    managedBy: 'crew-flashmob',
    crewFlashMobInstalled,
    crewFlashMobBinary: fmBin || null,
    command: 'crew-flashmob dashboard',
    winsLogPath,
    message: crewFlashMobInstalled
      ? 'Managed by CrewFlashMob — run `crew-flashmob dashboard` for Crew HQ dashboards, graphs, and CLI status/config bars (no Crew Desktop required).'
      : 'Dashboards, graphs, metrics, and CLI status/config bars now live in CrewFlashMob — install `crew-flashmob` and run `crew-flashmob dashboard` (standalone; no Crew Desktop required).',
  };
}

function syncAllHarnesses(options = {}) {
  const env = options.env || process.env;
  const dryRun = Boolean(options.dryRun);
  const removePonytail = options.removePonytail !== false;
  const autoPull = options.autoPull === true && !dryRun;
  const home = getHomeDir(env);
  const selectedHarnesses = normalizeSelectedHarnesses(
    options.harnesses !== undefined ? options.harnesses : options.harness
  );
  const selectedSet = selectedHarnesses ? new Set(selectedHarnesses) : null;
  const shouldSync = (id) => !selectedSet || selectedSet.has(id);

  const toolingResolved = resolveToolingInstallOptions(
    {
      sloptimizeMode: options.sloptimizeMode,
      graphNavigationMode: options.graphNavigationMode,
    },
    env
  );
  const antigravityMode = resolveAntigravityMode(
    { antigravityMode: options.antigravityMode },
    env
  );

  let pullResult = null;
  if (autoPull) {
    const gitBin = findBinaryOnPath('git', env);
    pullResult = tryAutoPull(gitBin, ROOT, env);
  }

  const version = readCurrentVersion();
  const commitSha = getLatestCommitSha(env);

  const bins = {
    claude: shouldSync('claude') ? findBinaryOnPath('claude', env) : null,
    codex: shouldSync('codex') ? findBinaryOnPath('codex', env) : null,
    copilot: shouldSync('copilot') ? findBinaryOnPath('copilot', env) : null,
    grok: shouldSync('grok') ? findBinaryOnPath('grok', env) : null,
    agy: shouldSync('antigravity') ? findBinaryOnPath('agy', env) : null,
    gemini: shouldSync('gemini') ? findBinaryOnPath('gemini', env) : null,
    pi: shouldSync('pi') ? findBinaryOnPath('pi', env) : null,
    omp: shouldSync('pi') ? findBinaryOnPath('omp', env) : null,
    opencode: shouldSync('opencode') ? findBinaryOnPath('opencode', env) : null,
    kilo: shouldSync('opencode') ? findBinaryOnPath('kilo', env) : null,
  };

  const opts = { env, dryRun, removePonytail, antigravityMode };
  const results = [];
  const errors = [];

  const runHarnessSync = (id, fn) => {
    try {
      const res = fn();
      if (res && res.error) {
        errors.push({ id, harness: res.harness || HARNESS_LABELS[id], error: res.error });
      }
      results.push(res);
    } catch (err) {
      const message = err && err.message ? err.message : String(err);
      errors.push({ id, harness: HARNESS_LABELS[id], error: message });
      results.push({
        id,
        harness: HARNESS_LABELS[id],
        detected: true,
        error: message,
        action: `error: ${message}`,
      });
    }
  };

  if (shouldSync('claude')) runHarnessSync('claude', () => syncClaudeCode(bins.claude, home, version, commitSha, opts));
  if (shouldSync('codex')) runHarnessSync('codex', () => syncCodex(bins.codex, home, version, opts));
  if (shouldSync('grok')) runHarnessSync('grok', () => syncGrok(bins.grok, home, version, commitSha, opts));
  if (shouldSync('antigravity')) runHarnessSync('antigravity', () => syncAntigravity(bins.agy, home, version, opts));
  if (shouldSync('gemini')) runHarnessSync('gemini', () => syncGeminiCli(bins.gemini, home, version, opts));
  if (shouldSync('copilot')) runHarnessSync('copilot', () => syncCopilotCli(bins.copilot, version, opts));
  if (shouldSync('pi')) runHarnessSync('pi', () => syncPi(bins, home, version, opts));
  if (shouldSync('opencode')) runHarnessSync('opencode', () => syncOpenCode(bins, home, version, opts));
  if (shouldSync('cursor')) {
    runHarnessSync('cursor', () => {
      const cursorRes = syncCursorHarness({ rootDir: ROOT, pluginId: 'neckbeard', version, env, home, dryRun, syncItems: SYNC_ITEMS });
      return { ...cursorRes, id: 'cursor', harness: cursorRes.harness || HARNESS_LABELS.cursor };
    });
  }

  const presence = registerPersonaPresence({ env, dryRun });
  const tooling = persistToolingConfig(toolingResolved, env, { dryRun });

  // Standalone dashboard, graphs, metrics & CLI status/config bars have been handed off to CrewFlashMob.
  // Never rebuild a duplicate ~/.config/neckbeard/telemetry/dashboard.html or install competing bars.
  const dashboardHandoff = detectCrewFlashMob(env);
  const dashboardFile = '';

  return {
    version,
    platform: `${process.platform} (${os.arch()})`,
    dryRun,
    selectedHarnesses,
    antigravityMode,
    autoPull: pullResult,
    dashboardFile,
    dashboardHandoff,
    presence,
    tooling,
    errors,
    results,
  };
}

function formatSyncReport(report) {
  const lines = [
    `NeckBeard Multi-Harness Installer & Updater (v${report.version} · ${report.platform}${report.dryRun ? ' · DRY RUN' : ''})`,
    '─'.repeat(86),
  ];
  for (const r of report.results) {
    const icon = r.error ? '✗' : r.detected ? '✓' : '○';
    const label = r.harness || (r.id && HARNESS_LABELS[r.id]) || r.id || 'Unknown';
    const name = String(label).padEnd(20, ' ');
    lines.push(`  ${icon} ${name} : ${r.action}`);
  }
  lines.push('─'.repeat(86));
  const updatedCount = report.results.filter((r) => r.detected && !r.error).length;
  const scopeLabel = Array.isArray(report.selectedHarnesses) && report.selectedHarnesses.length > 0
    ? `selected agent harnesses detected (${report.selectedHarnesses.join(', ')})`
    : 'compatible agent harnesses detected';
  lines.push(`  Harnesses updated : ${updatedCount} / ${report.results.length} ${scopeLabel}`);
  if (Array.isArray(report.errors) && report.errors.length > 0) {
    lines.push(`  Harness errors    : ${report.errors.length} (isolated; remaining targets completed)`);
  }
  if (report.presence && report.presence.targetPath) {
    lines.push(`  Crew Registry     : ${report.presence.action}`);
  }
  if (report.tooling && report.tooling.tooling) {
    const t = report.tooling.tooling;
    lines.push(`  Tooling Policy    : sloptimize=${t.sloptimize}, graph-nav=${t.graphNavigation} (${report.tooling.action})`);
  }
  if (report.antigravityMode) {
    lines.push(`  Antigravity Mode  : ${report.antigravityMode}`);
  }
  if (report.dashboardHandoff && report.dashboardHandoff.message) {
    lines.push(`  CrewFlashMob HQ   : ${report.dashboardHandoff.message}`);
  }
  return lines.join('\n');
}

if (require.main === module) {
  let cliOpts;
  try {
    cliOpts = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exit(1);
  }
  if (cliOpts.help) {
    process.stdout.write(formatUsage() + '\n');
    process.exit(0);
  }

  let report;
  try {
    report = syncAllHarnesses(cliOpts);
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exit(1);
  }
  if (cliOpts.json) {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  } else {
    process.stdout.write(formatSyncReport(report) + '\n');
  }
  if (report.errors && report.errors.length > 0) {
    process.exitCode = 1;
  }
}

module.exports = {
  SUPPORTED_HARNESSES,
  HARNESS_LABELS,
  SYNC_ITEMS,
  parseHarnessTokens,
  normalizeSelectedHarnesses,
  syncCursorHarness,
  mergeCursorHooksJson,
  findBinaryOnPath,
  buildWindowsCmdInvocation,
  runCliSafe,
  createSyncFilter,
  copyTreeFiltered,
  getLatestCommitSha,
  tryAutoPull,
  mergeGrokEnabledPluginsToml,
  mergeCodexConfigToml,
  syncClaudeCode,
  syncCodex,
  syncGrok,
  syncAntigravity,
  syncGeminiCli,
  syncCopilotCli,
  syncPi,
  syncOpenCode,
  parseCliArgs,
  formatUsage,
  normalizeToolingMode,
  resolveToolingInstallOptions,
  persistToolingConfig,
  normalizeAntigravityMode,
  resolveAntigravityMode,
  applyAntigravityPluginMode,
  syncAntigravityGlobalRule,
  registerPersonaPresence,
  detectCrewFlashMob,
  detectCrewHq: detectCrewFlashMob,
  syncAllHarnesses,
  formatSyncReport,
};
