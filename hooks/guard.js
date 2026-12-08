'use strict';
const _act = require('./activation');
// PreToolUse guard. Fail-closed protection at full and paranoid levels:
//   full/paranoid: blocks hard-coded secrets (including Base64/JSON-escaped and literal credentials),
//             ALL writes/symlinks under .ai-audit/**, writes/symlinks to read-only .crew.json,
//             ALL writes to sibling persona stores (dynamically loaded from
//             $CREW_CONFIG_DIR/registry/personas/*.json + 13-persona fallback), obfuscated/unsanitized
//             writes to .neckbeard.json or .rainmaker-inbox.jsonl, $CREW_CONFIG_DIR memory poisoning /
//             compartment wall breaches, Source DLP (SSNs/Luhn PANs), dynamic .innerHTML sinks,
//             and unsafe shell/code operations (pipe-to-shell, disabled TLS, chmod 777, --no-verify).
//   lite/off: does nothing.
// A block names the kind of violation and where it is, never a secret's value, and increments local guard telemetry.

const fs = require('fs');
const path = require('path');
const { trimTrailingChars } = require('../lib/fs-safe');
const {
  readInput,
  readLevel,
  crewConfigDir,
  getDynamicPeerStoreFiles,
  recordGuardBlock,
  emitDeny,
  stateDir,
  defaultLevel,
} = require('./lib');
const {
  RAINMAKER_INBOX_FILE,
  MAX_JSONL_LINE_BYTES,
  stripInvisibleChars,
  decodeJsonEscapes,
  decodeUrlPercent,
  buildInspectionViews,
  findSensitiveMatch,
  checkNeckbeardJson,
  checkCrewStoreJson,
} = require('./surface');
const { UNTRUSTED_PAYLOAD_RE, REGULATED_MARKING_RE } = require('./memory');
const { emitGuardBlockWin } = require('./wins');

const CREW_POLICY_FILE = '.crew.json';

const FILE_TOOLS = new Set([
  'write', 'edit', 'multiedit', 'multi_edit', 'notebookedit', 'notebook_edit',
  'write_file', 'edit_file', 'create_file', 'search_replace', 'apply_patch', 'patch_file',
]);
const EDIT_TOOLS = new Set([
  'edit', 'multiedit', 'multi_edit', 'notebookedit', 'notebook_edit',
  'edit_file', 'search_replace', 'apply_patch', 'patch_file',
]);
const SHELL_TOOLS = new Set([
  'bash', 'shell', 'run_command', 'run_terminal_command', 'terminal', 'exec_command', 'shell_command',
]);

const SECRETS = [
  ['private key', /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/],
  ['AWS access key', /\b(?:AKIA|ASIA)(?![A-Z0-9]*EXAMPLE)[A-Z0-9]{16}\b/],
  ['GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b/],
  ['Slack token', /\bxox[abprs]-[A-Za-z0-9-]{10,}/],
  ['Stripe live key', /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}/],
  ['Google API key', /\bAIza[0-9A-Za-z_-]{35}\b/],
  ['Anthropic API key', /\bsk-ant-[A-Za-z0-9_-]{20,}/],
  ['OpenAI API key', /\bsk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9_-]{0,64}T3BlbkFJ[A-Za-z0-9_-]+)/],
  ['npm token', /\bnpm_[A-Za-z0-9]{36}\b/],
];

// Source Comment & Fixture DLP: real-format US SSNs and Luhn-valid payment card PANs, plus non-empty .innerHTML sinks.
const REAL_SSN_RE = /(?<![0-9A-Za-z_.-])(?!000|666|9\d\d)(\d{3})-(?!00)(\d{2})-(?!0000)(\d{4})(?![0-9A-Za-z_.-])/g;
const PAN_CANDIDATE_RE = /(?<![0-9A-Za-z_])([2-6]\d{3}(?:[ -]?\d{4}){2,3}(?:[ -]?\d{1,3})?|3\d{3}[ -]?\d{6}[ -]?\d{4,5})(?![0-9A-Za-z_])/g;
const CODE_SINK_EXT_RE = /\.(?:js|mjs|cjs|ts|tsx|jsx|html?|vue|svelte)$/i;
const DYNAMIC_INNER_HTML_RE = /\.(?:innerHTML|outerHTML)\s*(?:\+=|=(?!=))\s*([^\n;]+)/g;
const EMPTY_STRING_RHS_RE = /^(?:''|""|``)\s*(?:[;,)}\]]|$)/;

// EL-04: Generic "credential assigned a literal" rule active at default full and paranoid levels; placeholders pass.
const GENERIC_SECRET = /\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*["'`]([^"'`\s]{12,})["'`]/i;
const PLACEHOLDER = /(example|changeme|change_me|dummy|placeholder|your[_-]|xxxx|\*\*\*\*|<[^>]{1,120}>|\$\{|process\.env|os\.environ|getenv|test|fake|redacted)/i;

const UNSAFE_CODE = [
  ['TLS verification turned off', /\bverify\s*=\s*False\b|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)/],
];

function matchShellPipeToShell(text) {
  let offset = 0;
  for (const stmt of String(text || '').split(/[;&\n]/)) {
    if (stmt.includes('|')) {
      const pipes = stmt.split('|');
      let pipeOff = offset;
      for (let idx = 0; idx < pipes.length - 1; idx++) {
        if (/\b(?:curl|wget)\b/.test(pipes[idx]) && /^\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b/.test(pipes[idx + 1])) {
          return pipeOff;
        }
        pipeOff += pipes[idx].length + 1;
      }
    }
    offset += stmt.length + 1;
  }
  return -1;
}

function matchShellTlsDisabled(text) {
  const s = String(text || '');
  const envHit = /NODE_TLS_REJECT_UNAUTHORIZED=0|GIT_SSL_NO_VERIFY=(?:1|true)/.exec(s);
  if (envHit) return envHit.index;
  let lineOff = 0;
  for (const line of s.split('\n')) {
    if (/\bgit\s+config\b/.test(line) && /\bhttp\.sslVerify\s+false\b/.test(line)) {
      const m = /\bgit\s+config\b/.exec(line);
      return lineOff + (m ? m.index : 0);
    }
    let segOff = lineOff;
    for (const seg of line.split(/[;&|]/)) {
      if (/\bcurl\b/.test(seg) && /\s(?:-k|--insecure)\b/.test(seg)) {
        const m = /\bcurl\b/.exec(seg);
        return segOff + (m ? m.index : 0);
      }
      segOff += seg.length + 1;
    }
    lineOff += line.length + 1;
  }
  return -1;
}

function matchShellGitNoVerify(text) {
  let segOff = 0;
  for (const seg of String(text || '').split(/[\n;&|]/)) {
    if (/\bgit\s+(?:commit|push)\b/.test(seg) && /\s--no-verify\b/.test(seg)) {
      const m = /\bgit\s+(?:commit|push)\b/.exec(seg);
      return segOff + (m ? m.index : 0);
    }
    segOff += seg.length + 1;
  }
  return -1;
}

const UNSAFE_SHELL = [
  ['piping a download straight into a shell', matchShellPipeToShell],
  ['TLS verification turned off', matchShellTlsDisabled],
  ['world-writable permissions', /\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx|o\+w)\b/],
  ['skipping git hooks', matchShellGitNoVerify],
];

function lineOf(text, index) {
  return text.slice(0, index).split('\n').length;
}

function normalizeTool(tool) {
  return String(tool || '').trim().toLowerCase();
}

function normalizeSegment(seg) {
  return trimTrailingChars(String(seg || '').replace(/:.*$/, ''), '. ').toLowerCase();
}

function normalizePosix(rawPath, cwdPosix = '') {
  let s = stripInvisibleChars(String(rawPath || '')).trim();
  if (!s) return '';
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    s = s.slice(1, -1);
  }
  if (s.includes('\\u') || s.includes('\\U') || s.includes('\\x') || s.includes('\\X')) {
    s = decodeJsonEscapes(s);
  }
  if (s.includes('%')) {
    s = decodeUrlPercent(s);
  }
  s = s.replace(/\\/g, '/');
  if (cwdPosix && !s.startsWith('/') && !/^[A-Za-z]:\//.test(s)) {
    return path.posix.normalize(path.posix.join(cwdPosix, s));
  }
  return path.posix.normalize(s);
}

function extractFilePath(input) {
  const i = input || {};
  return String(i.file_path || i.filePath || i.notebook_path || i.notebookPath || i.path || i.Path || i.target_file || '');
}

function extractApplyPatchTargets(patchText) {
  const paths = [];
  const text = String(patchText || '');
  const re = /^\*\*\*\s+(?:Update File|Add File|Delete File|Move to):\s*(.+)$/gm;
  let m;
  while ((m = re.exec(text)) !== null) {
    const p = m[1].trim();
    if (p) paths.push(p);
  }
  return paths;
}

function extractFilePaths(tool, input) {
  const t = normalizeTool(tool);
  const i = input || {};
  if (t === 'apply_patch' || t === 'patch_file') {
    const rawPatch = String(i.patch ?? i.input ?? i.content ?? i.diff ?? '');
    const targets = extractApplyPatchTargets(rawPatch);
    const direct = extractFilePath(i);
    if (direct) targets.push(direct);
    return [...new Set(targets)];
  }
  const single = extractFilePath(i);
  return single ? [single] : [];
}

// EL-01: Resolve symlinks on existing files, dangling leaf symlinks, or nearest existing ancestor
// directories so writing through a symlink pointing into .ai-audit/, .crew.json, or sibling stores cannot evade guards.
function resolveRealPathBestEffort(rawPath, cwd = process.cwd()) {
  const norm = normalizePosix(rawPath);
  if (!norm) return '';
  let abs = path.isAbsolute(norm) ? norm : path.resolve(cwd || process.cwd(), norm);
  try {
    return fs.realpathSync(abs).replace(/\\/g, '/');
  } catch {
    for (let hops = 0; hops < 8; hops += 1) {
      try {
        const st = fs.lstatSync(abs);
        if (!st.isSymbolicLink()) break;
        const linkTarget = fs.readlinkSync(abs);
        abs = path.resolve(path.dirname(abs), linkTarget);
        try {
          return fs.realpathSync(abs).replace(/\\/g, '/');
        } catch {
          continue;
        }
      } catch {
        break;
      }
    }
    const suffix = [];
    let cur = abs;
    for (let depth = 0; depth < 32; depth += 1) {
      const parent = path.dirname(cur);
      if (parent === cur) break;
      suffix.unshift(path.basename(cur));
      cur = parent;
      try {
        const realParent = fs.realpathSync(cur);
        return path.join(realParent, ...suffix).replace(/\\/g, '/');
      } catch {
        continue;
      }
    }
    return abs.replace(/\\/g, '/');
  }
}

// Quote-aware shell splitter and mutator target extractor.
function splitShellSegments(command) {
  const s = String(command || '');
  const segments = [];
  let cur = '';
  let quote = null;
  let esc = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    const next = s[i + 1];
    if (esc) { cur += ch; esc = false; continue; }
    if (ch === '\\' && quote !== "'") { cur += ch; esc = true; continue; }
    if (quote) { cur += ch; if (ch === quote) quote = null; continue; }
    if (ch === '"' || ch === "'") { quote = ch; cur += ch; continue; }
    if (ch === ';' || ch === '\n') { if (cur.trim()) segments.push(cur.trim()); cur = ''; continue; }
    if ((ch === '&' && next === '&') || (ch === '|' && next === '|')) {
      if (cur.trim()) segments.push(cur.trim());
      cur = '';
      i += 1;
      continue;
    }
    if (ch === '|' && next !== '>') { if (cur.trim()) segments.push(cur.trim()); cur = ''; continue; }
    cur += ch;
  }
  if (cur.trim()) segments.push(cur.trim());
  return segments;
}

function tokenizeShell(segment) {
  const tokens = [];
  let cur = '';
  let quote = null;
  let esc = false;
  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i];
    if (esc) { cur += ch; esc = false; continue; }
    if (ch === '\\' && quote !== "'") { esc = true; continue; }
    if (quote) { if (ch === quote) quote = null; else cur += ch; continue; }
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    if (/\s/.test(ch)) { if (cur) { tokens.push(cur); cur = ''; } continue; }
    cur += ch;
  }
  if (cur) tokens.push(cur);
  return tokens;
}

function extractShellMutatedPaths(command) {
  const targets = [];
  const seenTargets = new Set();
  const addTarget = (op, rawPath, norm, line) => {
    const key = `${op}\0${norm}`;
    if (seenTargets.has(key)) return;
    seenTargets.add(key);
    targets.push({ op, raw: rawPath, norm, line });
  };
  const raw = String(command || '');
  if (!raw.trim()) return targets;

  // 1. Redirections (>file, >> file, >|file, 1>file)
  const redirRe = /(?:^|(?<![<\d]))(?:\d{1,4}|&)?(?:>>?|>\||<>)\s*("[^"\n]+"|'[^'\n]+'|[^\s;&|]+)/g;
  let m;
  let lastIdx = 0;
  let curLine = 1;
  while ((m = redirRe.exec(raw)) !== null) {
    for (let k = lastIdx; k < m.index; k++) {
      if (raw.charCodeAt(k) === 10) curLine += 1;
    }
    lastIdx = m.index;
    const t = m[1];
    if (t && !t.startsWith('&')) {
      addTarget('redirect', t, normalizePosix(t), curLine);
    }
  }

  // 2. Per-segment mutating commands
  let simCwd = '';
  for (const seg of splitShellSegments(raw)) {
    const tokens = tokenizeShell(seg);
    if (!tokens.length) continue;
    let idx = 0;
    while (idx < tokens.length) {
      const tk = tokens[idx];
      if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tk)) { idx += 1; continue; }
      if (tk === 'sudo' || tk === 'env' || tk === 'command' || tk === 'nohup') {
        idx += 1;
        while (idx < tokens.length && tokens[idx].startsWith('-')) idx += 1;
        continue;
      }
      break;
    }
    if (idx >= tokens.length) continue;
    const cmd = path.posix.basename(tokens[idx]).toLowerCase();
    const args = tokens.slice(idx + 1);

    if (cmd === 'cd' && args[0]) {
      simCwd = normalizePosix(args[0], simCwd);
      continue;
    }
    const pushTarget = (op, p) => {
      if (!p || p === '-' || p === '--') return;
      addTarget(op, p, normalizePosix(p, simCwd), 1);
    };

    if (['rm', 'unlink', 'shred', 'rmdir', 'touch', 'chmod', 'chown', 'chattr', 'sponge', 'tee'].includes(cmd)) {
      for (const a of args) if (!a.startsWith('-')) pushTarget(cmd, a);
    } else if (cmd === 'truncate') {
      for (let i = 0; i < args.length; i++) {
        if (['-s', '--size', '-r', '--reference'].includes(args[i])) { i += 1; continue; }
        if (!args[i].startsWith('-')) pushTarget('truncate', args[i]);
      }
    } else if (cmd === 'mv') {
      for (let i = 0; i < args.length; i++) {
        if (args[i] === '-t' || args[i] === '--target-directory') { if (args[i + 1]) pushTarget('mv', args[i + 1]); i += 1; continue; }
        if (args[i].startsWith('--target-directory=')) { pushTarget('mv', args[i].slice('--target-directory='.length)); continue; }
        if (!args[i].startsWith('-')) pushTarget('mv', args[i]);
      }
    } else if (cmd === 'cp' || cmd === 'install' || cmd === 'ln') {
      const pos = [];
      let targetDir = null;
      for (let i = 0; i < args.length; i++) {
        if (args[i] === '-t' || args[i] === '--target-directory') { targetDir = args[i + 1] || null; i += 1; continue; }
        if (args[i].startsWith('--target-directory=')) { targetDir = args[i].slice('--target-directory='.length); continue; }
        if (!args[i].startsWith('-')) pos.push(args[i]);
      }
      if (targetDir) {
        pushTarget(cmd, targetDir);
        for (const src of pos) {
          if (cmd === 'ln') pushTarget('ln-source', src);
          pushTarget(cmd, path.posix.join(normalizePosix(targetDir, simCwd), path.posix.basename(normalizePosix(src))));
        }
      } else if (pos.length >= 2) {
        const dest = pos[pos.length - 1];
        pushTarget(cmd, dest);
        for (let i = 0; i < pos.length - 1; i++) {
          // EL-01: inspect `ln` / `ln -s` source args so symlinks pointing into `.ai-audit/` or `.crew.json` are blocked.
          if (cmd === 'ln') pushTarget('ln-source', pos[i]);
          pushTarget(cmd, path.posix.join(normalizePosix(dest, simCwd), path.posix.basename(normalizePosix(pos[i]))));
        }
      } else if (pos.length === 1) {
        pushTarget(cmd, pos[0]);
      }
    } else if (cmd === 'dd') {
      for (const a of args) if (a.startsWith('of=')) pushTarget('dd', a.slice(3));
    } else if (cmd === 'sed' || cmd === 'gsed') {
      if (args.some((a) => a === '-i' || a.startsWith('-i') || a === '--in-place' || a.startsWith('--in-place='))) {
        for (const a of args) {
          if (!a.startsWith('-') && a !== '' && (a.includes('/') || a.includes('.ai-audit') || a.endsWith('.json') || a.endsWith('.jsonl') || a.endsWith('.yaml'))) {
            pushTarget('sed -i', a);
          }
        }
      }
    } else if (cmd === 'perl' && args.some((a) => /^-[a-zA-Z]*i/.test(a))) {
      for (const a of args) if (!a.startsWith('-')) pushTarget('perl -i', a);
    } else if (cmd === 'git') {
      const sub = (args[0] || '').toLowerCase();
      if (['rm', 'mv', 'clean', 'checkout', 'restore'].includes(sub)) {
        for (const a of args.slice(1)) if (!a.startsWith('-')) pushTarget(`git ${sub}`, a);
      }
    } else if (cmd === 'sqlite3' && /\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|VACUUM|REPLACE|ATTACH)\b/i.test(seg)) {
      for (const a of args) if (!a.startsWith('-')) pushTarget('sqlite3', a);
    } else if (['node', 'python', 'python3', 'ruby'].includes(cmd)) {
      if (/\b(?:writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rmSync|rmdirSync|renameSync|truncateSync|copyFileSync|symlinkSync|symlink|createWriteStream|os\.remove|os\.unlink|os\.symlink|shutil\.rmtree|Path\([^()\n]{1,256}\)\.write_|open\([^()\n]{0,256}['"][wax+])/i.test(seg)) {
        const quoted = seg.match(/["']([^"'\n]+)["']/g) || [];
        for (const q of quoted) {
          const inner = q.slice(1, -1);
          if (inner.includes('.ai-audit') || inner.includes('.crew.json') || inner.includes('memory/') || inner.includes('enclaves/') || inner.endsWith('.json') || inner.endsWith('.jsonl')) {
            pushTarget(`${cmd}-fs`, inner);
          }
        }
      }
    }
  }
  return targets;
}

// Fail-closed: ALL paths under .ai-audit/** are read-only for agent mutations.
function isVibesPath(normPath) {
  if (!normPath) return false;
  return String(normPath).replace(/\\/g, '/').split('/').filter(Boolean).some((seg) => normalizeSegment(seg) === '.ai-audit');
}

function isCrewPolicyPath(normPath) {
  if (!normPath) return false;
  return String(normPath).replace(/\\/g, '/').split('/').filter(Boolean).some((seg) => normalizeSegment(seg) === CREW_POLICY_FILE);
}

function findVibesTamper(tool, input, cwd = process.cwd()) {
  const t = normalizeTool(tool);
  const i = input || {};
  if (SHELL_TOOLS.has(t)) {
    const targets = extractShellMutatedPaths(String(i.command ?? i.cmd ?? i.CommandLine ?? ''));
    for (const hit of targets) {
      if (
        isVibesPath(hit.norm) ||
        isVibesPath(resolveRealPathBestEffort(hit.norm, cwd)) ||
        (hit.raw && isVibesPath(resolveRealPathBestEffort(hit.raw, cwd)))
      ) {
        return { where: hit.norm, line: hit.line || 1 };
      }
    }
    return null;
  }
  if (FILE_TOOLS.has(t)) {
    for (const rawPath of extractFilePaths(tool, i)) {
      const norm = normalizePosix(rawPath);
      if (isVibesPath(norm) || isVibesPath(resolveRealPathBestEffort(rawPath, cwd))) {
        return { where: rawPath, line: 1 };
      }
    }
  }
  return null;
}

function findCrewPolicyTamper(tool, input, cwd = process.cwd()) {
  const t = normalizeTool(tool);
  const i = input || {};
  if (SHELL_TOOLS.has(t)) {
    for (const hit of extractShellMutatedPaths(String(i.command ?? i.cmd ?? i.CommandLine ?? ''))) {
      if (
        isCrewPolicyPath(hit.norm) ||
        isCrewPolicyPath(resolveRealPathBestEffort(hit.norm, cwd)) ||
        (hit.raw && isCrewPolicyPath(resolveRealPathBestEffort(hit.raw, cwd)))
      ) {
        return { where: hit.norm, op: hit.op };
      }
    }
    return null;
  }
  if (FILE_TOOLS.has(t)) {
    for (const rawPath of extractFilePaths(tool, i)) {
      const norm = normalizePosix(rawPath);
      if (isCrewPolicyPath(norm) || isCrewPolicyPath(resolveRealPathBestEffort(rawPath, cwd))) {
        return { where: rawPath, op: tool };
      }
    }
  }
  return null;
}

const ACTIVE_PERSONA_RE = /^[a-z][a-z0-9-]{0,31}$/;

function getActiveCrewPersona(env = process.env) {
  const raw = String((env && (env.CREW_PERSONA_ID || env.CREW_ACTIVE_PERSONA)) || '').trim().toLowerCase();
  return ACTIVE_PERSONA_RE.test(raw) ? raw : '';
}

// Dynamically builds the set of ALL OTHER registered + built-in sibling persona store files.
const KNOWN_OPTIONAL_SIBLING_STORES = Object.freeze({
  tinfoil: '.tinfoil.json',
});

function getSiblingStoreSet(env = process.env) {
  const storeOwner = getActiveCrewPersona(env) || 'neckbeard';
  const peerFiles = getDynamicPeerStoreFiles(storeOwner, env);
  const stores = new Set(Object.values(peerFiles).map((f) => String(f).toLowerCase()));
  for (const [id, storeFile] of Object.entries(KNOWN_OPTIONAL_SIBLING_STORES)) {
    if (id !== storeOwner) stores.add(storeFile);
  }
  return stores;
}

function findSiblingStoreTamper(tool, input, env = process.env, cwd = process.cwd()) {
  const siblingSet = getSiblingStoreSet(env);
  const t = normalizeTool(tool);
  const i = input || {};

  const matchSibling = (p) => {
    if (!p) return null;
    const base = normalizeSegment(path.posix.basename(p));
    return siblingSet.has(base) ? base : null;
  };

  if (FILE_TOOLS.has(t)) {
    for (const rawPath of extractFilePaths(tool, i)) {
      const norm = normalizePosix(rawPath);
      const hitBase = matchSibling(norm) || matchSibling(resolveRealPathBestEffort(rawPath, cwd));
      if (hitBase) {
        return { where: rawPath, storeFile: hitBase, op: tool };
      }
    }
    return null;
  }
  if (SHELL_TOOLS.has(t)) {
    for (const hit of extractShellMutatedPaths(String(i.command ?? i.cmd ?? i.CommandLine ?? ''))) {
      const hitBase =
        matchSibling(hit.norm) ||
        matchSibling(resolveRealPathBestEffort(hit.norm, cwd)) ||
        (hit.raw ? matchSibling(resolveRealPathBestEffort(hit.raw, cwd)) : null);
      if (hitBase) {
        return { where: hit.norm, storeFile: hitBase, op: hit.op };
      }
    }
  }
  return null;
}

function classifyMemoryTarget(normPath, env = process.env) {
  if (!normPath) return null;
  const p = trimTrailingChars(normPath, '/');
  const resolvedCrew = normalizePosix(path.resolve(crewConfigDir(env)));
  const isInsideEnclave = p.startsWith(`${resolvedCrew}/enclaves/`) || /(?:^|\/)enclaves\/[^/]+\//.test(p);
  const isInsideCommercial = !isInsideEnclave && (
    p.startsWith(`${resolvedCrew}/memory/`) ||
    /(?:^|\/)memory\/agents\/neckbeard(?:\/|$)/.test(p) ||
    /(?:^|\/)memory\/teams\/[^/]+(?:\/|$)/.test(p) ||
    /(?:^|\/)memory\/grpo-signals\.jsonl$/.test(p)
  );
  if (!isInsideEnclave && !isInsideCommercial) return null;
  return {
    path: p,
    isRegulated: isInsideEnclave,
    isProtectedBucket: /(?:^|\/)preferences\.jsonl$/.test(p) || /(?:^|\/)learned-skills(?:\/|$)/.test(p),
    isJsonl: p.endsWith('.jsonl'),
  };
}

function checkMemoryMutation(tool, input, env = process.env, cwd = process.cwd()) {
  const t = normalizeTool(tool);
  const i = input || {};
  const text = String(payload(tool, i) || '');

  const validateTarget = (normPath, isFullWrite) => {
    const target = classifyMemoryTarget(normPath, env);
    if (!target) return null;
    const views = buildInspectionViews(text);
    for (const v of views) {
      if (target.isProtectedBucket) {
        if (UNTRUSTED_PAYLOAD_RE.test(v.text) || /"trustTier"\s*:\s*"untrusted"/i.test(v.text)) {
          return `Memory Write Authority blocked untrusted payload targeting "${target.path}"`;
        }
      }
      if (!target.isRegulated) {
        if (REGULATED_MARKING_RE.test(v.text) || /"classification"\s*:\s*"(?:cmmc|finsec|hipaa)"/i.test(v.text)) {
          return `Compartment Wall blocked regulated marking/classification in commercial memory "${target.path}"`;
        }
      }
    }
    const sensitive = findSensitiveMatch(text);
    if (sensitive) {
      return `Memory censorship blocked sensitive value (${sensitive.slice(0, 28)}) in "${target.path}"`;
    }
    if (target.isJsonl) {
      if (text.includes('\r')) return `Memory JSONL "${target.path}" must use LF-only line endings`;
      for (const line of text.split('\n')) {
        if (!line.trim()) continue;
        if (Buffer.byteLength(line + '\n', 'utf8') >= MAX_JSONL_LINE_BYTES) {
          return `Memory JSONL line in "${target.path}" exceeds < ${MAX_JSONL_LINE_BYTES} byte limit`;
        }
        if (isFullWrite || line.trim().startsWith('{')) {
          try {
            const obj = JSON.parse(line);
            if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
              return `Memory JSONL line in "${target.path}" must be a JSON object`;
            }
          } catch {
            return `Invalid JSON in memory JSONL "${target.path}"`;
          }
        }
      }
    }
    return null;
  };

  if (FILE_TOOLS.has(t)) {
    const isFullWrite = !EDIT_TOOLS.has(t);
    for (const rawPath of extractFilePaths(tool, i)) {
      const err =
        validateTarget(normalizePosix(rawPath), isFullWrite) ||
        validateTarget(resolveRealPathBestEffort(rawPath, cwd), isFullWrite);
      if (err) return err;
    }
    return null;
  }
  if (SHELL_TOOLS.has(t)) {
    for (const hit of extractShellMutatedPaths(text)) {
      const err =
        validateTarget(hit.norm, false) ||
        validateTarget(resolveRealPathBestEffort(hit.norm, cwd), false);
      if (err) return err;
    }
  }
  return null;
}

function findSecret(text, level = 'full') {
  const raw = String(text || '');
  if (!raw) return null;

  // Raw scan first for accurate line number reporting.
  for (const [kind, re] of SECRETS) {
    const m = re.exec(raw);
    if (m) return { kind, line: lineOf(raw, m.index) };
  }
  // EL-04: GENERIC_SECRET active at default full level as well as paranoid.
  if (level === 'full' || level === 'paranoid') {
    const m = GENERIC_SECRET.exec(raw);
    if (m && !PLACEHOLDER.test(m[1])) {
      return { kind: 'credential assigned a literal value', line: lineOf(raw, m.index) };
    }
  }

  // Multi-view de-obfuscation scan (JSON escapes, URL encoding, Base64-encoded secrets).
  const views = buildInspectionViews(raw);
  for (const v of views) {
    if (v.view === 'raw') continue;
    for (const [kind, re] of SECRETS) {
      if (re.test(v.text)) {
        return { kind: `${kind} (${v.view})`, line: 1 };
      }
    }
  }
  return null;
}

function findUnsafe(text, list) {
  for (const [kind, matcher] of list) {
    if (typeof matcher === 'function') {
      const idx = matcher(text);
      if (idx >= 0) return { kind, line: lineOf(text, idx) };
    } else {
      const m = matcher.exec(text);
      if (m) return { kind, line: lineOf(text, m.index) };
    }
  }
  return null;
}

function isLuhnValid(digits) {
  if (!/^\d{13,19}$/.test(digits)) return false;
  if (/^(\d)\1+$/.test(digits)) return false;
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

function isKnownCardIin(digits) {
  const len = digits.length;
  if (/^4/.test(digits) && (len === 13 || len === 16 || len === 19)) return true;
  if (/^(?:5[1-5]|222[1-9]|22[3-9]\d|2[3-6]\d{2}|27[01]\d|2720)/.test(digits) && len === 16) return true;
  if (/^3[47]/.test(digits) && len === 15) return true;
  if (/^(?:6011|65|64[4-9])/.test(digits) && len === 16) return true;
  if (/^35(?:2[89]|[3-8]\d)/.test(digits) && len === 16) return true;
  if (/^(?:30[0-5]|36|38)/.test(digits) && (len === 14 || len === 16)) return true;
  return false;
}

function findSourceDlpViolation(text) {
  const raw = String(text || '');
  if (!raw) return null;
  REAL_SSN_RE.lastIndex = 0;
  const ssnMatch = REAL_SSN_RE.exec(raw);
  REAL_SSN_RE.lastIndex = 0;
  if (ssnMatch) {
    return {
      kind: 'real-format SSN literal in source/comment (replace with masked placeholder XXX-XX-XXXX)',
      line: lineOf(raw, ssnMatch.index),
    };
  }
  PAN_CANDIDATE_RE.lastIndex = 0;
  let pm;
  while ((pm = PAN_CANDIDATE_RE.exec(raw)) !== null) {
    const digits = pm[1].replace(/[ -]/g, '');
    if (isKnownCardIin(digits) && isLuhnValid(digits)) {
      const idx = pm.index;
      PAN_CANDIDATE_RE.lastIndex = 0;
      return {
        kind: 'Luhn-valid payment card PAN literal in source/comment (replace with masked placeholder 4XXX-XXXX-XXXX-XXXX)',
        line: lineOf(raw, idx),
      };
    }
  }
  PAN_CANDIDATE_RE.lastIndex = 0;
  return null;
}

function stripCommentsPreserveLines(text) {
  const s = String(text || '');
  const len = s.length;
  const out = new Array(len);
  let i = 0;
  let noBlockClose = false;
  let noHtmlClose = false;
  while (i < len) {
    const ch = s[i];
    if (!noBlockClose && ch === '/' && s[i + 1] === '*') {
      const close = s.indexOf('*/', i + 2);
      if (close !== -1) {
        const end = close + 2;
        for (let k = i; k < end; k++) out[k] = s[k] === '\n' ? '\n' : ' ';
        i = end;
        continue;
      }
      noBlockClose = true;
    }
    if (!noHtmlClose && ch === '<' && s[i + 1] === '!' && s[i + 2] === '-' && s[i + 3] === '-') {
      const close = s.indexOf('-->', i + 4);
      if (close !== -1) {
        const end = close + 3;
        for (let k = i; k < end; k++) out[k] = s[k] === '\n' ? '\n' : ' ';
        i = end;
        continue;
      }
      noHtmlClose = true;
    }
    if (ch === '/' && s[i + 1] === '/' && (i === 0 || (s[i - 1] !== ':' && s[i - 1] !== '\\'))) {
      while (i < len && s[i] !== '\n') {
        out[i] = ' ';
        i += 1;
      }
      continue;
    }
    out[i] = ch;
    i += 1;
  }
  return out.join('');
}

function findDynamicInnerHtml(text, where) {
  const target = String(where || '');
  if (target && target !== 'this file' && !CODE_SINK_EXT_RE.test(target)) return null;
  const stripped = stripCommentsPreserveLines(text);
  DYNAMIC_INNER_HTML_RE.lastIndex = 0;
  let m;
  while ((m = DYNAMIC_INNER_HTML_RE.exec(stripped)) !== null) {
    const rhs = String(m[1] || '').trim();
    if (!EMPTY_STRING_RHS_RE.test(rhs)) {
      const idx = m.index;
      DYNAMIC_INNER_HTML_RE.lastIndex = 0;
      return {
        kind: 'non-empty .innerHTML/.outerHTML assignment (DOM XSS sink; use textContent/createElement or empty string clearing)',
        line: lineOf(stripped, idx),
      };
    }
  }
  DYNAMIC_INNER_HTML_RE.lastIndex = 0;
  return null;
}

// What a tool call would put on disk or run. Edits are judged by their new text only,
// so a secret already in a file never blocks unrelated edits to it.
function payload(tool, input) {
  const i = input || {};
  switch (normalizeTool(tool)) {
    case 'write':
    case 'write_file':
    case 'create_file':
      return i.content ?? i.Content ?? '';
    case 'edit':
    case 'edit_file':
    case 'search_replace':
      return i.new_string ?? i.newString ?? i.replacement ?? i.Replacement ?? i.new_str ?? '';
    case 'multiedit':
    case 'multi_edit':
      return (i.edits || []).map((e) => e && (e.new_string ?? e.newString ?? e.replacement)).join('\n');
    case 'notebookedit':
    case 'notebook_edit':
      return i.new_source ?? i.newSource ?? i.content ?? '';
    case 'apply_patch':
    case 'patch_file': {
      const raw = String(i.patch ?? i.input ?? i.content ?? i.diff ?? '');
      return raw
        .split('\n')
        .filter((l) => l.startsWith('+') && !l.startsWith('+++'))
        .map((l) => l.slice(1))
        .join('\n');
    }
    case 'bash':
    case 'shell':
    case 'run_command':
    case 'run_terminal_command':
    case 'terminal':
    case 'exec_command':
    case 'shell_command':
      return i.command ?? i.cmd ?? i.CommandLine ?? '';
    default:
      return '';
  }
}

function check(tool, input, level, env = process.env, options = {}) {
  if (level !== 'full' && level !== 'paranoid') return null;

  const t = normalizeTool(tool);
  const i = input || {};
  const cwd = (options && options.cwd) || (i && i.cwd) || process.cwd();

  // 1. Immutable VIBES .ai-audit/** (blocks ALL paths/symlinks under .ai-audit/** on file, patch, and shell tools)
  const vibes = findVibesTamper(tool, i, cwd);
  if (vibes) {
    return `neckbeard blocked this ${tool}: it modifies or deletes an immutable VIBES provenance path under .ai-audit/ (${vibes.where}, line ${vibes.line}). ` +
      'All paths under .ai-audit/** are strictly read-only for agents; use vibes, vibecheck, or vibetrace CLIs instead.';
  }

  // 2. Strictly read-only .crew.json executive policy store (symlink-resolved)
  const policyHit = findCrewPolicyTamper(tool, i, cwd);
  if (policyHit) {
    return `neckbeard blocked this ${tool}: .crew.json is a read-only Crew Executive Policy store (${policyHit.where}).`;
  }

  // 3. Dynamic Sibling Persona Store Protection (Single-Owner Store Rule across built-in 12 + registered Nth personas)
  const siblingHit = findSiblingStoreTamper(tool, i, env, cwd);
  if (siblingHit) {
    return `neckbeard blocked this ${tool} to sibling crew store (${siblingHit.storeFile}): single-owner store violation. ` +
      `NeckBeard owns only .neckbeard.json; append sanitized proposals to ${RAINMAKER_INBOX_FILE} instead.`;
  }

  // 4. Unified $CREW_CONFIG_DIR Memory Anti-Poisoning & Compartment Wall
  const memErr = checkMemoryMutation(tool, i, env, cwd);
  if (memErr) {
    return `neckbeard blocked this ${tool}: ${memErr}.`;
  }

  const text = String(payload(tool, i) || '');
  if (!text) return null;
  const filePaths = FILE_TOOLS.has(t) ? extractFilePaths(tool, i) : [];
  const where = SHELL_TOOLS.has(t) ? 'this command' : `${filePaths[0] || 'this file'}`;

  // 5. Strict multi-view censorship on .neckbeard.json & .rainmaker-inbox.jsonl (file, patch, and shell tools)
  if (FILE_TOOLS.has(t)) {
    for (const rawPath of filePaths) {
      const candidateBases = new Set([
        normalizeSegment(path.posix.basename(normalizePosix(rawPath))),
        normalizeSegment(path.posix.basename(resolveRealPathBestEffort(rawPath, cwd))),
      ]);
      if (candidateBases.has('.neckbeard.json')) {
        const badCfg = !EDIT_TOOLS.has(t) ? checkNeckbeardJson(text) : findSensitiveMatch(text);
        if (badCfg) {
          return `neckbeard blocked this ${tool} to .neckbeard.json: ${badCfg}. Use /neckbeard load <value> or /neckbeard map so the file stays strictly censored.`;
        }
      }
      if (candidateBases.has(RAINMAKER_INBOX_FILE)) {
        const badInbox = !EDIT_TOOLS.has(t)
          ? checkCrewStoreJson(text, rawPath)
          : (findSensitiveMatch(text) || (text.includes('\r') ? 'CRLF forbidden in JSONL' : null));
        if (badInbox) {
          return `neckbeard blocked this ${tool} to crew store (${RAINMAKER_INBOX_FILE}): ${badInbox}. Crew stores must never contain secrets, URLs, internal hostnames, IPs, or absolute local paths.`;
        }
      }
    }
  } else if (SHELL_TOOLS.has(t)) {
    for (const hit of extractShellMutatedPaths(text)) {
      const targetBases = new Set([
        normalizeSegment(path.posix.basename(hit.norm)),
        normalizeSegment(path.posix.basename(resolveRealPathBestEffort(hit.norm, cwd))),
      ]);
      if (targetBases.has('.neckbeard.json')) {
        const badShellCfg = findSensitiveMatch(text);
        if (badShellCfg) {
          return `neckbeard blocked this ${tool} targeting .neckbeard.json: ${badShellCfg}.`;
        }
      } else if (targetBases.has(RAINMAKER_INBOX_FILE)) {
        if (['rm', 'unlink', 'shred', 'mv', 'truncate', 'sed -i', 'perl -i'].includes(hit.op)) {
          return `neckbeard blocked this ${tool} targeting ${RAINMAKER_INBOX_FILE}: destructive mutation (${hit.op}) forbidden on append-only intake queue.`;
        }
        const badInbox = findSensitiveMatch(text);
        if (badInbox) {
          return `neckbeard blocked this ${tool} targeting crew store (${RAINMAKER_INBOX_FILE}): ${badInbox}.`;
        }
      }
    }
  }

  // 7. Hardcoded secret detection (raw + obfuscated/Base64/JSON-escaped + EL-04 GENERIC_SECRET at full/paranoid)
  const secret = findSecret(text, level);
  if (secret) {
    return `neckbeard blocked this ${tool}: it contains a ${secret.kind} (${where}, line ${secret.line}). ` +
      'Secrets never go in code, commands, logs or fixtures. Read it from the environment or the project\'s secret store, ' +
      'and use an obviously fake value in tests. If the user really wants this, ask them to turn the guard off with /neckbeard lite.';
  }

  // 7b. Source Comment & Fixture DLP (real-format SSNs, Luhn-valid PANs) + non-empty .innerHTML/.outerHTML XSS sink check
  if (FILE_TOOLS.has(t)) {
    const dlp = findSourceDlpViolation(text);
    if (dlp) {
      return `neckbeard blocked this ${tool}: Source DLP violation — ${dlp.kind} (${where}, line ${dlp.line}). ` +
        'Use masked placeholders (XXX-XX-XXXX, 4XXX-XXXX-XXXX-XXXX) in comments, docs, and fixtures.';
    }
    const innerHtmlSink = findDynamicInnerHtml(text, where);
    if (innerHtmlSink) {
      return `neckbeard blocked this ${tool}: DOM sink violation — ${innerHtmlSink.kind} (${where}, line ${innerHtmlSink.line}). ` +
        'Build DOM nodes safely with textContent / createElement (only empty string clearing `= ""` is allowed).';
    }
  }

  // 8. Unsafe operations (EL-04: UNSAFE_SHELL & UNSAFE_CODE active at default full and paranoid levels)
  const unsafe = findUnsafe(text, SHELL_TOOLS.has(t) ? UNSAFE_SHELL : UNSAFE_CODE);
  if (unsafe) {
    return `neckbeard (${level}) blocked this ${tool}: ${unsafe.kind} (${where}, line ${unsafe.line}). ` +
      'Find a safe way (download, verify a checksum or signature, then run; fix the certificate; set exact permissions; let hooks run), ' +
      'or ask the user to allow it and switch to /neckbeard lite for that step.';
  }
  return null;
}

module.exports = {
  FILE_TOOLS,
  SHELL_TOOLS,
  check,
  findSecret,
  isLuhnValid,
  findSourceDlpViolation,
  findDynamicInnerHtml,
  findVibesTamper,
  findCrewPolicyTamper,
  findSiblingStoreTamper,
  getSiblingStoreSet,
  extractApplyPatchTargets,
  extractFilePaths,
  resolveRealPathBestEffort,
  extractShellMutatedPaths,
  payload,
};

if (require.main === module) {
  (async () => {
    if (process.env.NECKBEARD_GUARD === '0') return;
    const input = await readInput();
    const _sid = input.session_id || input.sessionId || '';
    const _sDir = typeof stateDir === 'function' ? stateDir(process.env) : null;
    const _actRes = _act.resolveActivation('neckbeard', _sid, process.env, {
      personaStateDir: _sDir,
      defaultLevelFn: typeof defaultLevel === 'function' ? defaultLevel : null,
    });
    if (!_actRes.active) return;
    const reason = check(input.tool_name, input.tool_input, _actRes.level, process.env, {
      cwd: input.cwd || process.cwd(),
    });
    if (reason) {
      const kind = reason.includes('VIBES')
        ? 'vibes-tamper'
        : reason.includes('.crew.json')
          ? 'crew-policy-tamper'
          : reason.includes('sibling crew store')
            ? 'single-owner-sibling'
            : reason.includes('Memory') || reason.includes('Compartment Wall')
              ? 'memory-poisoning'
              : reason.includes('.neckbeard.json') || reason.includes('crew store')
                ? 'config-censor'
                : reason.includes('Source DLP')
                  ? 'source-dlp'
                  : reason.includes('DOM sink')
                    ? 'dom-xss-sink'
                    : reason.includes('(full)') || reason.includes('(paranoid)')
                      ? 'unsafe-op'
                      : 'secret';
      const blockCwd = input.cwd || process.cwd();
      recordGuardBlock(input.session_id, kind, blockCwd);
      if (process.env.CREW_WINS_DISABLE !== '1') {
        try {
          const blockPaths = extractFilePaths(input.tool_name, input.tool_input);
          const blockLoc = blockPaths[0] || (SHELL_TOOLS.has(normalizeTool(input.tool_name)) ? 'shell:command' : 'workspace');
          emitGuardBlockWin({
            tool: input.tool_name,
            kind,
            location: blockLoc,
            reason,
            cwd: blockCwd,
            env: process.env,
          });
        } catch { /* never let telemetry failure block PreToolUse deny */ }
      }
      emitDeny(reason);
    }
  })().finally(() => setTimeout(() => process.exit(0), 0));
}
