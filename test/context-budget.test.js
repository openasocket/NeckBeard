'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const { detectCrewEnsemble } = require('../hooks/ensemble');
const { SYNC_ITEMS } = require('../scripts/install-all');
const {
  REQUIRED_HEADLESS_BROWSER_ARGS,
  buildSafeHeadlessBrowserArgs,
} = require('../engine/mcp-adapter');

const ROOT = path.resolve(__dirname, '..');
const MAX_SKILL_DESCRIPTION_BYTES = 140;
const MAX_CONTEXT_FILE_BYTES = 24 * 1024; // 24 KiB
const MAX_EMBEDDED_DATA_BLOB_BYTES = 4 * 1024; // 4 KiB
const LOCAL_WORKSPACE_TOKEN = 'dev-' + 'shit';

function p(rel) {
  return path.join(ROOT, rel);
}

function walkFiles(dirAbs, out = []) {
  const entries = fs.readdirSync(dirAbs, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const ent of entries) {
    const full = path.join(dirAbs, ent.name);
    if (ent.isDirectory()) {
      walkFiles(full, out);
    } else {
      out.push(full);
    }
  }
  return out;
}

function validateSkillFrontmatter(raw, label) {
  const fmMatch = String(raw || '').match(/^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/);
  assert.ok(fmMatch, `${label} must start with YAML frontmatter`);
  const fmLines = fmMatch[1].split(/\r?\n/);

  let descIdx = -1;
  let descRawVal = null;
  let disableModelInvocationCount = 0;
  let disableModelInvocation = false;

  for (let i = 0; i < fmLines.length; i += 1) {
    const line = fmLines[i];
    const descMatch = line.match(/^description:\s*(.*)$/);
    if (descMatch) {
      assert.strictEqual(descIdx, -1, `${label} must declare only one description key`);
      descIdx = i;
      descRawVal = descMatch[1].trim();
    }
    const disableMatch = line.match(/^disable-model-invocation:\s*(.*)$/);
    if (disableMatch) {
      disableModelInvocationCount += 1;
      assert.strictEqual(
        disableModelInvocationCount,
        1,
        `${label} must declare only one disable-model-invocation key`
      );
      disableModelInvocation = disableMatch[1].trim() === 'true';
    }
  }

  assert.ok(descIdx >= 0 && descRawVal !== null, `${label} must declare description`);
  assert.ok(descRawVal.length > 0, `${label} description must be non-empty on a single line`);
  assert.ok(
    !/^[|>][+-]?\d*$/.test(descRawVal),
    `${label} description must be single-line (no YAML block scalar "${descRawVal}")`
  );
  if (descIdx + 1 < fmLines.length) {
    assert.ok(
      !/^[ \t]+\S/.test(fmLines[descIdx + 1]),
      `${label} description must be single-line (found indented continuation line)`
    );
  }

  let unquoted = descRawVal;
  if (
    (unquoted.startsWith('"') && unquoted.endsWith('"') && unquoted.length >= 2) ||
    (unquoted.startsWith("'") && unquoted.endsWith("'") && unquoted.length >= 2)
  ) {
    unquoted = unquoted.slice(1, -1);
  }
  assert.ok(!/[\r\n]/.test(unquoted), `${label} description must be single-line`);
  const descBytes = Buffer.byteLength(unquoted, 'utf8');
  assert.ok(
    descBytes <= MAX_SKILL_DESCRIPTION_BYTES,
    `${label} description must be <= ${MAX_SKILL_DESCRIPTION_BYTES} UTF-8 bytes, got ${descBytes}`
  );
  assert.strictEqual(
    disableModelInvocation,
    true,
    `${label} must set disable-model-invocation: true`
  );
  return { description: unquoted, descBytes };
}

function validateOpenAiYaml(raw, label) {
  const text = String(raw || '');
  assert.match(text, /^policy:\s*$/m, `${label} must declare a policy: mapping`);
  assert.match(
    text,
    /^[ \t]+allow_implicit_invocation:\s*false\s*$/m,
    `${label} must set policy.allow_implicit_invocation: false`
  );
  assert.ok(
    !/allow_implicit_invocation:\s*true\b/i.test(text),
    `${label} must not set allow_implicit_invocation: true`
  );
}

function detectEmbeddedDatasetBlob(text, label, maxBlobBytes = MAX_EMBEDDED_DATA_BLOB_BYTES) {
  const content = String(text || '');

  // 1. Fenced data blocks (```json / ```csv / ```tsv / ```jsonl / ```ndjson / etc.) or any fenced block > maxBlobBytes containing JSON/CSV data
  const fenceRe = /^```([a-zA-Z0-9_.-]*)[ \t]*\r?\n([\s\S]*?)^```[ \t]*$/gm;
  let m;
  while ((m = fenceRe.exec(content)) !== null) {
    const lang = (m[1] || '').toLowerCase();
    const body = m[2] || '';
    const bodyBytes = Buffer.byteLength(body, 'utf8');
    if (bodyBytes <= maxBlobBytes) continue;
    const isDataLang = /^(?:json|jsonl|ndjson|csv|tsv|yaml|yml|xml|sql|data)$/.test(lang);
    const trimmed = body.trim();
    let looksLikeJson = false;
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        JSON.parse(trimmed);
        looksLikeJson = true;
      } catch {
        looksLikeJson = true; // large braced/bracketed data block
      }
    }
    const csvLines = body
      .split(/\r?\n/)
      .filter((line) => (line.match(/,/g) || []).length >= 2 || (line.match(/\t/g) || []).length >= 2);
    if (isDataLang || looksLikeJson || csvLines.length >= 20) {
      return `${label} embeds a ${bodyBytes}-byte fenced data block (lang="${lang || 'plain'}", limit ${maxBlobBytes} B)`;
    }
  }

  // 2. Unfenced contiguous JSONL / raw JSON / CSV / TSV runs > maxBlobBytes
  const lines = content.split(/\r?\n/);
  let jsonRunBytes = 0;
  let jsonRunLines = 0;
  let csvRunBytes = 0;
  let csvRunLines = 0;
  let rawJsonBraceDepth = 0;
  let rawJsonAccumBytes = 0;

  for (const line of lines) {
    const trimmed = line.trim();
    const lineBytes = Buffer.byteLength(line + '\n', 'utf8');

    // Track multi-line raw JSON object/array blocks outside markdown prose
    if (rawJsonBraceDepth === 0 && (trimmed.startsWith('{') || trimmed.startsWith('['))) {
      const opens = (trimmed.match(/[{[]/g) || []).length;
      const closes = (trimmed.match(/[}\]]/g) || []).length;
      if (opens > closes) {
        rawJsonBraceDepth = opens - closes;
        rawJsonAccumBytes = lineBytes;
      } else if (lineBytes > maxBlobBytes) {
        return `${label} embeds a ${lineBytes}-byte raw JSON line (limit ${maxBlobBytes} B)`;
      }
    } else if (rawJsonBraceDepth > 0) {
      rawJsonAccumBytes += lineBytes;
      const opens = (trimmed.match(/[{[]/g) || []).length;
      const closes = (trimmed.match(/[}\]]/g) || []).length;
      rawJsonBraceDepth = Math.max(0, rawJsonBraceDepth + opens - closes);
      if (rawJsonAccumBytes > maxBlobBytes) {
        return `${label} embeds a ${rawJsonAccumBytes}-byte raw JSON blob (limit ${maxBlobBytes} B)`;
      }
      if (rawJsonBraceDepth === 0) rawJsonAccumBytes = 0;
    }

    // Track contiguous JSONL lines
    if (
      (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
      (trimmed.startsWith('[') && trimmed.endsWith(']'))
    ) {
      jsonRunBytes += lineBytes;
      jsonRunLines += 1;
      if (jsonRunBytes > maxBlobBytes && jsonRunLines >= 5) {
        return `${label} embeds a ${jsonRunBytes}-byte JSONL blob (${jsonRunLines} lines, limit ${maxBlobBytes} B)`;
      }
    } else {
      jsonRunBytes = 0;
      jsonRunLines = 0;
    }

    // Track contiguous CSV / TSV rows (exclude Markdown prose/lists/headings/tables)
    const isMarkdownSyntax = /^(?:#|>|\||[-*+]\s|\d+\.\s|```)/.test(trimmed);
    const commaCount = (trimmed.match(/,/g) || []).length;
    const tabCount = (trimmed.match(/\t/g) || []).length;
    const isLikelyCsvRow =
      trimmed.length > 0 &&
      !isMarkdownSyntax &&
      ((commaCount >= 2 && !/\s{2,}/.test(trimmed) && !/[.!?]\s+[A-Z]/.test(trimmed)) || tabCount >= 2);
    if (isLikelyCsvRow) {
      csvRunBytes += lineBytes;
      csvRunLines += 1;
      if (csvRunBytes > maxBlobBytes && csvRunLines >= 20) {
        return `${label} embeds a ${csvRunBytes}-byte CSV/TSV dataset blob (${csvRunLines} rows, limit ${maxBlobBytes} B)`;
      }
    } else {
      csvRunBytes = 0;
      csvRunLines = 0;
    }
  }

  return null;
}

function stripJsCommentsAndNonKeyStrings(source) {
  const s = String(source || '');
  const len = s.length;
  let out = '';
  let i = 0;
  let lastSig = '';
  const regexPrevChars = new Set(['', '(', '[', '{', ',', ';', ':', '=', '!', '?', '&', '|', '^', '~', '+', '-', '*', '%', '<', '>']);
  const regexPrevKeywords = new Set(['return', 'throw', 'case', 'in', 'of', 'typeof', 'void', 'delete', 'new', 'yield', 'await']);

  function lastWord() {
    const m = out.match(/([A-Za-z_$][\w$]*)\s*$/);
    return m ? m[1] : '';
  }

  while (i < len) {
    const ch = s[i];
    const next = i + 1 < len ? s[i + 1] : '';

    // Line comment
    if (ch === '/' && next === '/') {
      i += 2;
      while (i < len && s[i] !== '\n') i += 1;
      continue;
    }

    // Block comment
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < len && !(s[i] === '*' && s[i + 1] === '/')) {
        if (s[i] === '\n') out += '\n';
        i += 1;
      }
      i += 2;
      out += ' ';
      continue;
    }

    // Regex literal heuristic
    if (ch === '/' && (regexPrevChars.has(lastSig) || regexPrevKeywords.has(lastWord()))) {
      let j = i + 1;
      let inClass = false;
      let closed = false;
      while (j < len && s[j] !== '\n') {
        if (s[j] === '\\') {
          j += 2;
          continue;
        }
        if (s[j] === '[') inClass = true;
        else if (s[j] === ']') inClass = false;
        else if (s[j] === '/' && !inClass) {
          closed = true;
          j += 1;
          while (j < len && /[a-z]/i.test(s[j])) j += 1;
          break;
        }
        j += 1;
      }
      if (closed) {
        out += '/_/';
        lastSig = '/';
        i = j;
        continue;
      }
    }

    // Single- or double-quoted string literal
    if (ch === "'" || ch === '"') {
      const quote = ch;
      let j = i + 1;
      let body = '';
      while (j < len && s[j] !== '\n') {
        if (s[j] === '\\') {
          body += s.slice(j, j + 2);
          j += 2;
          continue;
        }
        if (s[j] === quote) {
          j += 1;
          break;
        }
        body += s[j];
        j += 1;
      }
      // Preserve quoted property key `'shell'` / `"shell"` when immediately followed by `:`
      let k = j;
      while (k < len && (s[k] === ' ' || s[k] === '\t')) k += 1;
      if (body === 'shell' && s[k] === ':') {
        out += quote + 'shell' + quote;
      } else {
        out += quote + quote;
      }
      lastSig = quote;
      i = j;
      continue;
    }

    // Template literal (preserve `${...}` expression code while blanking static text)
    if (ch === '`') {
      out += '`';
      i += 1;
      while (i < len) {
        if (s[i] === '\\') {
          i += 2;
          continue;
        }
        if (s[i] === '`') {
          out += '`';
          i += 1;
          break;
        }
        if (s[i] === '$' && s[i + 1] === '{') {
          out += '${';
          i += 2;
          let depth = 1;
          let expr = '';
          while (i < len && depth > 0) {
            if (s[i] === '{') depth += 1;
            else if (s[i] === '}') {
              depth -= 1;
              if (depth === 0) {
                i += 1;
                break;
              }
            }
            expr += s[i];
            i += 1;
          }
          out += stripJsCommentsAndNonKeyStrings(expr) + '}';
          continue;
        }
        if (s[i] === '\n') out += '\n';
        i += 1;
      }
      lastSig = '`';
      continue;
    }

    out += ch;
    if (!/\s/.test(ch)) lastSig = ch;
    i += 1;
  }

  return out;
}

function scanToolingSourceHygiene(source, label) {
  const text = String(source || '');
  const codeOnly = stripJsCommentsAndNonKeyStrings(text);
  const violations = [];

  if (/\bshell\s*:\s*true\b|['"]shell['"]\s*:\s*true\b/.test(codeOnly)) {
    violations.push(`${label} must not set shell: true`);
  }
  if (/\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:env\s+)?(?:ba|z|da|k|a)?sh\b/i.test(text)) {
    violations.push(`${label} must not pipe curl/wget into a shell`);
  }
  if (
    /(?:^|[^A-Za-z0-9_])\/(?:Users|home)\/[A-Za-z0-9._-]+\//.test(text) ||
    /[A-Za-z]:\\{1,2}Users\\{1,2}[A-Za-z0-9._-]+\\{1,2}/i.test(text)
  ) {
    violations.push(`${label} must not contain hardcoded local home directory paths`);
  }
  if (text.includes(LOCAL_WORKSPACE_TOKEN)) {
    violations.push(`${label} must not contain hardcoded local workspace paths`);
  }
  if (/--headless\b|--remote-debugging-(?:port|address)\b/.test(text)) {
    if (!text.includes('--use-mock-keychain')) {
      violations.push(`${label} defines headless Chrome/CDP args without --use-mock-keychain`);
    }
    if (!text.includes('--password-store=basic')) {
      violations.push(`${label} defines headless Chrome/CDP args without --password-store=basic`);
    }
  }

  return violations;
}

function assertRepoContainedFile(rootDir, relPath, label = relPath) {
  assert.strictEqual(typeof relPath, 'string', `${label} must be a string`);
  assert.ok(relPath.length > 0, `${label} must be non-empty`);
  assert.ok(!/[\x00-\x1f\x7f]/.test(relPath), `${label} must not contain control characters`);
  assert.ok(!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(relPath), `${label} must not be a URL or drive-qualified path`);
  assert.ok(!path.isAbsolute(relPath), `${label} must be a relative path`);
  assert.ok(!relPath.includes('\\'), `${label} must use POSIX forward slashes`);

  const segments = relPath.split('/');
  for (const seg of segments) {
    assert.ok(seg.length > 0 && seg !== '.' && seg !== '..', `${label} contains unsafe path segment "${seg}"`);
  }

  const rootReal = fs.realpathSync(rootDir);
  const candidate = path.resolve(rootReal, relPath);
  assert.ok(
    candidate.startsWith(rootReal + path.sep),
    `${label} escapes repository root before canonicalization`
  );

  // Reject symlink anywhere along the relative path
  let cur = rootReal;
  for (const seg of segments) {
    cur = path.join(cur, seg);
    const lstat = fs.lstatSync(cur);
    assert.strictEqual(lstat.isSymbolicLink(), false, `${label} must not traverse or target a symlink (${cur})`);
  }

  const finalLstat = fs.lstatSync(candidate);
  assert.strictEqual(finalLstat.isFile(), true, `${label} must exist as a regular file`);

  const canonical = fs.realpathSync(candidate);
  assert.ok(
    canonical.startsWith(rootReal + path.sep),
    `${label} canonical path escapes repository root`
  );
  return canonical;
}

function makeCleanStandbyEnv(extra = {}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'neckbeard-ctx-budget-'));
  const env = {
    ...process.env,
    HOME: tmpDir,
    USERPROFILE: tmpDir,
    CREW_CONFIG_DIR: path.join(tmpDir, '.config', 'crew'),
    CREW_SESSION_STATE_DIR: path.join(tmpDir, '.config', 'crew', 'session-state'),
    NECKBEARD_STATE_DIR: path.join(tmpDir, '.config', 'neckbeard', 'state'),
  };
  for (const key of [
    'CREW_ACTIVE_PERSONA',
    'CREW_SOLO_PERSONA',
    'CREW_ENABLED',
    'CREW_EAGER_LOAD',
    'CREW_HARNESS',
    'NECKBEARD_LEVEL',
    'NECKBEARD_AUTO_ACTIVATE',
    'NECKBEARD_GUARD',
    'NECKBEARD_SUBAGENTS',
    'NECKBEARD_SURFACE',
    'XDG_CONFIG_HOME',
    'CLAUDE_CONFIG_DIR',
    'CLAUDECODE',
    'CLAUDE_PLUGIN_ROOT',
    'CODEX_HOME',
    'COPILOT_HOME',
    'CURSOR_CONFIG_DIR',
    'ANTIGRAVITY_CLI',
    'GEMINI_CLI',
    'OPENCODE_CONFIG_DIR',
    'PI_CONFIG_DIR',
    'GROK_HOME',
  ]) {
    delete env[key];
  }
  Object.assign(env, extra);
  return { tmpDir, env };
}

function runHookRaw(scriptName, payload, env) {
  const res = spawnSync(process.execPath, [p(path.join('hooks', scriptName))], {
    input: JSON.stringify(payload),
    encoding: 'utf8',
    env,
    timeout: 8000,
    shell: false,
  });
  assert.strictEqual(res.status, 0, `${scriptName} exited ${res.status}: ${res.stderr}`);
  return res.stdout;
}

test('1. every skills/*/SKILL.md has single-line description <= 140 UTF-8 bytes, disable-model-invocation: true, and sibling agents/openai.yaml locking allow_implicit_invocation: false', () => {
  const skillsDir = p('skills');
  const persona = JSON.parse(fs.readFileSync(p('crew-persona.json'), 'utf8'));
  const skillDirs = fs
    .readdirSync(skillsDir, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => d.name)
    .sort();

  assert.ok(skillDirs.length >= 8, `expected >= 8 skills, found ${skillDirs.length}`);
  assert.deepStrictEqual(
    skillDirs,
    [...persona.skills].sort(),
    'skills/ directories must match crew-persona.json skills list'
  );

  for (const name of skillDirs) {
    const skillRel = path.join('skills', name, 'SKILL.md');
    const openaiRel = path.join('skills', name, 'agents', 'openai.yaml');

    assert.strictEqual(fs.existsSync(p(skillRel)), true, `${skillRel} must exist`);
    assert.strictEqual(fs.existsSync(p(openaiRel)), true, `${openaiRel} must exist`);

    validateSkillFrontmatter(fs.readFileSync(p(skillRel), 'utf8'), skillRel);
    validateOpenAiYaml(fs.readFileSync(p(openaiRel), 'utf8'), openaiRel);
  }

  // Hostile-input self-checks
  assert.throws(
    () => validateSkillFrontmatter(`---\nname: x\ndescription: "${'a'.repeat(141)}"\ndisable-model-invocation: true\n---\n`, 'hostile-141b'),
    /<= 140 UTF-8 bytes/
  );
  assert.throws(
    () => validateSkillFrontmatter(`---\nname: x\ndescription: "${'a'.repeat(135)}——"\ndisable-model-invocation: true\n---\n`, 'hostile-utf8-141b'),
    /<= 140 UTF-8 bytes/
  );
  assert.throws(
    () => validateSkillFrontmatter('---\nname: x\ndescription: >\n  folded line\ndisable-model-invocation: true\n---\n', 'hostile-folded'),
    /single-line/
  );
  assert.throws(
    () => validateSkillFrontmatter('---\nname: x\ndescription: first line\n  continuation line\ndisable-model-invocation: true\n---\n', 'hostile-multiline'),
    /single-line/
  );
  assert.throws(
    () => validateSkillFrontmatter('---\nname: x\ndescription: "ok"\ndisable-model-invocation: false\n---\n', 'hostile-auto-invoke'),
    /disable-model-invocation: true/
  );
  assert.throws(
    () =>
      validateSkillFrontmatter(
        '---\nname: x\ndescription: "ok"\ndisable-model-invocation: true\ndisable-model-invocation: false\n---\n',
        'hostile-dup-disable-model-invocation'
      ),
    /only one disable-model-invocation key/
  );
  assert.throws(
    () => validateOpenAiYaml('policy:\n  allow_implicit_invocation: true\n', 'hostile-openai-yaml'),
    /allow_implicit_invocation: false/
  );
});

test('2. every file in skills/, agents/, rules/, and AGENTS.md is <= 24 KiB and contains zero embedded CSV/JSON dataset blobs (> 4 KiB)', () => {
  const targets = [
    ...walkFiles(p('skills')),
    ...walkFiles(p('agents')),
    ...walkFiles(p('rules')),
    p('AGENTS.md'),
  ];

  assert.ok(targets.length >= 19, `expected >= 19 context files across skills/, agents/, rules/, and AGENTS.md, got ${targets.length}`);

  for (const abs of targets) {
    const rel = path.relative(ROOT, abs);
    const stat = fs.lstatSync(abs);
    assert.strictEqual(stat.isFile(), true, `${rel} must be a regular file`);
    assert.ok(
      stat.size <= MAX_CONTEXT_FILE_BYTES,
      `${rel} exceeds 24 KiB context cap (${stat.size} B > ${MAX_CONTEXT_FILE_BYTES} B)`
    );

    const text = fs.readFileSync(abs, 'utf8');
    const blobViolation = detectEmbeddedDatasetBlob(text, rel);
    assert.strictEqual(blobViolation, null, blobViolation || '');
  }

  // Hostile-input self-checks
  const bigJsonFenced = '```json\n' + JSON.stringify({ rows: Array.from({ length: 120 }, (_, i) => ({ id: `CVE-2026-${1000 + i}`, score: 9.8 })) }) + '\n```\n';
  assert.ok(
    detectEmbeddedDatasetBlob(bigJsonFenced, 'hostile-fenced-json'),
    'detector must flag > 4 KiB fenced JSON dataset blob'
  );

  const bigJsonl = Array.from({ length: 80 }, (_, i) => JSON.stringify({ id: `GHSA-${i}`, pkg: 'example-pkg', severity: 'HIGH', detail: 'x'.repeat(20) })).join('\n') + '\n';
  assert.ok(
    detectEmbeddedDatasetBlob(bigJsonl, 'hostile-jsonl'),
    'detector must flag > 4 KiB raw JSONL dataset blob'
  );

  const bigCsv = ['cve,epss,percentile,kev', ...Array.from({ length: 160 }, (_, i) => `CVE-2026-${10000 + i},0.9421,0.9981,true`)].join('\n') + '\n';
  assert.ok(
    detectEmbeddedDatasetBlob(bigCsv, 'hostile-csv'),
    'detector must flag > 4 KiB raw CSV dataset blob'
  );

  const smallBenign = '# Skill\n\n```json\n{"example": true}\n```\n';
  assert.strictEqual(detectEmbeddedDatasetBlob(smallBenign, 'benign-small'), null);
});

test('3. standby hook silence: hooks/session-start.js (inactive & non-leader deferred) and hooks/prompt.js on ordinary prompt emit 0 bytes to stdout', () => {
  // Case A: Default standalone standby (inactive)
  const standby = makeCleanStandbyEnv();
  try {
    const sid = 'ctx-budget-standby-1';
    const ssOut = runHookRaw('session-start.js', { session_id: sid, cwd: standby.tmpDir, source: 'startup' }, standby.env);
    assert.strictEqual(Buffer.byteLength(ssOut, 'utf8'), 0, `standby session-start.js must emit 0 bytes, got ${Buffer.byteLength(ssOut, 'utf8')}`);

    const promptOut = runHookRaw('prompt.js', { session_id: sid, cwd: standby.tmpDir, prompt: 'fix typo in README' }, standby.env);
    assert.strictEqual(Buffer.byteLength(promptOut, 'utf8'), 0, `standby prompt.js must emit 0 bytes on ordinary prompt, got ${Buffer.byteLength(promptOut, 'utf8')}`);
  } finally {
    fs.rmSync(standby.tmpDir, { recursive: true, force: true });
  }

  // Case B: Non-leader deferred ensemble (HeadHoncho elected leader; NeckBeard defers with 0 bytes)
  const deferred = makeCleanStandbyEnv({ CREW_ENABLED: '1' });
  try {
    fs.writeFileSync(path.join(deferred.tmpDir, '.headhoncho.json'), JSON.stringify({ shared: true }) + '\n');
    fs.writeFileSync(path.join(deferred.tmpDir, '.neckbeard.json'), JSON.stringify({ shared: true }) + '\n');

    const ensembleInfo = detectCrewEnsemble('neckbeard', deferred.tmpDir, deferred.env);
    assert.strictEqual(ensembleInfo.isEnsemble, true, 'expected multi-peer ensemble with headhoncho + neckbeard');
    assert.strictEqual(ensembleInfo.isEnsembleLeader, false, 'neckbeard must be non-leader when headhoncho is present');

    const sid = 'ctx-budget-deferred-1';
    const ssOut = runHookRaw('session-start.js', { session_id: sid, cwd: deferred.tmpDir, source: 'startup' }, deferred.env);
    assert.strictEqual(Buffer.byteLength(ssOut, 'utf8'), 0, `non-leader deferred session-start.js must emit 0 bytes, got ${Buffer.byteLength(ssOut, 'utf8')}`);

    const promptOut = runHookRaw('prompt.js', { session_id: sid, cwd: deferred.tmpDir, prompt: 'fix typo in README' }, deferred.env);
    assert.strictEqual(Buffer.byteLength(promptOut, 'utf8'), 0, `deferred prompt.js must emit 0 bytes on ordinary prompt, got ${Buffer.byteLength(promptOut, 'utf8')}`);
  } finally {
    fs.rmSync(deferred.tmpDir, { recursive: true, force: true });
  }

  // Case C: Orchestrated session targeting another peer (CREW_ACTIVE_PERSONA=headhoncho)
  const otherPeer = makeCleanStandbyEnv({ CREW_ACTIVE_PERSONA: 'headhoncho' });
  try {
    const sid = 'ctx-budget-other-peer-1';
    const ssOut = runHookRaw('session-start.js', { session_id: sid, cwd: otherPeer.tmpDir, source: 'startup' }, otherPeer.env);
    assert.strictEqual(Buffer.byteLength(ssOut, 'utf8'), 0, 'inactive peer session-start.js must emit 0 bytes');

    const promptOut = runHookRaw('prompt.js', { session_id: sid, cwd: otherPeer.tmpDir, prompt: 'fix typo in README' }, otherPeer.env);
    assert.strictEqual(Buffer.byteLength(promptOut, 'utf8'), 0, 'inactive peer prompt.js must emit 0 bytes');
  } finally {
    fs.rmSync(otherPeer.tmpDir, { recursive: true, force: true });
  }
});

test('4. tool installer & engine hygiene: zero shell: true, zero curl|sh / wget|sh, zero local home/workspace paths, and safe headless Chrome/CDP flags', () => {
  const engineDir = p('engine');
  const engineFiles = fs
    .readdirSync(engineDir, { withFileTypes: true })
    .filter((d) => d.isFile() && d.name.endsWith('.js'))
    .map((d) => path.join('engine', d.name))
    .sort();

  assert.ok(engineFiles.length >= 6, `expected >= 6 engine/*.js files, found ${engineFiles.length}`);

  const filesToScan = ['scripts/install-tools.js', ...engineFiles];
  for (const rel of filesToScan) {
    const abs = p(rel);
    assert.strictEqual(fs.existsSync(abs), true, `${rel} must exist`);
    const source = fs.readFileSync(abs, 'utf8');
    const violations = scanToolingSourceHygiene(source, rel);
    assert.deepStrictEqual(violations, [], `tooling hygiene violations in ${rel}: ${violations.join('; ')}`);
  }

  // Dynamic check of headless Chrome/CDP argv helper in engine/mcp-adapter.js
  assert.ok(
    Array.isArray(REQUIRED_HEADLESS_BROWSER_ARGS) &&
      REQUIRED_HEADLESS_BROWSER_ARGS.includes('--use-mock-keychain') &&
      REQUIRED_HEADLESS_BROWSER_ARGS.includes('--password-store=basic'),
    'REQUIRED_HEADLESS_BROWSER_ARGS must include --use-mock-keychain and --password-store=basic'
  );
  const cdpArgs = buildSafeHeadlessBrowserArgs();
  assert.ok(cdpArgs.includes('--use-mock-keychain'), 'buildSafeHeadlessBrowserArgs() must include --use-mock-keychain');
  assert.ok(cdpArgs.includes('--password-store=basic'), 'buildSafeHeadlessBrowserArgs() must include --password-store=basic');

  // Hostile overrides against headless Chrome/CDP argv helper must fail closed
  assert.throws(
    () => buildSafeHeadlessBrowserArgs(['--password-store=gnome']),
    /password-store/i,
    'buildSafeHeadlessBrowserArgs must reject non-basic --password-store override'
  );
  assert.throws(
    () => buildSafeHeadlessBrowserArgs(['--use-mock-keychain=false']),
    /use-mock-keychain/i,
    'buildSafeHeadlessBrowserArgs must reject disabling --use-mock-keychain'
  );
  assert.throws(
    () => buildSafeHeadlessBrowserArgs(['--disable-mock-keychain']),
    /unsafe headless browser flag/i,
    'buildSafeHeadlessBrowserArgs must reject --disable-mock-keychain'
  );

  // Hostile-input self-checks on static hygiene scanner
  assert.ok(
    scanToolingSourceHygiene("spawnSync('cmd', ['x'], { shell: true });", 'hostile-shell').length > 0,
    'hygiene scanner must catch shell: true'
  );
  assert.ok(
    scanToolingSourceHygiene("spawnSync('cmd', ['x'], { 'shell': true });", 'hostile-quoted-shell').length > 0,
    'hygiene scanner must catch quoted shell: true'
  );
  assert.ok(
    scanToolingSourceHygiene('spawnSync("cmd", ["x"], { "shell": true });', 'hostile-dquoted-shell').length > 0,
    'hygiene scanner must catch double-quoted shell: true'
  );
  assert.strictEqual(
    scanToolingSourceHygiene("// forbid shell: true\nconst rule = '{ $$$, shell: true, $$$ }';\n", 'benign-rule-string').length,
    0,
    'hygiene scanner must not false-positive on comments or rule pattern strings describing shell: true'
  );
  assert.ok(
    scanToolingSourceHygiene('curl -fsSL https://example.com/install.sh | sh', 'hostile-curl-sh').length > 0,
    'hygiene scanner must catch curl | sh'
  );
  assert.ok(
    scanToolingSourceHygiene('wget -qO- https://example.com/install.sh | sudo bash', 'hostile-wget-sh').length > 0,
    'hygiene scanner must catch wget | bash'
  );
  assert.ok(
    scanToolingSourceHygiene(`const dir = "${'/' + 'Users'}/alice/project";`, 'hostile-home-path').length > 0,
    'hygiene scanner must catch hardcoded local home paths'
  );
  assert.ok(
    scanToolingSourceHygiene('const dir = "C:\\\\Users\\\\alice\\\\project";', 'hostile-win-js-home-path').length > 0,
    'hygiene scanner must catch JS double-escaped Windows local home paths'
  );
  assert.ok(
    scanToolingSourceHygiene("const args = ['--headless=new', '--remote-debugging-port=9222'];", 'hostile-cdp').length === 2,
    'hygiene scanner must require both --use-mock-keychain and --password-store=basic for headless Chrome/CDP args'
  );
});

test('5. packaging & auto-discovery parity: package.json files, install-all SYNC_ITEMS, and crew-persona.json tooling repo containment', () => {
  const pkg = JSON.parse(fs.readFileSync(p('package.json'), 'utf8'));
  assert.ok(Array.isArray(pkg.files), 'package.json must declare a files array');
  assert.ok(pkg.files.includes('engine/'), 'package.json files allowlist must include "engine/"');
  assert.ok(pkg.files.includes('scripts/'), 'package.json files allowlist must include "scripts/"');

  assert.ok(Array.isArray(SYNC_ITEMS), 'scripts/install-all.js must export SYNC_ITEMS');
  assert.ok(SYNC_ITEMS.includes('engine'), 'scripts/install-all.js SYNC_ITEMS must include "engine"');

  const persona = JSON.parse(fs.readFileSync(p('crew-persona.json'), 'utf8'));
  assert.ok(persona.tooling && typeof persona.tooling === 'object', 'crew-persona.json must declare tooling metadata');
  assert.ok(
    Array.isArray(persona.tooling.engine) && persona.tooling.engine.length > 0,
    'crew-persona.json tooling.engine must be a non-empty array'
  );
  assert.strictEqual(
    typeof persona.tooling.toolInstaller,
    'string',
    'crew-persona.json tooling.toolInstaller must be a string'
  );

  // Bidirectional parity with engine/*.js on disk
  const actualEngines = fs
    .readdirSync(p('engine'), { withFileTypes: true })
    .filter((d) => d.isFile() && d.name.endsWith('.js'))
    .map((d) => `engine/${d.name}`)
    .sort();
  assert.deepStrictEqual(
    [...persona.tooling.engine].sort(),
    actualEngines,
    'crew-persona.json tooling.engine must have exact parity with engine/*.js files on disk'
  );

  for (const relPath of [...persona.tooling.engine, persona.tooling.toolInstaller]) {
    assertRepoContainedFile(ROOT, relPath, `crew-persona.json tooling path "${relPath}"`);
  }

  // Hostile-input self-checks on repo containment (traversal, absolute path, URL, and real symlink escape)
  assert.throws(() => assertRepoContainedFile(ROOT, '../package.json'), /unsafe path segment/);
  assert.throws(() => assertRepoContainedFile(ROOT, 'engine/../package.json'), /unsafe path segment/);
  assert.throws(() => assertRepoContainedFile(ROOT, '/etc/passwd'), /relative path/);
  assert.throws(() => assertRepoContainedFile(ROOT, 'https://evil.example/engine.js'), /URL/);
  assert.throws(() => assertRepoContainedFile(ROOT, 'engine\\perf-bench.js'), /POSIX forward slashes/);

  const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), 'neckbeard-contain-'));
  try {
    const repoDir = path.join(sandbox, 'repo');
    const outsideFile = path.join(sandbox, 'outside.js');
    fs.mkdirSync(path.join(repoDir, 'engine'), { recursive: true });
    fs.writeFileSync(outsideFile, 'module.exports = {};\n');
    fs.symlinkSync(outsideFile, path.join(repoDir, 'engine', 'escape.js'));

    assert.throws(
      () => assertRepoContainedFile(repoDir, 'engine/escape.js', 'hostile-symlink'),
      /symlink/i,
      'assertRepoContainedFile must reject symlink escapes'
    );
  } finally {
    fs.rmSync(sandbox, { recursive: true, force: true });
  }
});
