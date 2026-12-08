'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const GATE_SCAN_PATH = path.join(__dirname, '..', 'engine', 'gate-scan.js');
const {
  MAX_STDOUT_BYTES,
  validateScopePath,
  validateOutPath,
  stripCommentsAndExtractLiterals,
  scanShellPureNode,
  capCompactJson,
  runGateScan,
  runVariantSearch,
  runScan,
} = require('../engine/gate-scan');

function makeTmpDir(prefix = 'nb-gate-scan-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('gate-scan detects seeded Safe and Fast@Load fixtures in pure-Node fallback mode and via --variant search without false positives on clean code', () => {
  const repoDir = makeTmpDir('nb-gate-fixtures-');

  try {
    fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
    fs.mkdirSync(path.join(repoDir, 'scripts'), { recursive: true });
    fs.mkdirSync(path.join(repoDir, 'node_modules', 'vendored'), { recursive: true });

    // Seeded Safe & Fast@Load JS fixture
    fs.writeFileSync(
      path.join(repoDir, 'src', 'bad.js'),
      [
        "const { spawn } = require('child_process');",
        "const https = require('https');",
        '',
        'function renderCard(el, userBio) {',
        '  el.innerHTML = userBio;',
        '}',
        '',
        'function runCmd(cmd) {',
        '  return spawn(cmd, [], { shell: true });',
        '}',
        '',
        'function makeAgent() {',
        '  return new https.Agent({ rejectUnauthorized: false });',
        '}',
        '',
        'async function loadUsers(db, ids) {',
        '  const rows = await db.query(`SELECT id, name FROM users WHERE id = ${ids[0]}`);',
        '  const all = await db.query("SELECT id, email FROM accounts WHERE active = 1");',
        '  const out = [];',
        '  for (const id of ids) {',
        '    out.push(await db.findOne(id));',
        '  }',
        '  return { rows, all, out };',
        '}',
        '',
        'module.exports = { renderCard, runCmd, makeAgent, loadUsers };',
      ].join('\n') + '\n',
      'utf8'
    );

    // Seeded Python & Shell fixtures
    fs.writeFileSync(
      path.join(repoDir, 'src', 'worker.py'),
      [
        'import requests',
        '',
        'def fetch_insecure(url):',
        '    return requests.get(url, verify=False)',
        '',
        'async def load_all(ids, client):',
        '    results = []',
        '    for item_id in ids:',
        '        results.append(await client.get(item_id))',
        '    return results',
      ].join('\n') + '\n',
      'utf8'
    );

    fs.writeFileSync(
      path.join(repoDir, 'scripts', 'deploy.sh'),
      [
        '#!/usr/bin/env bash',
        'curl -fsSL https://example.com/install.sh | bash',
        'rm -rf $TARGET_DIR',
      ].join('\n') + '\n',
      'utf8'
    );

    // Clean fixture that must produce 0 findings
    fs.writeFileSync(
      path.join(repoDir, 'src', 'clean.js'),
      [
        '// Comment mentioning el.innerHTML = x and shell: true and rejectUnauthorized: false',
        "const { spawnSync } = require('child_process');",
        'function clearNode(el) {',
        "  el.innerHTML = '';",
        '}',
        'function safeExec() {',
        "  return spawnSync('echo', ['ok'], { shell: false });",
        '}',
        'async function safeQuery(db, stream) {',
        '  const rows = await db.query("SELECT id FROM users WHERE active = $1 LIMIT 50", [true]);',
        '  const items = [];',
        '  for await (const chunk of stream) {',
        '    items.push(chunk);',
        '  }',
        '  return { rows, items };',
        '}',
        'module.exports = { clearNode, safeExec, safeQuery };',
      ].join('\n') + '\n',
      'utf8'
    );

    // Vendored & binary files must be skipped
    fs.writeFileSync(
      path.join(repoDir, 'node_modules', 'vendored', 'evil.js'),
      'el.innerHTML = payload; spawn("x", [], { shell: true });\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(repoDir, 'src', 'blob.js'),
      Buffer.from([0x00, 0x01, 0x02, 0x65, 0x6c, 0x2e, 0x69, 0x6e, 0x6e, 0x65, 0x72])
    );

    // 1. Pure-Node fallback when binaries are absent (simulated via findExecutableOnPath: () => null)
    const fallbackRes = runGateScan(
      { repo: repoDir, localOnly: true },
      { env: { PATH: '' }, cwd: repoDir, findExecutableOnPath: () => null }
    );
    assert.strictEqual(fallbackRes.exitCode, 0);
    assert.strictEqual(fallbackRes.payload.status, 'ok');
    assert.strictEqual(fallbackRes.payload.backends.astGrep, 'missing-fallback-pure-node');
    assert.strictEqual(fallbackRes.payload.backends.shellcheck, 'missing-fallback-pure-node');
    assert.strictEqual(fallbackRes.payload.summary.skippedVendored, 1);
    assert.strictEqual(fallbackRes.payload.summary.skippedBinary, 1);

    const rulesHit = new Set(fallbackRes.payload.findings.map((f) => f.ruleId));
    assert.ok(rulesHit.has('safe-dom-html-sink'), 'must detect .innerHTML =');
    assert.ok(rulesHit.has('safe-shell-spawn'), 'must detect shell: true');
    assert.ok(rulesHit.has('safe-tls-disabled'), 'must detect rejectUnauthorized: false / verify=False');
    assert.ok(rulesHit.has('safe-sql-interpolation'), 'must detect raw SQL template interpolation');
    assert.ok(rulesHit.has('safe-shell-injection'), 'must detect shell injection/quoting flaws');
    assert.ok(rulesHit.has('fast-unbounded-sql'), 'must detect unbounded SELECT without LIMIT');
    assert.ok(rulesHit.has('fast-await-in-loop'), 'must detect await inside synchronous loop');

    // Every finding is from pure-node fallback and none from clean.js or node_modules
    assert.ok(fallbackRes.payload.findings.every((f) => f.engine === 'pure-node'));
    assert.strictEqual(fallbackRes.payload.findings.filter((f) => f.file === 'src/clean.js').length, 0);
    assert.strictEqual(fallbackRes.payload.findings.filter((f) => f.file.startsWith('node_modules/')).length, 0);

    // Explicit --pure-node with --gate fast filters strictly to Fast@Load findings
    const fastOnly = runScan(['--repo', repoDir, '--pure-node', '--gate', 'fast', '--fail-on-findings', '--json'], { cwd: repoDir });
    assert.strictEqual(fastOnly.exitCode, 1);
    assert.strictEqual(fastOnly.payload.status, 'fail');
    assert.ok(fastOnly.payload.findings.length >= 3);
    assert.ok(fastOnly.payload.findings.every((f) => f.gate === 'Fast@Load'));

    // Scoping to clean.js passes with --fail-on-findings
    const cleanScope = runScan(['--repo', repoDir, '--pure-node', '--scope', 'src/clean.js', '--fail-on-findings', '--json'], { cwd: repoDir });
    assert.strictEqual(cleanScope.exitCode, 0);
    assert.strictEqual(cleanScope.payload.summary.totalFindings, 0);

    // 2. --variant search (literal and metavariable patterns, with --lang filter)
    const literalVar = runVariantSearch(
      { repo: repoDir, variant: 'rejectUnauthorized: false', lang: 'js', pureNode: true },
      { cwd: repoDir }
    );
    assert.strictEqual(literalVar.exitCode, 0);
    assert.strictEqual(literalVar.payload.mode, 'variant');
    assert.strictEqual(literalVar.payload.summary.totalMatches, 1);
    assert.strictEqual(literalVar.payload.matches[0].file, 'src/bad.js');

    const metaVar = runScan(
      ['--repo', repoDir, '--variant', '$EL.innerHTML = $VAL', '--lang', 'js', '--pure-node', '--json'],
      { cwd: repoDir }
    );
    assert.strictEqual(metaVar.exitCode, 0);
    assert.ok(metaVar.payload.matches.some((m) => m.file === 'src/bad.js' && m.line === 5));
    // Comment in src/clean.js must not match
    assert.ok(!metaVar.payload.matches.some((m) => m.file === 'src/clean.js' && m.line === 1));

    const pyVar = runScan(
      ['--repo', repoDir, '--variant', 'verify=False', '--lang', 'py', '--pure-node', '--json'],
      { cwd: repoDir }
    );
    assert.strictEqual(pyVar.exitCode, 0);
    assert.strictEqual(pyVar.payload.summary.totalMatches, 1);
    assert.strictEqual(pyVar.payload.matches[0].file, 'src/worker.py');
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test('gate-scan rejects symlink escapes, rejects path traversal on --scope/--out, and caps stdout JSON <= 8192 bytes', () => {
  const repoDir = makeTmpDir('nb-gate-hostile-');
  const outsideDir = makeTmpDir('nb-gate-outside-');

  try {
    fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
    fs.writeFileSync(path.join(repoDir, 'src', 'ok.js'), 'module.exports = 1;\n', 'utf8');
    fs.writeFileSync(path.join(outsideDir, 'secret.js'), 'el.innerHTML = x;\n', 'utf8');

    // 1. Symlinked file escaping repo root fails closed during scan
    const escapeLink = path.join(repoDir, 'src', 'escape.js');
    fs.symlinkSync(path.join(outsideDir, 'secret.js'), escapeLink);
    assert.throws(
      () => runGateScan({ repo: repoDir, pureNode: true }, { cwd: repoDir }),
      /Refusing symlink escape/
    );
    fs.unlinkSync(escapeLink);

    // Dangling symlink fails closed
    const danglingLink = path.join(repoDir, 'src', 'dangling.js');
    fs.symlinkSync(path.join(outsideDir, 'nonexistent.js'), danglingLink);
    assert.throws(
      () => runGateScan({ repo: repoDir, pureNode: true }, { cwd: repoDir }),
      /Refusing symlink escape/
    );
    fs.unlinkSync(danglingLink);

    // Symlinked --scope directory fails closed
    const symScopeDir = path.join(repoDir, 'sym-scope');
    fs.symlinkSync(outsideDir, symScopeDir);
    assert.throws(
      () => validateScopePath(repoDir, 'sym-scope'),
      /Refusing symlink/
    );
    fs.unlinkSync(symScopeDir);

    // Symlinked repo root fails closed
    const symRepo = path.join(outsideDir, 'sym-repo');
    fs.symlinkSync(repoDir, symRepo);
    assert.throws(
      () => runGateScan({ repo: symRepo, pureNode: true }, { cwd: repoDir }),
      /Refusing symlink/
    );

    // Symlinked --out file and symlinked --out ancestor fail closed
    const symOut = path.join(repoDir, 'out-link.json');
    fs.symlinkSync(path.join(outsideDir, 'escape.json'), symOut);
    assert.throws(
      () => validateOutPath(repoDir, 'gate-scan', symOut),
      /Refusing symlink/
    );
    fs.unlinkSync(symOut);

    const symOutDir = path.join(repoDir, 'out-dir-link');
    fs.symlinkSync(outsideDir, symOutDir);
    assert.throws(
      () => validateOutPath(repoDir, 'gate-scan', 'out-dir-link/report.json'),
      /Refusing symlink/
    );
    fs.unlinkSync(symOutDir);

    // 2. Path traversal and unsafe characters on --scope and --out fail closed
    for (const badScope of ['../outside', 'src/../../outside', '/etc/passwd', 'src\\ok.js', 'src/ok.js\0x', 'src/\u202Eok.js']) {
      assert.throws(
        () => validateScopePath(repoDir, badScope),
        /Invalid --scope/,
        `must reject hostile --scope: ${JSON.stringify(badScope)}`
      );
    }
    assert.throws(
      () => validateOutPath(repoDir, 'gate-scan', '../escape.json'),
      /Refusing relative --out outside repo root/
    );
    assert.throws(
      () => validateOutPath(repoDir, 'gate-scan', '/etc/nb-gate-escape.json'),
      /Refusing --out outside repo root or temp directory/
    );

    // CLI returns exit 1 with error JSON on path traversal
    const cliBadScope = spawnSync(
      process.execPath,
      [GATE_SCAN_PATH, '--repo', repoDir, '--scope', '../outside', '--json'],
      { cwd: repoDir, encoding: 'utf8', timeout: 15000 }
    );
    assert.strictEqual(cliBadScope.status, 1);
    assert.strictEqual(JSON.parse(cliBadScope.stdout).status, 'error');

    // 3. Strict <= 8192 byte JSON stdout cap with full overflow written to --out and .local/neckbeard-gate-scan/
    const manyHits = Array.from({ length: 100 }, (_, i) => (
      `function sink_${i}(el, input) { el.innerHTML = input + "${'a'.repeat(40)}_${i}"; }\n`
    )).join('');
    fs.writeFileSync(path.join(repoDir, 'src', 'many.js'), manyHits, 'utf8');

    const outRel = 'reports/gate-full.json';
    const cliBig = spawnSync(
      process.execPath,
      [GATE_SCAN_PATH, '--repo', repoDir, '--pure-node', '--out', outRel, '--json'],
      { cwd: repoDir, env: { ...process.env, CREW_CONFIG_DIR: path.join(repoDir, '.tmp-crew') }, encoding: 'utf8', timeout: 15000 }
    );
    assert.strictEqual(cliBig.status, 0, `expected exit 0, stderr=${cliBig.stderr}`);
    const stdoutBytes = Buffer.byteLength(cliBig.stdout, 'utf8');
    assert.ok(stdoutBytes <= MAX_STDOUT_BYTES, `CLI stdout must be <= ${MAX_STDOUT_BYTES}B, got ${stdoutBytes}B`);

    const compact = JSON.parse(cliBig.stdout);
    assert.strictEqual(compact.truncated, true);
    assert.ok(compact.originalBytes > MAX_STDOUT_BYTES);
    assert.strictEqual(compact.findingsTotal, 100);
    assert.ok(compact.findingsShown > 0 && compact.findingsShown < 100);
    assert.strictEqual(compact.fullReport, outRel);

    const diskFull = JSON.parse(fs.readFileSync(path.join(repoDir, outRel), 'utf8'));
    assert.strictEqual(diskFull.findings.length, 100);

    // Variant search CLI also caps stdout <= 8192 bytes and writes overflow to .local/neckbeard-gate-scan/
    const cliVarBig = spawnSync(
      process.execPath,
      [GATE_SCAN_PATH, '--repo', repoDir, '--pure-node', '--variant', 'el.innerHTML =', '--lang', 'js', '--json'],
      { cwd: repoDir, encoding: 'utf8', timeout: 15000 }
    );
    assert.strictEqual(cliVarBig.status, 0);
    assert.ok(Buffer.byteLength(cliVarBig.stdout, 'utf8') <= MAX_STDOUT_BYTES);
    const varCompact = JSON.parse(cliVarBig.stdout);
    assert.strictEqual(varCompact.truncated, true);
    assert.strictEqual(varCompact.matchesTotal, 100);
    assert.ok(varCompact.fullReport.startsWith('.local/neckbeard-gate-scan/variant-'));
    const varDisk = JSON.parse(fs.readFileSync(path.join(repoDir, varCompact.fullReport), 'utf8'));
    assert.strictEqual(varDisk.matches.length, 100);

    // Direct capCompactJson stress check
    const capped = capCompactJson(
      { status: 'ok', mode: 'gate-scan', findings: Array.from({ length: 300 }, (_, i) => ({ ruleId: 'r', file: `f_${i}.js`, line: i + 1, snippet: 'x'.repeat(60) })) },
      MAX_STDOUT_BYTES
    );
    assert.ok(Buffer.byteLength(capped, 'utf8') <= MAX_STDOUT_BYTES);
    assert.strictEqual(JSON.parse(capped).truncated, true);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }
});

test('gate-scan falls back cleanly on ast-grep/shellcheck timeout or errors, preserves partial-coverage TLS checks, and stays linear on hostile inputs', () => {
  const repoDir = makeTmpDir('nb-gate-fallback-');

  try {
    fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(repoDir, 'src', 'app.js'),
      [
        'function f(el, v) {',
        '  el.innerHTML = v;',
        '  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";',
        '}',
      ].join('\n') + '\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(repoDir, 'src', 'script.sh'),
      '#!/usr/bin/env bash\nrm -rf $UNQUOTED_DIR\n',
      'utf8'
    );

    // 1. Mocked ast-grep timeout (ETIMEDOUT) and shellcheck error (exit 3, empty stdout) must fall back to pure-Node
    const timeoutRes = runGateScan(
      { repo: repoDir, localOnly: true },
      {
        env: { PATH: '/usr/bin' },
        cwd: repoDir,
        findExecutableOnPath: (name) => (name === 'ast-grep' || name === 'shellcheck' ? `/usr/bin/${name}` : null),
        spawnSync: (bin) => {
          if (bin.endsWith('ast-grep')) {
            return { status: null, stdout: '', stderr: '', error: Object.assign(new Error('ETIMEDOUT'), { code: 'ETIMEDOUT' }) };
          }
          return { status: 3, stdout: '', stderr: 'shellcheck internal error' };
        },
      }
    );
    assert.strictEqual(timeoutRes.exitCode, 0);
    assert.strictEqual(timeoutRes.payload.backends.astGrep, 'fallback-timeout');
    assert.strictEqual(timeoutRes.payload.backends.shellcheck, 'fallback-tool-error');
    const timeoutRules = new Set(timeoutRes.payload.findings.map((f) => f.ruleId));
    assert.ok(timeoutRules.has('safe-dom-html-sink'), 'timeout must fall back to pure-Node for .innerHTML');
    assert.ok(timeoutRules.has('safe-tls-disabled'), 'timeout must fall back to pure-Node for NODE_TLS_REJECT_UNAUTHORIZED');
    assert.ok(timeoutRules.has('safe-shell-injection'), 'shellcheck exit 3 must fall back to pure-Node for unquoted vars');

    // 2. Even when ast-grep returns exit 1 (0 matches), complementary pure-Node pass still catches NODE_TLS_REJECT_UNAUTHORIZED
    const zeroMatchRes = runGateScan(
      { repo: repoDir, localOnly: true },
      {
        env: { PATH: '/usr/bin' },
        cwd: repoDir,
        findExecutableOnPath: (name) => (name === 'ast-grep' ? '/usr/bin/ast-grep' : null),
        spawnSync: () => ({ status: 1, stdout: '', stderr: '' }),
      }
    );
    assert.ok(
      zeroMatchRes.payload.findings.some((f) => f.ruleId === 'safe-tls-disabled' && f.file === 'src/app.js'),
      'NODE_TLS_REJECT_UNAUTHORIZED must still be detected when ast-grep reports 0 matches'
    );

    // 3. Linear-time DoS regression checks
    const t0 = Date.now();
    stripCommentsAndExtractLiterals('x = ' + '/['.repeat(20000) + '\n', 'js');
    scanShellPureNode('curl '.repeat(8000) + '\n' + 'a=' + '$a'.repeat(8000) + '\n', 'src/script.sh');
    assert.ok(Date.now() - t0 < 2000, 'pure-Node lexers must remain linear on hostile repetition');
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test('Tier 1: gate-scan multi-line parser edge cases across JS, Python, Go, Rust, SQL, and Shell', () => {
  const repoDir = makeTmpDir('nb-gate-multiline-');

  try {
    fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });

    // Multi-line JS: .innerHTML, shell: true, rejectUnauthorized: false, multi-line SQL concat & template, multi-line for + single-stmt loop
    fs.writeFileSync(
      path.join(repoDir, 'src', 'multi.js'),
      [
        "const { spawn } = require('child_process');",
        "const https = require('https');",
        '',
        'function renderMulti(el, html) {',
        '  el.innerHTML',
        '    = html;',
        '}',
        '',
        'function clearMulti(el) {',
        '  el.innerHTML =',
        "    ''",
        '  return el;',
        '}',
        '',
        'function spawnMulti(cmd) {',
        '  return spawn(cmd, [], {',
        '    shell:',
        '      true,',
        '  });',
        '}',
        '',
        'function tlsMulti() {',
        '  return new https.Agent({',
        '    rejectUnauthorized:',
        '      false,',
        '  });',
        '}',
        '',
        'async function sqlAndLoops(db, userId, ids) {',
        '  const q1 = `',
        '    SELECT id, name',
        '    FROM users',
        '    WHERE id = ${userId}',
        '    LIMIT 5',
        '  `;',
        '  const q2 = "SELECT id FROM accounts WHERE owner = "',
        '    /* separator comment */',
        '    + userId;',
        '  for (',
        '    const id of ids',
        '  )',
        '    await db.findOne(id);',
        '  return { q1, q2 };',
        '}',
      ].join('\n') + '\n',
      'utf8'
    );

    // Multi-line Python: shell=True, verify=False, triple-quoted f-string SQL, multi-line for (...) loop
    fs.writeFileSync(
      path.join(repoDir, 'src', 'multi.py'),
      [
        'import subprocess, requests',
        '',
        'def run_cmd(cmd):',
        '    return subprocess.run(',
        '        cmd,',
        '        shell=',
        '            True,',
        '    )',
        '',
        'def fetch_tls(url):',
        '    return requests.get(',
        '        url,',
        '        verify=',
        '            False,',
        '    )',
        '',
        'def query_user(cur, uid):',
        '    sql = f"""',
        '        SELECT id, email',
        '        FROM users',
        '        WHERE id = {uid}',
        '        LIMIT 10',
        '    """',
        '    return cur.execute(sql)',
        '',
        'async def load_pairs(pairs, client):',
        '    out = []',
        '    for (',
        '        user_id,',
        '        tenant_id,',
        '    ) in pairs:',
        '        out.append(await client.get(user_id, tenant_id))',
        '    return out',
      ].join('\n') + '\n',
      'utf8'
    );

    // Multi-line Go & Rust TLS disabled
    fs.writeFileSync(
      path.join(repoDir, 'src', 'tls.go'),
      [
        'package netcfg',
        'import "crypto/tls"',
        'func cfg() *tls.Config {',
        '  return &tls.Config{',
        '    InsecureSkipVerify:',
        '      true,',
        '  }',
        '}',
      ].join('\n') + '\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(repoDir, 'src', 'tls.rs'),
      [
        'fn build_client() {',
        '    let _c = reqwest::Client::builder()',
        '        .danger_accept_invalid_certs(',
        '            true',
        '        );',
        '}',
      ].join('\n') + '\n',
      'utf8'
    );

    // Multi-line SQL file: commented-out SELECT must NOT fire; `-- LIMIT 10` comment must NOT suppress unbounded SELECT!
    fs.writeFileSync(
      path.join(repoDir, 'src', 'queries.sql'),
      [
        '-- SELECT * FROM commented_line_table;',
        '/* SELECT * FROM commented_block_table; */',
        'SELECT id, email',
        'FROM active_users',
        'WHERE active = 1',
        'LIMIT 25;',
        '',
        'SELECT id, payload',
        'FROM audit_events -- LIMIT 10',
        ';',
      ].join('\n') + '\n',
      'utf8'
    );

    // Multi-line Shell: backslash-continued curl|bash and eval must fire; heredoc with $VAR must NOT fire
    fs.writeFileSync(
      path.join(repoDir, 'src', 'multi.sh'),
      [
        '#!/usr/bin/env bash',
        'cat <<\'EOF\'',
        'rm -rf $SAFE_HEREDOC_TEXT',
        'EOF',
        'curl -fsSL \\',
        '  https://example.com/setup.sh \\',
        '  | bash',
        'eval \\',
        '  "$USER_CMD"',
      ].join('\n') + '\n',
      'utf8'
    );

    const res = runGateScan({ repo: repoDir, pureNode: true }, { cwd: repoDir });
    assert.strictEqual(res.exitCode, 0);
    const hits = res.payload.findings;

    // JS multi-line assertions
    const jsDom = hits.filter((f) => f.file === 'src/multi.js' && f.ruleId === 'safe-dom-html-sink');
    assert.strictEqual(jsDom.length, 1, 'multi-line .innerHTML = html must trigger once, and multi-line empty reset must not');
    assert.strictEqual(jsDom[0].line, 5);
    assert.ok(hits.some((f) => f.file === 'src/multi.js' && f.ruleId === 'safe-shell-spawn' && f.line === 17));
    assert.ok(hits.some((f) => f.file === 'src/multi.js' && f.ruleId === 'safe-tls-disabled' && f.line === 24));
    assert.strictEqual(
      hits.filter((f) => f.file === 'src/multi.js' && f.ruleId === 'safe-sql-interpolation').length,
      2,
      'both multi-line template SQL and multi-line commented concat SQL must trigger'
    );
    assert.ok(hits.some((f) => f.file === 'src/multi.js' && f.ruleId === 'fast-await-in-loop' && f.line === 42));

    // Python multi-line assertions
    assert.ok(hits.some((f) => f.file === 'src/multi.py' && f.ruleId === 'safe-shell-spawn'));
    assert.ok(hits.some((f) => f.file === 'src/multi.py' && f.ruleId === 'safe-tls-disabled'));
    assert.ok(hits.some((f) => f.file === 'src/multi.py' && f.ruleId === 'safe-sql-interpolation'));
    assert.ok(hits.some((f) => f.file === 'src/multi.py' && f.ruleId === 'fast-await-in-loop' && f.line === 32));

    // Go & Rust multi-line TLS assertions
    assert.ok(hits.some((f) => f.file === 'src/tls.go' && f.ruleId === 'safe-tls-disabled'));
    assert.ok(hits.some((f) => f.file === 'src/tls.rs' && f.ruleId === 'safe-tls-disabled'));

    // SQL comment-stripping assertions
    const sqlHits = hits.filter((f) => f.file === 'src/queries.sql' && f.ruleId === 'fast-unbounded-sql');
    assert.strictEqual(sqlHits.length, 1, 'commented SELECTs must be ignored and -- LIMIT 10 comment must not hide unbounded SELECT');
    assert.strictEqual(sqlHits[0].line, 8);

    // Shell multi-line continuation assertions
    const shHits = hits.filter((f) => f.file === 'src/multi.sh' && f.ruleId === 'safe-shell-injection');
    assert.strictEqual(shHits.length, 2, 'multi-line curl|bash and eval continuations must trigger, heredoc must not');
    assert.deepStrictEqual(shHits.map((f) => f.line), [5, 8]);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test('Tier 1: gate-scan handles real non-mocked subprocess timeouts on ast-grep and shellcheck with short-circuit pure-Node fallback', { skip: process.platform === 'win32' }, () => {
  const repoDir = makeTmpDir('nb-gate-timeout-');
  const fakeBinDir = makeTmpDir('nb-gate-hangbin-');

  try {
    fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(repoDir, 'src', 'vuln.js'),
      'function f(el, v) { el.innerHTML = v; }\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(repoDir, 'src', 'vuln.sh'),
      '#!/usr/bin/env bash\nrm -rf $UNQUOTED\n',
      'utf8'
    );

    // Create real executable hanging binaries (sleep 10s) on PATH
    const sleeperScript = `#!/usr/bin/env sh\nsleep 10\n`;
    for (const binName of ['ast-grep', 'shellcheck']) {
      const binPath = path.join(fakeBinDir, binName);
      fs.writeFileSync(binPath, sleeperScript, { mode: 0o755 });
      fs.chmodSync(binPath, 0o755);
    }

    const timeoutEnv = {
      ...process.env,
      CREW_CONFIG_DIR: path.join(repoDir, '.tmp-crew'),
      PATH: `${fakeBinDir}${path.delimiter}${process.env.PATH || ''}`,
    };

    // 1. Gate scan with real 1000ms subprocess timeout on BOTH ast-grep and shellcheck
    const t0 = Date.now();
    const cli = spawnSync(
      process.execPath,
      [GATE_SCAN_PATH, '--repo', repoDir, '--local-only', '--timeout-ms', '1000', '--json'],
      { cwd: repoDir, env: timeoutEnv, encoding: 'utf8', timeout: 15000 }
    );
    const elapsedMs = Date.now() - t0;

    assert.strictEqual(cli.status, 0, `expected exit 0 after timeout fallback, stderr=${cli.stderr}, stdout=${cli.stdout}`);
    // Proves short-circuit on timeout (~2s total for 1 ast-grep + 1 shellcheck timeout, not 8+ seconds across all patterns)
    assert.ok(elapsedMs < 6000, `timeout fallback should short-circuit quickly, took ${elapsedMs}ms`);

    const parsed = JSON.parse(cli.stdout);
    assert.strictEqual(parsed.status, 'ok');
    assert.strictEqual(parsed.backends.astGrep, 'fallback-timeout');
    assert.strictEqual(parsed.backends.shellcheck, 'fallback-timeout');
    assert.ok(parsed.findings.some((f) => f.ruleId === 'safe-dom-html-sink' && f.engine === 'pure-node'));
    assert.ok(parsed.findings.some((f) => f.ruleId === 'safe-shell-injection' && f.engine === 'pure-node'));

    // 2. Variant search also recovers cleanly from real ast-grep subprocess timeout
    const varCli = spawnSync(
      process.execPath,
      [GATE_SCAN_PATH, '--repo', repoDir, '--variant', '$EL.innerHTML = $VAL', '--lang', 'js', '--local-only', '--timeout-ms', '1000', '--json'],
      { cwd: repoDir, env: timeoutEnv, encoding: 'utf8', timeout: 15000 }
    );
    assert.strictEqual(varCli.status, 0, `expected exit 0 on variant timeout fallback, stderr=${varCli.stderr}`);
    const varParsed = JSON.parse(varCli.stdout);
    assert.strictEqual(varParsed.backends.astGrep, 'fallback-timeout');
    assert.strictEqual(varParsed.backends.pureNodeFallback, true);
    assert.strictEqual(varParsed.summary.totalMatches, 1);
    assert.strictEqual(varParsed.matches[0].file, 'src/vuln.js');
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(fakeBinDir, { recursive: true, force: true });
  }
});
