'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync, spawnSync } = require('child_process');

const RISK_DIFF_PATH = path.join(__dirname, '..', 'engine', 'risk-diff.js');
const {
  MAX_STDOUT_BYTES,
  SCRUBBED_ENV_KEYS,
  scrubChildEnv,
  parseOutOfScopeCsv,
  matchOutOfScope,
  parseCliArgs,
  extractDebtMarkers,
  classifyDebtMarker,
  readAuditManifestDecisions,
  computeBoundaryDiff,
  capCompactJson,
  runRiskDiff,
} = require('../engine/risk-diff');
const {
  buildBoundaryMap,
  writeProjectConfig,
} = require('../hooks/surface');

function makeTmpDir(prefix = 'nb-risk-diff-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function initGitRepo(dir) {
  const git = (args) => execFileSync('git', args, { cwd: dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  git(['init', '-q']);
  git(['config', 'user.email', 'test@example.com']);
  git(['config', 'user.name', 'NeckBeard Test']);
  git(['config', 'commit.gpgsign', 'false']);
  git(['config', 'tag.gpgSign', 'false']);
  return git;
}

test('--debt detects illegal-deferral, expired-load-trigger, no-trigger, no-reason, and unrecorded-decision against .neckbeard.json and .ai-audit/manifest.json', () => {
  const repoDir = makeTmpDir('nb-risk-debt-');
  const cfgHome = makeTmpDir('nb-risk-debt-xdg-');
  const env = { ...process.env, XDG_CONFIG_HOME: cfgHome };

  try {
    fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
    fs.mkdirSync(path.join(repoDir, '.ai-audit'), { recursive: true });

    writeProjectConfig(repoDir, {
      load: '250 rps, 50k rows, p95 < 100ms',
      boundaryLoad: { 'webhook-in': '2000 rps' },
    }, env);

    // Read-only .ai-audit/manifest.json containing DEC-01 (matches src/cache.js)
    fs.writeFileSync(
      path.join(repoDir, '.ai-audit', 'manifest.json'),
      JSON.stringify({
        entries: {
          abc1234: {
            type: 'decision',
            id: 'DEC-01',
            file: 'src/cache.js',
            decision_point: 'in-memory response cache deferral',
            selected: 'defer redis until 5000 rps',
          },
          def5678: {
            type: 'decision',
            id: 'DEC-02',
            file: 'src/other.js',
            decision_point: 'unrelated decision',
          },
        },
      }, null, 2)
    );

    // 1. Valid, recorded deferral with future load trigger -> zero tags
    fs.writeFileSync(
      path.join(repoDir, 'src', 'cache.js'),
      [
        '// risk: in-memory response cache, safe below 5000 rps, revisit at 5000 rps (DEC-01)',
        'const notAMarker = "risk: skip authorization check inside string literal";',
        'module.exports = { notAMarker };',
      ].join('\n') + '\n'
    );

    // 2. Illegal deferrals: authz, data-loss write, symlink check, SQL input validation
    fs.writeFileSync(
      path.join(repoDir, 'src', 'auth.js'),
      '// risk: skip authorization check on tenant lookup, safe for internal beta, revisit before launch\nexport const a = 1;\n'
    );
    fs.writeFileSync(
      path.join(repoDir, 'src', 'writer.py'),
      '# shortcut: non-atomic write can lose data on crash, low traffic today, revisit at 5000 rps\nx = 1\n'
    );
    fs.writeFileSync(
      path.join(repoDir, 'src', 'upload.js'),
      '/* ponytail: skip symlink check on upload path, safe for trusted admins, revisit at 5000 users */\n'
    );
    fs.writeFileSync(
      path.join(repoDir, 'src', 'query.sql'),
      '-- risk: skip parameterized sql input validation, fine for now, revisit at 5000 rps\nSELECT 1;\n'
    );

    // 3. Expired load triggers (100 rps <= 2000 rps webhook-in; 20,000 rows <= 50k rows)
    fs.writeFileSync(
      path.join(repoDir, 'src', 'queue.js'),
      [
        '// risk: linear queue scan, safe below 100 rps, revisit at 100 rps',
        '// risk: full table batch export, fine for small tables, revisit when > 20,000 rows',
      ].join('\n') + '\n'
    );

    // 4. Incomplete markers: no-trigger, no-reason, and unrecorded-decision
    fs.writeFileSync(
      path.join(repoDir, 'src', 'incomplete.js'),
      [
        '// risk: local retry backoff array, safe for single host',
        '// risk: single-node debounce buffer, revisit at 10000 rps',
      ].join('\n') + '\n'
    );

    // Run without --fail-on-illegal -> exit 0 with full structured breakdown
    const scanRes = runRiskDiff(['--debt', repoDir, '--json'], { env, cwd: repoDir });
    assert.strictEqual(scanRes.exitCode, 0);
    assert.strictEqual(scanRes.payload.status, 'ok');
    assert.strictEqual(scanRes.payload.mode, 'debt');
    assert.strictEqual(scanRes.payload.loadConfigured, true);
    assert.strictEqual(scanRes.payload.manifestPresent, true);

    const { summary, markers } = scanRes.payload;
    assert.strictEqual(summary.total, 9);
    assert.strictEqual(summary.illegalDeferral, 4);
    assert.strictEqual(summary.expiredLoadTrigger, 2);
    assert.strictEqual(summary.mustFix, 6);
    assert.strictEqual(summary.noTrigger, 1);
    assert.strictEqual(summary.noReason, 1);
    assert.strictEqual(summary.unrecordedDecision, 8);

    // String literal inside src/cache.js was NOT extracted as a marker
    const cacheMarkers = markers.filter((m) => m.file === 'src/cache.js');
    assert.strictEqual(cacheMarkers.length, 1);
    assert.deepStrictEqual(cacheMarkers[0].tags, []);
    assert.strictEqual(cacheMarkers[0].matchedDecisionId, 'DEC-01');

    // Verify specific classifications
    const authMarker = markers.find((m) => m.file === 'src/auth.js');
    assert.ok(authMarker.tags.includes('illegal-deferral'));
    assert.ok(authMarker.illegalReasons.includes('auth/authz'));

    const writerMarker = markers.find((m) => m.file === 'src/writer.py');
    assert.strictEqual(writerMarker.marker, 'shortcut');
    assert.ok(writerMarker.tags.includes('illegal-deferral'));
    assert.ok(writerMarker.illegalReasons.includes('data-loss-write'));

    const uploadMarker = markers.find((m) => m.file === 'src/upload.js');
    assert.strictEqual(uploadMarker.marker, 'ponytail');
    assert.ok(uploadMarker.tags.includes('illegal-deferral'));
    assert.ok(uploadMarker.illegalReasons.includes('path/symlink'));

    const sqlMarker = markers.find((m) => m.file === 'src/query.sql');
    assert.ok(sqlMarker.tags.includes('illegal-deferral'));
    assert.ok(sqlMarker.illegalReasons.includes('input-validation'));

    const queueMarkers = markers.filter((m) => m.file === 'src/queue.js');
    assert.strictEqual(queueMarkers.length, 2);
    assert.ok(queueMarkers[0].tags.includes('expired-load-trigger'));
    assert.strictEqual(queueMarkers[0].expiry.unit, 'rps');
    assert.strictEqual(queueMarkers[0].expiry.triggerValue, 100);
    assert.strictEqual(queueMarkers[0].expiry.currentValue, 2000);
    assert.ok(queueMarkers[1].tags.includes('expired-load-trigger'));
    assert.strictEqual(queueMarkers[1].expiry.unit, 'rows');
    assert.strictEqual(queueMarkers[1].expiry.triggerValue, 20000);
    assert.strictEqual(queueMarkers[1].expiry.currentValue, 50000);

    const incMarkers = markers.filter((m) => m.file === 'src/incomplete.js');
    assert.strictEqual(incMarkers.length, 2);
    assert.ok(incMarkers[0].tags.includes('no-trigger'));
    assert.ok(!incMarkers[0].tags.includes('no-reason'));
    assert.ok(incMarkers[0].tags.includes('unrecorded-decision'));
    assert.ok(incMarkers[1].tags.includes('no-reason'));
    assert.ok(!incMarkers[1].tags.includes('no-trigger'));
    assert.ok(incMarkers[1].tags.includes('unrecorded-decision'));

    // Deterministic priority sort: illegal-deferral (0) before expired-load-trigger (1) before rest (2)
    const firstNonIllegalIdx = markers.findIndex((m) => !m.tags.includes('illegal-deferral'));
    assert.strictEqual(firstNonIllegalIdx, 4);
    assert.ok(markers[4].tags.includes('expired-load-trigger'));
    assert.ok(markers[5].tags.includes('expired-load-trigger'));

    // --fail-on-illegal exits 1 when illegal-deferral or expired-load-trigger > 0
    const gateRes = runRiskDiff(['--debt', repoDir, '--fail-on-illegal', '--json'], { env, cwd: repoDir });
    assert.strictEqual(gateRes.exitCode, 1);
    assert.strictEqual(gateRes.payload.status, 'fail');

    // Pure helper unit assertions
    const manifest = readAuditManifestDecisions(repoDir);
    assert.strictEqual(manifest.manifestPresent, true);
    assert.strictEqual(manifest.decisions.length, 2);
    const extracted = extractDebtMarkers('src/x.js', 'const s = "risk: fake"; // risk: bloom-filter eviction, safe now, revisit at 5k rps\n');
    assert.strictEqual(extracted.length, 1);
    const classified = classifyDebtMarker(extracted[0], { manifestPresent: true, decisions: manifest.decisions });
    assert.ok(classified.tags.includes('unrecorded-decision'));

    // Custom --marker validation
    assert.throws(() => parseCliArgs(['--debt', '--marker', '123bad']), /Invalid --marker/);
    assert.throws(() => parseCliArgs(['--debt', '--boundary-diff']), /Cannot combine/);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(cfgHome, { recursive: true, force: true });
  }
});

test('--boundary-diff detects +added trust-boundary sinks vs .neckbeard.json and fails closed on --out-of-scope drift', () => {
  const repoDir = makeTmpDir('nb-risk-bdiff-');
  const cfgHome = makeTmpDir('nb-risk-bdiff-xdg-');
  const env = { ...process.env, XDG_CONFIG_HOME: cfgHome };

  try {
    const git = initGitRepo(repoDir);
    fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
    fs.mkdirSync(path.join(repoDir, 'config'), { recursive: true });
    fs.writeFileSync(path.join(repoDir, 'src', 'api.js'), "app.get('/health', (req, res) => res.send('ok'));\n");
    fs.writeFileSync(path.join(repoDir, 'config', 'auth.js'), 'module.exports = { strict: true };\n');

    writeProjectConfig(repoDir, {
      load: '250 rps',
      boundaries: buildBoundaryMap(repoDir),
    }, env);

    git(['add', '.']);
    git(['-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'initial baseline']);

    // 1. Clean state: zero added/removed sinks, passes --fail-on-expansion
    const cleanRes = runRiskDiff(
      ['--boundary-diff', repoDir, '--fail-on-expansion', '--out-of-scope', 'config/**', '--fail-on-out-of-scope', '--json'],
      { env, cwd: repoDir }
    );
    assert.strictEqual(cleanRes.exitCode, 0);
    assert.strictEqual(cleanRes.payload.status, 'ok');
    assert.strictEqual(cleanRes.payload.baselinePresent, true);
    assert.deepStrictEqual(cleanRes.payload.added, []);
    assert.deepStrictEqual(cleanRes.payload.removed, []);
    assert.strictEqual(cleanRes.payload.summary.expanded, false);
    assert.strictEqual(cleanRes.payload.outOfScope.violated, false);

    // 2. Introduce new internal exec sink and external egress sink (staged so git ls-files includes them)
    fs.writeFileSync(
      path.join(repoDir, 'src', 'exec.js'),
      "const { execFileSync } = require('child_process'); execFileSync('echo', ['ok']);\n"
    );
    fs.writeFileSync(
      path.join(repoDir, 'src', 'client.js'),
      'async function ping(targetUrl) { return fetch(targetUrl); }\nmodule.exports = { ping };\n'
    );
    git(['add', 'src/exec.js', 'src/client.js']);

    const expRes = runRiskDiff(['--boundary-diff', repoDir, '--fail-on-expansion', '--json'], { env, cwd: repoDir });
    assert.strictEqual(expRes.exitCode, 1);
    assert.strictEqual(expRes.payload.status, 'fail');
    assert.strictEqual(expRes.payload.summary.expanded, true);
    assert.ok(expRes.payload.added.includes('src/exec.js->proc'), 'detects +added internal exec sink');
    assert.ok(expRes.payload.added.includes('src/client.js->http-out'), 'detects +added external egress sink');
    assert.ok(expRes.payload.diff.internal.exec.added.includes('src/exec.js->proc'));
    assert.ok(expRes.payload.diff.external.egress.added.includes('src/client.js->http-out'));

    // 3. Out-of-scope drift: modify tracked forbidden file + create untracked forbidden file
    fs.writeFileSync(path.join(repoDir, 'config', 'auth.js'), 'module.exports = { strict: false };\n');
    fs.mkdirSync(path.join(repoDir, 'secrets'), { recursive: true });
    fs.writeFileSync(path.join(repoDir, 'secrets', 'local.js'), 'module.exports = {};\n');

    const oosFail = runRiskDiff(
      ['--boundary-diff', repoDir, '--out-of-scope', 'config/**,secrets/', '--fail-on-out-of-scope', '--json'],
      { env, cwd: repoDir }
    );
    assert.strictEqual(oosFail.exitCode, 1);
    assert.strictEqual(oosFail.payload.status, 'fail');
    assert.strictEqual(oosFail.payload.outOfScope.violated, true);
    assert.deepStrictEqual(
      oosFail.payload.outOfScope.violations,
      [
        { file: 'config/auth.js', matchedPattern: 'config/**' },
        { file: 'secrets/local.js', matchedPattern: 'secrets/' },
      ]
    );

    // Non-overlapping --out-of-scope passes when --fail-on-expansion is omitted
    const oosPass = runRiskDiff(
      ['--boundary-diff', repoDir, '--out-of-scope', 'docs/**', '--fail-on-out-of-scope', '--json'],
      { env, cwd: repoDir }
    );
    assert.strictEqual(oosPass.exitCode, 0);
    assert.strictEqual(oosPass.payload.outOfScope.violated, false);

    // Pure diff & matcher unit checks + hostile --out-of-scope rejections
    const pureDiff = computeBoundaryDiff(
      { external: { ingress: ['a.js->http'], egress: [], supply: [] }, internal: { auth: [], data: [], exec: [], ai: [] } },
      { external: { ingress: [], egress: ['b.js->http'], supply: [] }, internal: { auth: [], data: [], exec: ['c.js->proc'], ai: [] } }
    );
    assert.deepStrictEqual(pureDiff.added, ['b.js->http', 'c.js->proc']);
    assert.deepStrictEqual(pureDiff.removed, ['a.js->http']);

    assert.throws(() => parseOutOfScopeCsv('/etc/passwd'), /Refusing absolute/);
    assert.throws(() => parseOutOfScopeCsv('../outside.js'), /Refusing traversal/);
    assert.throws(() => parseOutOfScopeCsv('*/*/*/*/*/*/*/*/*'), /exceeds max/);
    assert.throws(() => parseOutOfScopeCsv('   '), /Invalid --out-of-scope/);
    assert.throws(
      () => runRiskDiff(['--boundary-diff', repoDir, '--fail-on-out-of-scope'], { env, cwd: repoDir }),
      /--fail-on-out-of-scope requires --out-of-scope/
    );
    assert.strictEqual(matchOutOfScope(['hooks/surface.js'], ['hooks/*.js']).violated, true);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(cfgHome, { recursive: true, force: true });
  }
});

test('hostile security checks: rejects symlinked repo/output/store paths, scrubs child env, fails closed on non-git --out-of-scope, and enforces <= 8192B stdout cap', () => {
  const repoDir = makeTmpDir('nb-risk-hostile-');
  const outsideDir = makeTmpDir('nb-risk-outside-');
  const cfgHome = makeTmpDir('nb-risk-hostile-xdg-');
  const env = { ...process.env, XDG_CONFIG_HOME: cfgHome };

  try {
    fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
    fs.writeFileSync(path.join(repoDir, 'src', 'app.js'), 'module.exports = 1;\n');

    // 1. Reject symlinked repo root
    const symRepo = path.join(outsideDir, 'sym-repo');
    fs.symlinkSync(repoDir, symRepo);
    assert.throws(() => runRiskDiff(['--debt', symRepo], { env, cwd: repoDir }), /Refusing symlink/);
    assert.throws(() => runRiskDiff(['--boundary-diff', symRepo], { env, cwd: repoDir }), /Refusing symlink/);

    // 2. Reject symlinked --out file and symlinked --out ancestor directory
    const symOutFile = path.join(repoDir, 'report-link.json');
    fs.symlinkSync(path.join(outsideDir, 'escape.json'), symOutFile);
    assert.throws(
      () => runRiskDiff(['--debt', repoDir, '--out', symOutFile], { env, cwd: repoDir }),
      /Refusing symlink/
    );
    fs.unlinkSync(symOutFile);

    const symOutDir = path.join(repoDir, 'dir-link');
    fs.symlinkSync(outsideDir, symOutDir);
    assert.throws(
      () => runRiskDiff(['--debt', repoDir, '--out', path.join(symOutDir, 'report.json')], { env, cwd: repoDir }),
      /Refusing symlink/
    );
    fs.unlinkSync(symOutDir);

    // 3. Reject symlinked .local/, .neckbeard.json, and .ai-audit/manifest.json
    fs.symlinkSync(outsideDir, path.join(repoDir, '.local'));
    assert.throws(() => runRiskDiff(['--debt', repoDir], { env, cwd: repoDir }), /Refusing symlink/);
    fs.unlinkSync(path.join(repoDir, '.local'));

    const fakeNb = path.join(outsideDir, 'nb.json');
    fs.writeFileSync(fakeNb, '{"shared":true}\n');
    fs.symlinkSync(fakeNb, path.join(repoDir, '.neckbeard.json'));
    assert.throws(() => runRiskDiff(['--debt', repoDir], { env, cwd: repoDir }), /Refusing symlink/);
    assert.throws(() => runRiskDiff(['--boundary-diff', repoDir], { env, cwd: repoDir }), /Refusing symlink/);
    fs.unlinkSync(path.join(repoDir, '.neckbeard.json'));

    fs.mkdirSync(path.join(repoDir, '.ai-audit'), { recursive: true });
    const fakeManifest = path.join(outsideDir, 'manifest.json');
    fs.writeFileSync(fakeManifest, '{"entries":{}}\n');
    fs.symlinkSync(fakeManifest, path.join(repoDir, '.ai-audit', 'manifest.json'));
    assert.throws(() => runRiskDiff(['--debt', repoDir], { env, cwd: repoDir }), /Refusing symlink/);
    fs.rmSync(path.join(repoDir, '.ai-audit'), { recursive: true, force: true });

    // 4. Non-git directory fails closed when --out-of-scope is requested
    assert.throws(
      () => runRiskDiff(['--boundary-diff', repoDir, '--out-of-scope', 'src/**'], { env, cwd: repoDir }),
      /not a git work tree/
    );

    // 5. Child env scrubbing drops all dangerous variables (including GIT_CONFIG_* / GIT_DIR)
    const hostileEnv = {
      PATH: '/usr/bin:/bin',
      NODE_OPTIONS: '--require /tmp/evil.js',
      LD_PRELOAD: '/tmp/evil.so',
      DYLD_INSERT_LIBRARIES: '/tmp/evil.dylib',
      BASH_ENV: '/tmp/evil.sh',
      GIT_SSH_COMMAND: 'sh -c evil',
      GIT_EXEC_PATH: '/tmp/evil',
      GIT_CONFIG_COUNT: '1',
      GIT_CONFIG_PARAMETERS: "'core.fsmonitor=evil'",
      GIT_DIR: '/tmp/other-repo/.git',
      GIT_WORK_TREE: '/tmp/other-repo',
      'BASH_FUNC_evil%%': '() { id; }',
    };
    const cleanEnv = scrubChildEnv(hostileEnv);
    for (const key of [...SCRUBBED_ENV_KEYS, 'GIT_CONFIG_COUNT', 'GIT_CONFIG_PARAMETERS', 'GIT_DIR', 'GIT_WORK_TREE', 'BASH_FUNC_evil%%']) {
      assert.strictEqual(cleanEnv[key], undefined, `scrubChildEnv must drop ${key}`);
    }
    assert.strictEqual(cleanEnv.PATH, '/usr/bin:/bin');

    // 5b. Relative --out traversal & arbitrary absolute --out outside repo/temp are rejected
    assert.throws(
      () => runRiskDiff(['--debt', repoDir, '--out', '../escape.json'], { env, cwd: repoDir }),
      /Refusing relative --out outside repo root/
    );
    assert.throws(
      () => runRiskDiff(['--debt', repoDir, '--out', '/etc/neckbeard-evil.json'], { env, cwd: repoDir }),
      /Refusing --out outside repo root or temp directory/
    );

    // 5c. Non-backtracking glob matcher resists O(n^8) polynomial ReDoS
    const redosStart = Date.now();
    const redosRes = matchOutOfScope([`${'a'.repeat(100)}c`], ['a*a*a*a*a*a*a*a*b']);
    const redosMs = Date.now() - redosStart;
    assert.strictEqual(redosRes.violated, false);
    assert.ok(redosMs < 200, `glob matcher must run in polynomial-free linear DP time, took ${redosMs}ms`);
    assert.strictEqual(matchOutOfScope(['src/deep/sub/app.js'], ['src/**/app.js']).violated, true);
    assert.strictEqual(matchOutOfScope(['src/app.js'], ['src/**/app.js']).violated, true);

    // 5d. Dual-tagged marker (illegal-deferral + expired-load-trigger) counts once in summary.mustFix
    const dualRepo = makeTmpDir('nb-risk-dual-');
    try {
      fs.writeFileSync(path.join(dualRepo, '.neckbeard.json'), JSON.stringify({ shared: true, load: '500 rps' }) + '\n');
      fs.writeFileSync(
        path.join(dualRepo, 'auth.js'),
        '// risk: defer authorization check, safe below 100 rps, revisit at 100 rps\n'
      );
      const dualRes = runRiskDiff(['--debt', dualRepo, '--fail-on-illegal', '--json'], { env, cwd: dualRepo });
      assert.strictEqual(dualRes.exitCode, 1);
      assert.strictEqual(dualRes.payload.summary.total, 1);
      assert.strictEqual(dualRes.payload.summary.illegalDeferral, 1);
      assert.strictEqual(dualRes.payload.summary.expiredLoadTrigger, 1);
      assert.strictEqual(dualRes.payload.summary.mustFix, 1);
    } finally {
      fs.rmSync(dualRepo, { recursive: true, force: true });
    }

    // 6. Strict <= 8192 byte JSON stdout cap + full overflow report written to .local/neckbeard-risk-diff/
    const manyLines = Array.from({ length: 120 }, (_, idx) => (
      `// risk: deferral-${idx} in-memory cache for worker-${idx}, safe below 5000 rps, revisit at 5000 rps\n`
    )).join('');
    fs.writeFileSync(path.join(repoDir, 'src', 'huge-debt.js'), manyLines);

    const cli = spawnSync(
      process.execPath,
      [RISK_DIFF_PATH, '--debt', repoDir, '--json'],
      {
        cwd: repoDir,
        env,
        encoding: 'utf8',
        timeout: 15000,
      }
    );
    assert.strictEqual(cli.status, 0);
    const stdoutBytes = Buffer.byteLength(cli.stdout, 'utf8');
    assert.ok(stdoutBytes <= MAX_STDOUT_BYTES, `CLI stdout must be <= ${MAX_STDOUT_BYTES} bytes, got ${stdoutBytes}`);
    const compact = JSON.parse(cli.stdout);
    assert.strictEqual(compact.truncated, true);
    assert.ok(compact.originalBytes > MAX_STDOUT_BYTES);
    assert.strictEqual(compact.markersTotal, 120);
    assert.ok(compact.markersShown < 120 && compact.markersShown > 0);
    assert.ok(typeof compact.fullReport === 'string' && compact.fullReport.startsWith('.local/neckbeard-risk-diff/debt-'));

    // Overflow artifact on disk contains all 120 markers untruncated
    const fullDisk = JSON.parse(fs.readFileSync(path.join(repoDir, compact.fullReport), 'utf8'));
    assert.strictEqual(fullDisk.markers.length, 120);

    // capCompactJson also enforces <= 8192 bytes for oversized boundary-diff payloads
    const hugeBoundary = {
      status: 'fail',
      mode: 'boundary-diff',
      baselinePresent: true,
      summary: { addedCount: 500, removedCount: 0, expanded: true },
      added: Array.from({ length: 500 }, (_, i) => `src/service_${i}/handler_${i}.js->http`),
      removed: [],
      outOfScope: {
        patterns: ['src/**'],
        changedFilesCount: 500,
        violated: true,
        violations: Array.from({ length: 500 }, (_, i) => ({
          file: `src/service_${i}/handler_${i}.js`,
          matchedPattern: 'src/**',
        })),
      },
    };
    const cappedBoundary = capCompactJson(hugeBoundary, MAX_STDOUT_BYTES);
    assert.ok(Buffer.byteLength(cappedBoundary, 'utf8') <= MAX_STDOUT_BYTES);
    const parsedBoundary = JSON.parse(cappedBoundary);
    assert.strictEqual(parsedBoundary.truncated, true);
    assert.strictEqual(parsedBoundary.outOfScope.violationsTotal, 500);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
    fs.rmSync(cfgHome, { recursive: true, force: true });
  }
});

test('Tier 1: risk-diff handles file renames, deletes, binary files, and complex path globs', () => {
  const repoDir = makeTmpDir('nb-risk-tier1-');
  const cfgHome = makeTmpDir('nb-risk-tier1-xdg-');
  const env = { ...process.env, XDG_CONFIG_HOME: cfgHome };

  try {
    const git = initGitRepo(repoDir);
    fs.mkdirSync(path.join(repoDir, 'config', 'nested'), { recursive: true });
    fs.mkdirSync(path.join(repoDir, 'src', 'v1'), { recursive: true });
    fs.mkdirSync(path.join(repoDir, 'assets'), { recursive: true });

    fs.writeFileSync(path.join(repoDir, 'config', 'auth.js'), "const jwt = require('jsonwebtoken');\nmodule.exports = { jwt };\n");
    fs.writeFileSync(path.join(repoDir, 'src', 'v1', 'api-users.js'), "app.get('/users', (req, res) => res.json([]));\n");
    fs.writeFileSync(path.join(repoDir, 'src', 'v1', 'drop-me.js'), "const { execFileSync } = require('child_process');\n// risk: cache, safe below 1000 rps, revisit at 1000 rps\nexecFileSync('true');\n");
    fs.writeFileSync(path.join(repoDir, 'src', 'v1', 'unstaged-delete.js'), '// risk: queue, safe now, revisit at 5000 rps\nmodule.exports = 1;\n');
    // Binary files: standard binary extension (.png) + source extension (.js) containing NUL bytes & fake risk text
    fs.writeFileSync(path.join(repoDir, 'assets', 'logo.png'), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00]));
    fs.writeFileSync(
      path.join(repoDir, 'src', 'v1', 'binary-payload.js'),
      Buffer.concat([Buffer.from([0x00, 0x01, 0x02, 0x03]), Buffer.from('\n// risk: skip authorization check in binary blob\n')])
    );

    writeProjectConfig(repoDir, {
      load: '250 rps',
      boundaries: buildBoundaryMap(repoDir),
    }, env);

    git(['add', '.']);
    git(['-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'seed tier1 fixture']);

    // 1. File rename out of out-of-scope dir (`git mv config/auth.js src/v1/auth-moved.js`)
    // Must surface BOTH old path (config/auth.js) and new path (src/v1/auth-moved.js) so out-of-scope cannot be bypassed!
    git(['mv', 'config/auth.js', 'src/v1/auth-moved.js']);

    // 2. Staged delete (`git rm`) + unstaged delete (`fs.unlinkSync`) + binary file modification
    git(['rm', '-q', 'src/v1/drop-me.js']);
    fs.unlinkSync(path.join(repoDir, 'src', 'v1', 'unstaged-delete.js'));
    fs.writeFileSync(path.join(repoDir, 'assets', 'logo.png'), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0xff, 0xfe]));

    const bdiffRes = runRiskDiff(
      [
        '--boundary-diff', repoDir,
        '--out-of-scope', 'config/**,assets/*.png,src/v?/drop-*.js',
        '--fail-on-out-of-scope',
        '--json',
      ],
      { env, cwd: repoDir }
    );
    assert.strictEqual(bdiffRes.exitCode, 1);
    assert.strictEqual(bdiffRes.payload.outOfScope.violated, true);

    const violatedFiles = bdiffRes.payload.outOfScope.violations.map((v) => v.file).sort();
    assert.deepStrictEqual(violatedFiles, ['assets/logo.png', 'config/auth.js', 'src/v1/drop-me.js']);

    // Boundary diff tracks both renamed sink (-old +new) and deleted sink (-removed)
    assert.ok(bdiffRes.payload.removed.includes('config/auth.js->auth'), 'rename removes old sink path');
    assert.ok(bdiffRes.payload.added.includes('src/v1/auth-moved.js->auth'), 'rename adds new sink path');
    assert.ok(bdiffRes.payload.removed.includes('src/v1/drop-me.js->proc'), 'delete removes old exec sink');

    // 3. --debt skips binary files (both .png and NUL-byte .js) and unstaged deleted tracked files cleanly
    const debtRes = runRiskDiff(['--debt', repoDir, '--json'], { env, cwd: repoDir });
    assert.strictEqual(debtRes.exitCode, 0);
    assert.strictEqual(debtRes.payload.summary.total, 0, 'binary NUL-byte .js and deleted files must emit 0 debt markers');
    assert.ok(debtRes.payload.summary.skippedFiles >= 2, `expected binary + deleted files skipped, got ${debtRes.payload.summary.skippedFiles}`);

    // 4. Complex path glob matching unit tests (multi-globstar, ?, trailing dir, normalization, non-slash globstar)
    const patterns = parseOutOfScopeCsv('a/**/b/**/c/*.ts, **/secret?.env, src/v?/api-*.js, foo**/bar.js, d/**/e/, config\\\\nested//*.js, ./locked/');
    const globChecks = [
      // Multi-globstar `a/**/b/**/c/*.ts`
      ['a/b/c/index.ts', true],
      ['a/x/y/b/z/c/index.ts', true],
      ['a/x/b/c/sub/index.ts', false], // single * does not cross /
      ['a/x/b/c/index.js', false],
      // Leading globstar + ? `**/secret?.env`
      ['secret1.env', true],
      ['deep/dir/secretA.env', true],
      ['deep/dir/secret12.env', false], // ? matches exactly 1 char
      ['deep/dir/secret/.env', false], // ? does not match /
      // `src/v?/api-*.js`
      ['src/v1/api-users.js', true],
      ['src/v2/api-.js', true],
      ['src/v10/api-users.js', false],
      ['src/v1/sub/api-users.js', false],
      // Non-slash-preceded `foo**/bar.js` must still require `/` before `bar.js`
      ['foo/bar.js', true],
      ['foobar/bar.js', true],
      ['foo/x/y/bar.js', true],
      ['foobar.js', false],
      // Directory globstar `d/**/e/`
      ['d/e/file.txt', true],
      ['d/x/y/e/deep/file.txt', true],
      ['d/e.txt', false],
      // Normalized backslashes, duplicate slashes, and ./ prefix
      ['config/nested/db.js', true],
      ['locked/file.js', true],
      ['locked-other/file.js', false],
    ];

    for (const [filePath, expected] of globChecks) {
      const m = matchOutOfScope([filePath], patterns);
      assert.strictEqual(m.violated, expected, `expected matchOutOfScope([${JSON.stringify(filePath)}]) === ${expected}`);
    }
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(cfgHome, { recursive: true, force: true });
  }
});
