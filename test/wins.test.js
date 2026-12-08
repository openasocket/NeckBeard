'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.join(__dirname, '..');
const {
  SCHEMA_VERSION,
  PERSONA_ID,
  DISPLAY_NAME,
  BUCKET,
  SHA256_HEX_RE,
  sha256Hex,
  resolveCrewWinsPath,
  resolveRepoWinsPath,
  sanitizeProjectName,
  sanitizeLocation,
  buildVerifiableWin,
  emitVerifiableWin,
  emitGuardBlockWin,
  emitBoundaryDriftWin,
  emitGateScanWins,
  emitTestBackedWin,
  readVerifiableWins,
  summarizeVerifiableWins,
} = require('../hooks/wins');
const { syncAllHarnesses, formatSyncReport } = require('../scripts/install-all');
const { runBoundaryDiff, runRiskDiff } = require('../engine/risk-diff');
const { runGateScan } = require('../engine/gate-scan');
const { parseCommand, handleSubcommand } = require('../hooks/prompt');

function mkTempDir(prefix = 'nb-wins-test-') {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

test('crew.verifiable-wins.v1 schema conformance, deterministic winId, and strict verified:false => vvu:0', () => {
  const tmp = mkTempDir();
  try {
    const repoDir = path.join(tmp, 'sample-service');
    const crewDir = path.join(tmp, 'crew-cfg');
    fs.mkdirSync(repoDir, { recursive: true });
    fs.mkdirSync(crewDir, { recursive: true });
    const env = { ...process.env, HOME: tmp, USERPROFILE: tmp, CREW_CONFIG_DIR: crewDir };

    const digest = sha256Hex('observed-proof-artifact-v1');
    const r1 = emitVerifiableWin(
      {
        category: 'security_finding',
        severity: 'high',
        title: 'Blocked raw SQL template interpolation in orders handler',
        location: path.join(repoDir, 'src', 'orders.js') + ':42',
        evidence: 'Parameterized query verified by gate-scan artifact',
        verified: true,
        proof: {
          proofType: 'gate_scan',
          proofRef: path.join(repoDir, '.local', 'gate-scan.json'),
          contentSha256: digest,
          verifiedBy: 'engine/gate-scan.js',
        },
      },
      { cwd: repoDir, env }
    );

    const rec = r1.record;
    assert.strictEqual(rec.schema, SCHEMA_VERSION);
    assert.strictEqual(rec.schema, 'crew.verifiable-wins.v1');
    assert.match(rec.winId, /^nb-win-[0-9a-f]{16}$/);
    assert.ok(!Number.isNaN(Date.parse(rec.timestampUtc)));
    assert.strictEqual(rec.project, 'sample-service');
    assert.strictEqual(rec.personaId, PERSONA_ID);
    assert.strictEqual(rec.displayName, DISPLAY_NAME);
    assert.strictEqual(rec.bucket, BUCKET);
    assert.strictEqual(rec.category, 'security_finding');
    assert.strictEqual(rec.severity, 'high');
    assert.strictEqual(rec.location, 'src/orders.js:42');
    assert.strictEqual(rec.verified, true);
    assert.strictEqual(rec.vvu, 2);
    assert.deepStrictEqual(rec.proof, {
      proofType: 'gate_scan',
      proofRef: '.local/gate-scan.json',
      contentSha256: digest,
      verifiedBy: 'engine/gate-scan.js',
    });

    // Deterministic winId: identical verified input produces identical winId
    const r2 = buildVerifiableWin(
      {
        category: 'security_finding',
        severity: 'high',
        title: 'Blocked raw SQL template interpolation in orders handler',
        location: 'src/orders.js:42',
        evidence: 'Parameterized query verified by gate-scan artifact',
        verified: true,
        proof: {
          proofType: 'gate_scan',
          proofRef: '.local/gate-scan.json',
          contentSha256: digest,
          verifiedBy: 'engine/gate-scan.js',
        },
      },
      { cwd: repoDir, env }
    );
    assert.strictEqual(r2.winId, rec.winId);

    // Strict verified: false => vvu: 0 even if caller tries to inflate vvu
    const unverifiedExplicit = emitVerifiableWin(
      {
        category: 'perf_scalability',
        severity: 'critical',
        title: 'Unverified optimization claim',
        location: 'src/hot.js:10',
        evidence: 'Estimated speedup without benchmark',
        verified: false,
        vvu: 10,
        proof: {
          proofType: 'perf_bench',
          proofRef: 'bench.json',
          contentSha256: digest,
          verifiedBy: 'engine/perf-bench.js',
        },
      },
      { cwd: repoDir, env }
    );
    assert.strictEqual(unverifiedExplicit.record.verified, false);
    assert.strictEqual(unverifiedExplicit.record.vvu, 0);

    // Strict proof gate: verified: true WITHOUT valid 64-hex contentSha256 is forced to verified: false, vvu: 0
    const missingSha = buildVerifiableWin(
      {
        category: 'security_finding',
        severity: 'critical',
        title: 'Claimed verified without SHA-256',
        location: 'src/auth.js:12',
        evidence: 'Missing artifact digest',
        verified: true,
        vvu: 5,
        proof: {
          proofType: 'review_finding',
          proofRef: 'review.md',
          contentSha256: 'not-a-valid-sha256',
          verifiedBy: 'neckbeard-reviewer',
        },
      },
      { cwd: repoDir, env }
    );
    assert.strictEqual(missingSha.verified, false);
    assert.strictEqual(missingSha.vvu, 0);
    assert.strictEqual(missingSha.proof.contentSha256, '');

    // Test-backed win: non-zero exit code forces verified: false, vvu: 0
    const failedTestWin = emitTestBackedWin({
      category: 'perf_scalability',
      severity: 'high',
      title: 'Reuse helper refactor',
      location: 'src/util.js:1',
      evidence: 'Test suite failed',
      testExitCode: 1,
      testCommand: 'npm test',
      artifactContent: 'FAIL 1 test',
      vvu: 4,
      cwd: repoDir,
      env,
    });
    assert.strictEqual(failedTestWin.record.verified, false);
    assert.strictEqual(failedTestWin.record.vvu, 0);

    // Test-backed win: exit code 0 + observed artifact content => verified: true with 64-hex SHA-256
    const passedTestWin = emitTestBackedWin({
      category: 'perf_scalability',
      severity: 'high',
      title: 'Reuse helper refactor passed tests',
      location: 'src/util.js:1',
      evidence: 'npm test exit 0 (42/42 passed)',
      testExitCode: 0,
      testCommand: 'npm test',
      artifactContent: 'PASS 42/42 tests',
      cwd: repoDir,
      env,
    });
    assert.strictEqual(passedTestWin.record.verified, true);
    assert.ok(passedTestWin.record.vvu > 0);
    assert.match(passedTestWin.record.proof.contentSha256, SHA256_HEX_RE);

    // Summary counts verified wins & VVUs accurately and ignores unverified inflation
    const summary = summarizeVerifiableWins({ env, project: 'sample-service' });
    assert.strictEqual(summary.verifiedCount, 2);
    assert.strictEqual(summary.unverifiedCount, 2);
    assert.strictEqual(summary.totalVvu, 4);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('zero raw host/home path leaks and secret redaction across every win field', () => {
  const tmp = mkTempDir();
  try {
    const fakeHome = path.join(tmp, 'home-user');
    const repoDir = path.join(fakeHome, 'projects', 'payments-api');
    const crewDir = path.join(fakeHome, '.config', 'crew');
    fs.mkdirSync(repoDir, { recursive: true });
    fs.mkdirSync(crewDir, { recursive: true });
    const env = { ...process.env, HOME: fakeHome, USERPROFILE: fakeHome, CREW_CONFIG_DIR: crewDir };

    const fakeAws = 'AKIA' + 'Q3EGRT7XZ2LMN4PB';
    const fakeGh = 'ghp_' + 'x'.repeat(36);

    const emitted = emitVerifiableWin(
      {
        project: '/Users/alice/private-repos/payments-api',
        category: 'guard_block',
        severity: 'critical',
        title: `Blocked secret in /Users/alice/private-repos/payments-api/config.js with ${fakeAws}`,
        location: '/home/bob/secret-dir/config.js:17',
        evidence: `Denied Write under C:\\Users\\carol\\corp\\app.js containing ${fakeGh} at ${fakeHome}/leak.txt`,
        verified: true,
        proof: {
          proofType: 'guard_deny',
          proofRef: '/Users/alice/.config/crew/secret.json',
          contentSha256: sha256Hex('sanitized-guard-event'),
          verifiedBy: 'hooks/guard.js',
        },
      },
      { cwd: repoDir, env }
    );

    const rawFile = fs.readFileSync(resolveCrewWinsPath(env), 'utf8');
    assert.strictEqual(emitted.record.project, 'payments-api');
    assert.strictEqual(sanitizeProjectName('/Users/alice/work/my-app/'), 'my-app');
    assert.strictEqual(sanitizeLocation('/home/bob/secret-dir/config.js:17', repoDir, env), 'config.js:17');

    assert.ok(!rawFile.includes('/Users/alice'), 'must not leak macOS /Users/<user> path');
    assert.ok(!rawFile.includes('/home/bob'), 'must not leak Linux /home/<user> path');
    assert.ok(!rawFile.includes('C:\\\\Users\\\\carol'), 'must not leak Windows C:\\Users path');
    assert.ok(!rawFile.includes(fakeHome), 'must not leak active HOME path');
    assert.ok(!rawFile.includes(fakeAws), 'must not leak AWS key literal');
    assert.ok(!rawFile.includes(fakeGh), 'must not leak GitHub token literal');
    assert.strictEqual(rawFile.includes('\r'), false, 'wins.jsonl must be LF-only');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('hostile symlink attacks on wins.jsonl, ancestor dir, repo .crew/wins.jsonl, and artifactPath fail closed', () => {
  const tmp = mkTempDir();
  try {
    const outside = path.join(tmp, 'outside-secret.txt');
    fs.writeFileSync(outside, 'UNTOUCHED\n');

    const crewDir = path.join(tmp, 'crew-leaf');
    fs.mkdirSync(path.join(crewDir, 'telemetry'), { recursive: true });
    fs.symlinkSync(outside, path.join(crewDir, 'telemetry', 'wins.jsonl'));
    const leafEnv = { ...process.env, HOME: tmp, USERPROFILE: tmp, CREW_CONFIG_DIR: crewDir };

    // 1. Leaf symlink on ~/.config/crew/telemetry/wins.jsonl
    assert.throws(
      () => emitGuardBlockWin({ tool: 'Write', kind: 'secret', location: 'a.js', reason: 'blocked', cwd: tmp, env: leafEnv }),
      /Refusing symlink/
    );
    assert.strictEqual(fs.readFileSync(outside, 'utf8'), 'UNTOUCHED\n');

    // 2. Reading symlinked wins.jsonl also fails closed
    assert.throws(() => readVerifiableWins({ env: leafEnv }), /Refusing symlink/);

    // 3. Ancestor symlink on telemetry/ directory
    const crewDirAnc = path.join(tmp, 'crew-ancestor');
    const outsideDir = path.join(tmp, 'outside-dir');
    fs.mkdirSync(crewDirAnc, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.symlinkSync(outsideDir, path.join(crewDirAnc, 'telemetry'));
    const ancEnv = { ...process.env, HOME: tmp, USERPROFILE: tmp, CREW_CONFIG_DIR: crewDirAnc };
    assert.throws(
      () => emitGuardBlockWin({ tool: 'Bash', kind: 'unsafe-op', location: 'shell:command', reason: 'blocked', cwd: tmp, env: ancEnv }),
      /Refusing symlink/
    );
    assert.strictEqual(fs.existsSync(path.join(outsideDir, 'wins.jsonl')), false);

    // 4. Repo-local .crew/wins.jsonl symlink fails closed
    const repoDir = path.join(tmp, 'repo');
    fs.mkdirSync(path.join(repoDir, '.crew'), { recursive: true });
    fs.symlinkSync(outside, resolveRepoWinsPath(repoDir));
    const cleanCrew = path.join(tmp, 'crew-clean');
    const cleanEnv = { ...process.env, HOME: tmp, USERPROFILE: tmp, CREW_CONFIG_DIR: cleanCrew };
    assert.throws(
      () => emitGuardBlockWin({ tool: 'Write', kind: 'secret', location: 'a.js', reason: 'blocked', cwd: repoDir, env: cleanEnv, scope: 'repo' }),
      /Refusing symlink/
    );
    assert.strictEqual(fs.readFileSync(outside, 'utf8'), 'UNTOUCHED\n');

    // 5. Symlinked artifactPath passed to proof fails closed
    const symArtifact = path.join(repoDir, 'artifact-link.json');
    fs.symlinkSync(outside, symArtifact);
    assert.throws(
      () =>
        emitVerifiableWin(
          {
            category: 'security_finding',
            severity: 'high',
            title: 'Attempt symlink artifact hash',
            location: 'a.js',
            evidence: 'bad artifact',
            verified: true,
            proof: {
              proofType: 'gate_scan',
              proofRef: 'artifact-link.json',
              artifactPath: symArtifact,
              verifiedBy: 'engine/gate-scan.js',
            },
          },
          { cwd: repoDir, env: cleanEnv }
        ),
      /Refusing symlink/
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('end-to-end verifiable win emission from hooks/guard.js, engine/risk-diff.js, and engine/gate-scan.js', () => {
  const tmp = mkTempDir();
  try {
    const repoDir = path.join(tmp, 'demo-app');
    const crewDir = path.join(tmp, 'crew-cfg');
    const stateDir = path.join(tmp, 'nb-state');
    fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
    fs.mkdirSync(crewDir, { recursive: true });
    fs.mkdirSync(stateDir, { recursive: true });

    const env = {
      ...process.env,
      HOME: tmp,
      USERPROFILE: tmp,
      CREW_CONFIG_DIR: crewDir,
      XDG_CONFIG_HOME: path.join(tmp, '.config'),
      NECKBEARD_STATE_DIR: stateDir,
      NECKBEARD_LEVEL: 'full',
      NECKBEARD_AUTO_ACTIVATE: '1',
      CREW_SOLO_PERSONA: 'neckbeard',
    };

    // 1. PreToolUse guard block emits a verified guard_block win with zero secret leak
    const fakeAws = 'AKIA' + 'Q3EGRT7XZ2LMN4PB';
    const guardRes = spawnSync(process.execPath, [path.join(ROOT, 'hooks', 'guard.js')], {
      input: JSON.stringify({
        session_id: 'win-e2e-1',
        cwd: repoDir,
        tool_name: 'Write',
        tool_input: { file_path: path.join(repoDir, 'src', 'creds.js'), content: `const k = "${fakeAws}";\n` },
      }),
      env,
      encoding: 'utf8',
      timeout: 8000,
    });
    assert.strictEqual(guardRes.status, 0, guardRes.stderr);
    const denyPayload = JSON.parse(guardRes.stdout);
    assert.strictEqual(denyPayload.hookSpecificOutput.permissionDecision, 'deny');

    // 2. engine/risk-diff.js --boundary-diff catching boundary expansion emits boundary_drift win
    fs.writeFileSync(
      path.join(repoDir, '.neckbeard.json'),
      JSON.stringify({ shared: true, load: '100 rps', boundaries: { external: { ingress: [], egress: [], supply: [] }, internal: { auth: [], data: [], exec: [], ai: [] } } })
    );
    fs.writeFileSync(
      path.join(repoDir, 'src', 'runner.js'),
      "const { execFileSync } = require('child_process'); execFileSync('true');\n"
    );
    const diffRes = runRiskDiff(['--boundary-diff', repoDir], { env, cwd: repoDir, emitWins: true });
    assert.ok(diffRes.payload.added.includes('src/runner.js->proc'));

    // 3. engine/gate-scan.js catching high/critical Safe finding emits security_finding win
    fs.writeFileSync(
      path.join(repoDir, 'src', 'xss.js'),
      'function render(el, userHtml) { el.innerHTML = userHtml; }\n'
    );
    const scanRes = runGateScan({ repo: repoDir, pureNode: true }, { env, cwd: repoDir, emitWins: true });
    assert.ok(scanRes.payload.findings.length >= 1);

    const wins = readVerifiableWins({ env, project: 'demo-app' });
    const categories = new Set(wins.map((w) => w.category));
    assert.ok(categories.has('guard_block'), 'expected guard_block win');
    assert.ok(categories.has('boundary_drift'), 'expected boundary_drift win');
    assert.ok(categories.has('security_finding'), 'expected security_finding win');

    for (const w of wins) {
      assert.strictEqual(w.schema, 'crew.verifiable-wins.v1');
      assert.strictEqual(w.personaId, 'neckbeard');
      assert.strictEqual(w.displayName, 'NeckBeard');
      assert.strictEqual(w.bucket, 'scalability');
      assert.strictEqual(w.project, 'demo-app');
      assert.strictEqual(w.verified, true);
      assert.ok(w.vvu > 0);
      assert.match(w.proof.contentSha256, SHA256_HEX_RE);
    }

    const rawLog = fs.readFileSync(resolveCrewWinsPath(env), 'utf8');
    assert.ok(!rawLog.includes(fakeAws), 'wins.jsonl must never contain blocked secret');
    assert.ok(!rawLog.includes(tmp), 'wins.jsonl must never leak temp/home path');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('CrewFlashMob handoff: install-all.js, band-import.js, prompt.js, and statusline.sh point to crew-flashmob and never build duplicate dashboard or competing bars', () => {
  const tmp = mkTempDir();
  try {
    const fakeHome = path.join(tmp, 'home');
    const crewDir = path.join(fakeHome, '.config', 'crew');
    const xdgDir = path.join(fakeHome, '.config');
    const claudeDir = path.join(fakeHome, '.claude');
    const codexDir = path.join(fakeHome, '.codex');
    fs.mkdirSync(path.join(claudeDir, 'plugins'), { recursive: true });
    fs.mkdirSync(codexDir, { recursive: true });
    fs.mkdirSync(crewDir, { recursive: true });

    const env = {
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      CLAUDE_CONFIG_DIR: claudeDir,
      CODEX_HOME: codexDir,
      XDG_CONFIG_HOME: xdgDir,
      CREW_CONFIG_DIR: crewDir,
      PATH: '',
    };

    // 1. syncAllHarnesses does NOT build ~/.config/neckbeard/telemetry/dashboard.html or install competing statusLine/bars
    const report = syncAllHarnesses({ harnesses: ['claude', 'codex'], dryRun: false, autoPull: false, env });
    assert.deepStrictEqual(report.errors, []);
    assert.strictEqual(report.dashboardFile, '');
    assert.strictEqual(report.dashboardHandoff.managedBy, 'crew-flashmob');
    assert.strictEqual(report.dashboardHandoff.command, 'crew-flashmob dashboard');
    assert.strictEqual(
      fs.existsSync(path.join(xdgDir, 'neckbeard', 'telemetry', 'dashboard.html')),
      false,
      'install-all.js must not rebuild duplicate ~/.config/neckbeard/telemetry/dashboard.html'
    );
    const claudeSettings = JSON.parse(fs.readFileSync(path.join(claudeDir, 'settings.json'), 'utf8'));
    assert.strictEqual('statusLine' in claudeSettings, false, 'install-all.js must not write competing Claude statusLine');
    const syncText = formatSyncReport(report);
    assert.match(syncText, /CrewFlashMob HQ/);
    assert.match(syncText, /crew-flashmob dashboard/);

    // 2. band-import.js CLI exits 0 cleanly with CrewFlashMob notice and never writes dashboard.html
    const bandRes = spawnSync(process.execPath, [path.join(ROOT, 'hooks', 'band-import.js'), '--open'], {
      cwd: ROOT,
      env: { ...env, NECKBEARD_NO_DELEGATE: '1' },
      encoding: 'utf8',
      timeout: 8000,
    });
    assert.strictEqual(bandRes.status, 0, bandRes.stderr);
    assert.match(bandRes.stdout, /CrewFlashMob/);
    assert.match(bandRes.stdout, /crew-flashmob dashboard/);
    assert.strictEqual(fs.existsSync(path.join(xdgDir, 'neckbeard', 'telemetry', 'dashboard.html')), false);

    // 3. /neckbeard band board returns CrewFlashMob handoff message
    assert.deepStrictEqual(parseCommand('/neckbeard band board'), { action: 'band', value: 'board' });
    const bandPromptReply = handleSubcommand({ action: 'band', value: 'board' }, tmp);
    assert.match(bandPromptReply, /CrewFlashMob/);
    assert.match(bandPromptReply, /crew-flashmob dashboard/);

    // 4. hooks/statusline.sh is valid bash and exits 0 with CrewFlashMob hint
    if (process.platform !== 'win32') {
      const shCheck = spawnSync('bash', ['-n', path.join(ROOT, 'hooks', 'statusline.sh')], { encoding: 'utf8' });
      assert.strictEqual(shCheck.status, 0, shCheck.stderr);
      const shRun = spawnSync('bash', [path.join(ROOT, 'hooks', 'statusline.sh')], {
        env: { PATH: '/usr/bin:/bin', NECKBEARD_LEVEL: 'full' },
        encoding: 'utf8',
      });
      assert.strictEqual(shRun.status, 0, shRun.stderr);
      assert.match(shRun.stdout, /CrewFlashMob/);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
