'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const EventEmitter = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');

const {
  DEFAULT_INTERVAL_HOURS,
  LOCK_STALE_MS,
  MAX_GITHUB_RESPONSE_BYTES,
  MAX_AUTO_UPDATE_CLI_BYTES,
  HARDENED_GIT_FLAGS,
  REPO_GIT_URL,
  GITHUB_LATEST_RELEASE_URL,
  normalizeSemver,
  compareSemver,
  parseIntervalHours,
  isRunningInCliHarness,
  resolveAutoUpdatePaths,
  shouldDeferToFlashMob,
  readAutoUpdateState,
  writeAutoUpdateState,
  updateAutoUpdateConfig,
  isUpdateCheckDue,
  tryAcquireUpdateLock,
  scrubGitEnv,
  fetchJsonHttps,
  runGitSync,
  applyNeckBeardUpdate,
  checkAndMaybeAutoUpdate,
  maybeSpawnBackgroundUpdateCheck,
  getAutoUpdateStatusSummary,
  runAutoUpdateCli,
} = require('../lib/auto-update');

const REPO_ROOT = path.resolve(__dirname, '..');

function makeTempDir(prefix = 'nb-auto-upd-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function createCleanEnv(cfgDir, extra = {}) {
  const base = { ...process.env };
  for (const key of [
    'CREW_HARNESS',
    'CREW_APP',
    'CREW_RUN_ID',
    'CREW_ACTIVE_PERSONA',
    'CREW_SOLO_PERSONA',
    'CREW_ENABLED',
    'CREW_EAGER_LOAD',
    'CREW_ENCLAVE',
    'CREW_NO_NETWORK',
    'CREW_AUTO_UPDATE',
    'CREW_AUTO_UPDATE_PERSONAS',
    'CREW_AUTO_UPDATE_ALLOW_IN_TEST',
    'NECKBEARD_AUTO_UPDATE',
    'NECKBEARD_LEVEL',
    'NECKBEARD_AUTO_ACTIVATE',
    'CLAUDE_PLUGIN_ROOT',
    'CLAUDECODE',
    'CLAUDE_CODE_ENTRYPOINT',
    'CODEX_THREAD_ID',
    'CODEX_SANDBOX',
    'CODEX_CI',
    'ANTIGRAVITY_CLI',
    'AGY_SESSION_ID',
    'ANTIGRAVITY_SESSION_ID',
    'ANTIGRAVITY_CONVERSATION_ID',
    'ANTIGRAVITY_AGENT',
    'AGY_CONFIG_DIR',
    'GROK_SESSION_ID',
    'GROK_HOOK_EVENT',
    'GROK_WORKSPACE_ROOT',
    'GROK_LEADER_SOCKET',
    'CURSOR_PLUGIN_ROOT',
    'CURSOR_AGENT',
    'CURSOR_TRACE_ID',
    'GEMINI_CLI',
    'GEMINI_EXTENSION_DIR',
    'GEMINI_EXTENSION_ROOT',
    'COPILOT_CLI',
    'GITHUB_COPILOT_CLI',
    'OPENCODE',
    'OPENCODE_SESSION_ID',
    'KILO_SESSION_ID',
    'PI_CODING_AGENT',
    'PI_CODING_AGENT_DIR',
    'OMP_SESSION_ID',
  ]) {
    delete base[key];
  }
  return { ...base, CREW_CONFIG_DIR: cfgDir, ...extra };
}

function installFakeFlashMobRegistry(cfgDir) {
  const regDir = path.join(cfgDir, 'registry', 'personas');
  fs.mkdirSync(regDir, { recursive: true });
  fs.writeFileSync(
    path.join(regDir, 'flashmob.json'),
    JSON.stringify({ schemaVersion: 1, id: 'flashmob', version: '0.8.9' }) + '\n',
    'utf8'
  );
}

test('1. 24-hour default cadence, interval bounds (1..168h), semver validation, and due-time math', () => {
  assert.equal(DEFAULT_INTERVAL_HOURS, 24);
  assert.equal(GITHUB_LATEST_RELEASE_URL, 'https://api.github.com/repos/openasocket/NeckBeard/releases/latest');
  assert.equal(REPO_GIT_URL, 'https://github.com/openasocket/NeckBeard.git');

  assert.equal(normalizeSemver('v0.4.5'), '0.4.5');
  assert.equal(normalizeSemver('0.4.5'), '0.4.5');
  assert.equal(normalizeSemver('not-a-version'), null);
  assert.equal(normalizeSemver('0.4.5; rm -rf /'), null);
  assert.equal(normalizeSemver('../0.4.5'), null);

  assert.equal(compareSemver('0.4.5', '0.4.4'), 1);
  assert.equal(compareSemver('0.4.5', '0.4.5'), 0);
  assert.equal(compareSemver('0.4.4', '0.4.5'), -1);
  assert.equal(compareSemver('1.0.0', '0.99.99'), 1);
  assert.equal(compareSemver('0.4.5', '0.4.5-rc.1'), 1);

  assert.equal(parseIntervalHours(undefined), 24);
  assert.equal(parseIntervalHours(1), 1);
  assert.equal(parseIntervalHours(24), 24);
  assert.equal(parseIntervalHours(168), 168);
  assert.throws(() => parseIntervalHours(0), /Invalid auto-update interval/i);
  assert.throws(() => parseIntervalHours(169), /Invalid auto-update interval/i);
  assert.throws(() => parseIntervalHours(-5), /Invalid auto-update interval/i);
  assert.throws(() => parseIntervalHours(1.5), /Invalid auto-update interval/i);
  assert.throws(() => parseIntervalHours('abc'), /Invalid auto-update interval/i);

  const baseMs = Date.parse('2026-12-12T00:00:00.000Z');
  const dayMs = 24 * 60 * 60 * 1000;

  assert.equal(isUpdateCheckDue({ enabled: true, intervalHours: 24, lastCheckedAt: null }, baseMs).due, true);
  assert.equal(
    isUpdateCheckDue(
      { enabled: true, intervalHours: 24, lastCheckedAt: new Date(baseMs).toISOString() },
      baseMs + dayMs - 60_000
    ).due,
    false
  );
  assert.equal(
    isUpdateCheckDue(
      { enabled: true, intervalHours: 24, lastCheckedAt: new Date(baseMs).toISOString() },
      baseMs + dayMs
    ).due,
    true
  );
  assert.equal(isUpdateCheckDue({ enabled: false, intervalHours: 24, lastCheckedAt: null }, baseMs).due, false);
});

test('2. CrewFlashMob deferral: defers when flashmob.json exists and enabled/updatePersonas are on; falls back to solo when disabled or symlinked', async () => {
  const tmp = makeTempDir('nb-auto-upd-defer-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const fakeRoot = path.join(tmp, 'fake-nb');
  fs.mkdirSync(fakeRoot, { recursive: true });
  fs.writeFileSync(path.join(fakeRoot, 'package.json'), JSON.stringify({ name: 'neckbeard', version: '0.4.4' }), 'utf8');

  try {
    const cliEnv = createCleanEnv(cfgDir, { CLAUDECODE: '1' });
    const t0 = Date.parse('2026-12-12T10:00:00.000Z');

    // (a) No flashmob.json -> solo mode (no deferral)
    assert.equal(shouldDeferToFlashMob(cliEnv).defer, false);

    // (b) Install flashmob.json with default (absent) auto-update.json -> DEFER!
    installFakeFlashMobRegistry(cfgDir);
    const deferDefault = shouldDeferToFlashMob(cliEnv);
    assert.equal(deferDefault.defer, true);
    assert.equal(deferDefault.reason, 'deferred_to_flashmob');

    const checkDeferred = await checkAndMaybeAutoUpdate({
      env: cliEnv,
      rootDir: fakeRoot,
      nowMs: t0,
      fetchLatest: async () => {
        throw new Error('fetchLatest MUST NOT run when deferred to CrewFlashMob');
      },
      applyUpdate: async () => {
        throw new Error('applyUpdate MUST NOT run when deferred to CrewFlashMob');
      },
    });
    assert.equal(checkDeferred.ok, true);
    assert.equal(checkDeferred.checked, false);
    assert.equal(checkDeferred.updated, false);
    assert.equal(checkDeferred.status, 'deferred_to_flashmob');

    const spawnDeferred = maybeSpawnBackgroundUpdateCheck({
      env: cliEnv,
      rootDir: fakeRoot,
      nowMs: t0,
      allowInTest: true,
      spawn: () => {
        throw new Error('spawn MUST NOT run when deferred to CrewFlashMob');
      },
    });
    assert.equal(spawnDeferred.spawned, false);
    assert.equal(spawnDeferred.reason, 'deferred_to_flashmob');

    const summaryDeferred = getAutoUpdateStatusSummary({ env: cliEnv, rootDir: fakeRoot, nowMs: t0 });
    assert.equal(summaryDeferred.deferredToFlashMob, true);
    assert.equal(summaryDeferred.status, 'deferred_to_flashmob');
    assert.equal(summaryDeferred.checkDue, false);

    // (c) CrewFlashMob auto-update.json disables updatePersonas -> solo takes over!
    fs.writeFileSync(
      path.join(cfgDir, 'auto-update.json'),
      JSON.stringify({ enabled: true, updatePersonas: false }) + '\n',
      'utf8'
    );
    assert.equal(shouldDeferToFlashMob(cliEnv).defer, false);
    assert.equal(shouldDeferToFlashMob(cliEnv).reason, 'flashmob_personas_disabled');

    let applyCalls = 0;
    const soloFallback = await checkAndMaybeAutoUpdate({
      env: cliEnv,
      rootDir: fakeRoot,
      nowMs: t0,
      fetchLatest: async () => ({ ok: true, version: '0.4.5', source: 'mock' }),
      applyUpdate: async () => {
        applyCalls += 1;
        return { ok: true, method: 'mock', installedVersion: '0.4.5' };
      },
    });
    assert.equal(soloFallback.status, 'updated');
    assert.equal(soloFallback.updated, true);
    assert.equal(applyCalls, 1);

    // (d) CrewFlashMob auto-update.json disables enabled -> solo takes over!
    fs.writeFileSync(
      path.join(cfgDir, 'auto-update.json'),
      JSON.stringify({ enabled: false, updatePersonas: true }) + '\n',
      'utf8'
    );
    assert.equal(shouldDeferToFlashMob(cliEnv).defer, false);
    assert.equal(shouldDeferToFlashMob(cliEnv).reason, 'flashmob_disabled');

    // (e) CrewFlashMob auto-update.json re-enabled, but env CREW_AUTO_UPDATE_PERSONAS=0 -> solo takes over
    fs.writeFileSync(
      path.join(cfgDir, 'auto-update.json'),
      JSON.stringify({ enabled: true, updatePersonas: true }) + '\n',
      'utf8'
    );
    assert.equal(shouldDeferToFlashMob(cliEnv).defer, true);
    assert.equal(shouldDeferToFlashMob({ ...cliEnv, CREW_AUTO_UPDATE_PERSONAS: '0' }).defer, false);

    // (f) Hostile: symlinked flashmob.json MUST fail closed (never defer to a forged symlink)
    const outside = path.join(tmp, 'outside-fm.json');
    fs.writeFileSync(outside, JSON.stringify({ id: 'flashmob' }), 'utf8');
    const fmPath = path.join(cfgDir, 'registry', 'personas', 'flashmob.json');
    fs.unlinkSync(fmPath);
    fs.symlinkSync(outside, fmPath);
    const symlinkRes = shouldDeferToFlashMob(cliEnv);
    assert.equal(symlinkRes.defer, false);
    assert.equal(symlinkRes.reason, 'flashmob_registry_untrusted');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('3. 24h throttle, Crew Desktop (CREW_APP=1), enclave/no-network, and env/config kill-switches', async () => {
  const tmp = makeTempDir('nb-auto-upd-guards-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const fakeRoot = path.join(tmp, 'fake-nb');
  fs.mkdirSync(fakeRoot, { recursive: true });
  fs.writeFileSync(path.join(fakeRoot, 'package.json'), JSON.stringify({ name: 'neckbeard', version: '0.4.4' }), 'utf8');

  try {
    const t0 = Date.parse('2026-12-12T08:00:00.000Z');
    let applyCalls = 0;

    // (a) Crew Desktop (`CREW_APP=1`) overrides even if CLAUDECODE=1 or explicit harness is passed
    const desktopEnv = createCleanEnv(cfgDir, { CREW_APP: '1', CLAUDECODE: '1' });
    assert.equal(isRunningInCliHarness(desktopEnv).isCliHarness, false);
    assert.equal(isRunningInCliHarness(desktopEnv, 'cursor').isCliHarness, false);
    assert.equal(isRunningInCliHarness(desktopEnv).harness, 'crew');

    const desktopRes = await checkAndMaybeAutoUpdate({
      env: desktopEnv,
      rootDir: fakeRoot,
      nowMs: t0,
      fetchLatest: async () => ({ ok: true, version: '0.4.5', source: 'mock' }),
      applyUpdate: async () => {
        applyCalls += 1;
        return { ok: true, installedVersion: '0.4.5' };
      },
    });
    assert.equal(desktopRes.ok, true);
    assert.equal(desktopRes.checked, true);
    assert.equal(desktopRes.updated, false);
    assert.equal(desktopRes.updateAvailable, true);
    assert.equal(desktopRes.status, 'skipped_non_cli');
    assert.equal(applyCalls, 0);

    // Verify atomic state file lives at $CREW_CONFIG_DIR/auto-update/neckbeard.json with 0o600
    const { statePath } = resolveAutoUpdatePaths(desktopEnv);
    assert.equal(statePath, path.join(cfgDir, 'auto-update', 'neckbeard.json'));
    if (process.platform !== 'win32') {
      assert.equal(fs.lstatSync(statePath).mode & 0o777, 0o600);
    }

    // (b) 12 hours later in Claude CLI -> throttled (< 24h)
    let fetchCalls = 0;
    const claudeEnv = createCleanEnv(cfgDir, { CLAUDECODE: '1' });
    const throttled = await checkAndMaybeAutoUpdate({
      env: claudeEnv,
      rootDir: fakeRoot,
      nowMs: t0 + 12 * 60 * 60 * 1000,
      fetchLatest: async () => {
        fetchCalls += 1;
        return { ok: true, version: '0.4.5', source: 'mock' };
      },
      applyUpdate: async () => {
        applyCalls += 1;
        return { ok: true, installedVersion: '0.4.5' };
      },
    });
    assert.equal(throttled.checked, false);
    assert.equal(throttled.reason, 'not_due');
    assert.equal(fetchCalls, 0);

    // (c) 24 hours later in Claude CLI -> due -> updates automatically
    const updated = await checkAndMaybeAutoUpdate({
      env: claudeEnv,
      rootDir: fakeRoot,
      nowMs: t0 + 24 * 60 * 60 * 1000,
      fetchLatest: async () => {
        fetchCalls += 1;
        return { ok: true, version: '0.4.5', source: 'mock' };
      },
      applyUpdate: async ({ latestVersion, harness }) => {
        applyCalls += 1;
        assert.equal(latestVersion, '0.4.5');
        assert.equal(harness, 'claude');
        return { ok: true, method: 'mock-install', installedVersion: '0.4.5' };
      },
    });
    assert.equal(updated.ok, true);
    assert.equal(updated.updated, true);
    assert.equal(updated.status, 'updated');
    assert.equal(updated.previousVersion, '0.4.4');
    assert.equal(updated.installedVersion, '0.4.5');
    assert.equal(fetchCalls, 1);
    assert.equal(applyCalls, 1);

    // (d) Enclave & no-network hard-block even with force=true
    for (const extra of [{ CREW_ENCLAVE: '1' }, { CREW_NO_NETWORK: '1' }]) {
      const blocked = await checkAndMaybeAutoUpdate({
        env: createCleanEnv(cfgDir, { CLAUDECODE: '1', ...extra }),
        rootDir: fakeRoot,
        nowMs: t0 + 72 * 60 * 60 * 1000,
        force: true,
        fetchLatest: async () => {
          throw new Error('fetchLatest MUST NOT be called under enclave/no-network');
        },
      });
      assert.equal(blocked.checked, false);
      assert.equal(blocked.status, 'skipped_enclave');
    }

    // (e) Env kill-switches CREW_AUTO_UPDATE=0 and NECKBEARD_AUTO_UPDATE=0
    for (const extra of [{ CREW_AUTO_UPDATE: '0' }, { NECKBEARD_AUTO_UPDATE: '0' }]) {
      const disabled = await checkAndMaybeAutoUpdate({
        env: createCleanEnv(cfgDir, { CLAUDECODE: '1', ...extra }),
        rootDir: fakeRoot,
        nowMs: t0 + 72 * 60 * 60 * 1000,
        fetchLatest: async () => {
          throw new Error('fetchLatest MUST NOT run when disabled by env');
        },
      });
      assert.equal(disabled.checked, false);
      assert.equal(disabled.status, 'skipped_disabled');
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('4. dirty git worktree protection, standalone shallow-clone manifest check, hardened git flags, lockfile & symlink rejection', async () => {
  const tmp = makeTempDir('nb-auto-upd-git-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const repo = path.join(tmp, 'repo');
  const standaloneRoot = path.join(tmp, 'standalone');
  const env = createCleanEnv(cfgDir, { CODEX_THREAD_ID: 'thr-1' });

  try {
    // (a) Real dirty local git checkout -> refuses pull & checkAndMaybeAutoUpdate reports update_available
    fs.mkdirSync(repo, { recursive: true });
    execFileSync('git', ['init', '-b', 'main'], { cwd: repo, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: repo, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.name', 'Test'], { cwd: repo, stdio: 'ignore' });
    execFileSync('git', ['remote', 'add', 'origin', REPO_GIT_URL], { cwd: repo, stdio: 'ignore' });
    fs.writeFileSync(path.join(repo, 'package.json'), JSON.stringify({ name: 'neckbeard', version: '0.4.4' }), 'utf8');
    execFileSync('git', ['add', 'package.json'], { cwd: repo, stdio: 'ignore' });
    execFileSync('git', ['-c', 'commit.gpgsign=false', 'commit', '-m', 'init'], { cwd: repo, stdio: 'ignore' });
    fs.writeFileSync(path.join(repo, 'dirty.txt'), 'local wip\n', 'utf8');

    const dirtyApply = applyNeckBeardUpdate({ latestVersion: '0.4.5', rootDir: repo, env });
    assert.equal(dirtyApply.ok, false);
    assert.equal(dirtyApply.skippedDirtyWorktree, true);

    const dirtyCheck = await checkAndMaybeAutoUpdate({
      env,
      rootDir: repo,
      nowMs: Date.parse('2026-12-12T12:00:00.000Z'),
      fetchLatest: async () => ({ ok: true, version: '0.4.5', source: 'mock' }),
    });
    assert.equal(dirtyCheck.ok, true);
    assert.equal(dirtyCheck.updated, false);
    assert.equal(dirtyCheck.updateAvailable, true);
    assert.equal(dirtyCheck.status, 'update_available');

    // (b) Standalone install (no .git): verifies hardened clone args, manifest parity, and install-all sync
    fs.mkdirSync(standaloneRoot, { recursive: true });
    fs.writeFileSync(path.join(standaloneRoot, 'package.json'), JSON.stringify({ name: 'neckbeard', version: '0.4.4' }), 'utf8');

    let seenCloneArgs = null;
    let installRan = 0;
    const standaloneOk = applyNeckBeardUpdate({
      latestVersion: '0.4.5',
      rootDir: standaloneRoot,
      env,
      runGit: (args) => {
        seenCloneArgs = args;
        const cloneDir = args[args.length - 1];
        fs.mkdirSync(path.join(cloneDir, 'scripts'), { recursive: true });
        fs.writeFileSync(path.join(cloneDir, 'package.json'), JSON.stringify({ name: 'neckbeard', version: '0.4.5' }), 'utf8');
        fs.writeFileSync(path.join(cloneDir, 'crew-persona.json'), JSON.stringify({ id: 'neckbeard', version: '0.4.5' }), 'utf8');
        fs.writeFileSync(path.join(cloneDir, 'scripts', 'install-all.js'), '// stub\n', 'utf8');
        return { ok: true, status: 0, stdout: '', stderr: '' };
      },
      runInstall: (scriptPath) => {
        installRan += 1;
        assert.ok(scriptPath.endsWith(path.join('scripts', 'install-all.js')));
        return { ok: true, status: 0, stdout: '', stderr: '' };
      },
    });
    assert.equal(standaloneOk.ok, true);
    assert.equal(standaloneOk.method, 'release-clone-install');
    assert.equal(standaloneOk.installedVersion, '0.4.5');
    assert.equal(installRan, 1);
    assert.deepEqual(seenCloneArgs.slice(0, 7), ['clone', '--depth', '1', '--branch', 'v0.4.5', '--', REPO_GIT_URL]);

    // (c) Hostile standalone clone version mismatch fails closed without calling install-all
    let installOnMismatch = 0;
    const mismatch = applyNeckBeardUpdate({
      latestVersion: '0.4.5',
      rootDir: standaloneRoot,
      env,
      runGit: (args) => {
        const cloneDir = args[args.length - 1];
        fs.mkdirSync(path.join(cloneDir, 'scripts'), { recursive: true });
        fs.writeFileSync(path.join(cloneDir, 'package.json'), JSON.stringify({ name: 'neckbeard', version: '0.4.5' }), 'utf8');
        fs.writeFileSync(path.join(cloneDir, 'crew-persona.json'), JSON.stringify({ id: 'neckbeard', version: '0.4.4' }), 'utf8');
        fs.writeFileSync(path.join(cloneDir, 'scripts', 'install-all.js'), '// stub\n', 'utf8');
        return { ok: true, status: 0, stdout: '', stderr: '' };
      },
      runInstall: () => {
        installOnMismatch += 1;
        return { ok: true, status: 0, stdout: '', stderr: '' };
      },
    });
    assert.equal(mismatch.ok, false);
    assert.match(mismatch.error, /version mismatch/i);
    assert.equal(installOnMismatch, 0);

    // (d) Hardened git flags and git env scrubbing
    assert.ok(HARDENED_GIT_FLAGS.includes('core.hooksPath=/dev/null'));
    assert.ok(HARDENED_GIT_FLAGS.includes('core.fsmonitor=false'));
    assert.ok(HARDENED_GIT_FLAGS.includes('core.symlinks=false'));
    assert.ok(HARDENED_GIT_FLAGS.includes('protocol.file.allow=never'));
    const scrubbed = scrubGitEnv({ GIT_SSH_COMMAND: 'evil', GIT_ASKPASS: 'evil', PATH: '/usr/bin' });
    assert.equal(scrubbed.GIT_SSH_COMMAND, undefined);
    assert.equal(scrubbed.GIT_ASKPASS, undefined);
    assert.equal(scrubbed.GIT_TERMINAL_PROMPT, '0');

    // Verify protocol.file.allow=never actually blocks local file:// clone in real git
    const blockedFileClone = runGitSync(['clone', `file://${repo}`, path.join(tmp, 'should-fail')], { cwd: tmp, env });
    assert.equal(blockedFileClone.ok, false);

    // (e) Exclusive wx lockfile with 5m stale guard + symlink fail-closed
    const { lockPath, statePath } = resolveAutoUpdatePaths(env);
    const tLock = Date.now();
    const rel1 = tryAcquireUpdateLock(lockPath, cfgDir, tLock);
    assert.equal(typeof rel1, 'function');
    assert.equal(tryAcquireUpdateLock(lockPath, cfgDir, tLock + 1000), null);

    // Stale lock (> 5m) is reclaimed
    const rel2 = tryAcquireUpdateLock(lockPath, cfgDir, tLock + LOCK_STALE_MS + 1000);
    assert.equal(typeof rel2, 'function');
    rel2();
    assert.equal(fs.existsSync(lockPath), false);

    // Symlinked lockPath fails closed without unlinking or following the target
    const lockOutside = path.join(tmp, 'outside-lock.txt');
    fs.writeFileSync(lockOutside, 'keep-me', 'utf8');
    fs.symlinkSync(lockOutside, lockPath);
    assert.equal(tryAcquireUpdateLock(lockPath, cfgDir, tLock + LOCK_STALE_MS * 2), null);
    assert.equal(fs.readFileSync(lockOutside, 'utf8'), 'keep-me');
    const spawnSymLock = maybeSpawnBackgroundUpdateCheck({
      env,
      nowMs: Date.parse('2026-12-14T00:00:00.000Z'),
      allowInTest: true,
      spawn: () => {
        throw new Error('spawn MUST NOT run when lockPath is a symlink');
      },
    });
    assert.equal(spawnSymLock.spawned, false);
    assert.equal(spawnSymLock.reason, 'lock_error');
    fs.unlinkSync(lockPath);

    // Symlinked statePath fails closed on write
    const outsideTarget = path.join(tmp, 'outside-state.json');
    fs.writeFileSync(outsideTarget, 'original', 'utf8');
    fs.rmSync(statePath, { force: true });
    fs.symlinkSync(outsideTarget, statePath);
    assert.throws(() => writeAutoUpdateState({ enabled: true }, { env, rootDir: repo }), /symlink/i);
    assert.equal(fs.readFileSync(outsideTarget, 'utf8'), 'original');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('5. HTTPS-only fetchJsonHttps enforces protocol, host allowlist, redirect allowlist, 256 KiB cap, and timeout', async () => {
  await assert.rejects(
    () => fetchJsonHttps('http://api.github.com/repos/openasocket/NeckBeard/releases/latest'),
    /non-HTTPS/i
  );
  await assert.rejects(
    () => fetchJsonHttps('https://evil.example/releases/latest'),
    /disallowed update host/i
  );
  await assert.rejects(
    () => fetchJsonHttps('https://user:pass@api.github.com/repos/openasocket/NeckBeard/releases/latest'),
    /credentials/i
  );

  // Redirect to disallowed host is blocked
  const mockRedirectEvil = (_url, _opts, cb) => {
    const req = new EventEmitter();
    req.destroy = () => {};
    process.nextTick(() => {
      cb({ statusCode: 302, headers: { location: 'https://evil.example/payload.json' }, resume() {} });
    });
    return req;
  };
  await assert.rejects(
    () => fetchJsonHttps(GITHUB_LATEST_RELEASE_URL, { httpsGet: mockRedirectEvil }),
    /disallowed update host/i
  );

  // Oversized response (> 256 KiB) is aborted
  const mockOversized = (_url, _opts, cb) => {
    const req = new EventEmitter();
    req.destroy = () => {};
    const res = new EventEmitter();
    res.statusCode = 200;
    res.headers = {};
    process.nextTick(() => {
      cb(res);
      res.emit('data', Buffer.alloc(MAX_GITHUB_RESPONSE_BYTES + 1, 'a'));
    });
    return req;
  };
  await assert.rejects(
    () => fetchJsonHttps(GITHUB_LATEST_RELEASE_URL, { httpsGet: mockOversized }),
    /256 KiB/i
  );

  // Valid HTTPS JSON parses cleanly
  const mockOk = (_url, _opts, cb) => {
    const req = new EventEmitter();
    req.destroy = () => {};
    const res = new EventEmitter();
    res.statusCode = 200;
    res.headers = {};
    process.nextTick(() => {
      cb(res);
      res.emit('data', Buffer.from(JSON.stringify({ tag_name: 'v0.4.5' })));
      res.emit('end');
    });
    return req;
  };
  const body = await fetchJsonHttps(GITHUB_LATEST_RELEASE_URL, { httpsGet: mockOk });
  assert.equal(body.tag_name, 'v0.4.5');
});

test('6. maybeSpawnBackgroundUpdateCheck fast-path, CLI commands, and hooks/session-start.js zero-stdout wiring', async () => {
  const tmp = makeTempDir('nb-auto-upd-hook-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const t0 = Date.parse('2026-12-12T00:00:00.000Z');

  try {
    const env = createCleanEnv(cfgDir, { ANTIGRAVITY_CLI: '1' });

    // (a) Test-context guard blocks spawns by default inside node --test
    const testGuard = maybeSpawnBackgroundUpdateCheck({
      env: { ...env, NODE_TEST_CONTEXT: 'child-v8' },
      nowMs: t0,
      spawn: () => {
        throw new Error('spawn MUST NOT run under NODE_TEST_CONTEXT');
      },
    });
    assert.equal(testGuard.spawned, false);
    assert.equal(testGuard.reason, 'test_context');

    // (b) Spawns detached unref'd background updater when due in CLI harness
    const spawnedCalls = [];
    let unrefCalled = false;
    const mockSpawn = (cmd, args, opts) => {
      spawnedCalls.push({ cmd, args, opts });
      return {
        unref() {
          unrefCalled = true;
        },
      };
    };
    const first = maybeSpawnBackgroundUpdateCheck({
      env,
      nowMs: t0,
      allowInTest: true,
      spawn: mockSpawn,
    });
    assert.equal(first.spawned, true);
    assert.equal(first.harness, 'antigravity');
    assert.equal(unrefCalled, true);
    assert.equal(spawnedCalls.length, 1);
    assert.deepEqual(spawnedCalls[0].args.slice(-4), ['check', '--background', '--harness', 'antigravity']);
    assert.equal(spawnedCalls[0].opts.detached, true);
    assert.equal(spawnedCalls[0].opts.stdio, 'ignore');
    assert.equal(spawnedCalls[0].opts.shell, false);

    // (c) Fast-path < 24h after check returns without spawning
    writeAutoUpdateState(
      { enabled: true, intervalHours: 24, lastCheckedAt: new Date(t0).toISOString(), lastCheckStatus: 'up_to_date' },
      { env }
    );
    const samples = [];
    for (let i = 0; i < 20; i += 1) {
      const tIter = process.hrtime.bigint();
      const notDue = maybeSpawnBackgroundUpdateCheck({
        env,
        nowMs: t0 + 10 * 60 * 60 * 1000,
        allowInTest: true,
        spawn: mockSpawn,
      });
      samples.push(Number(process.hrtime.bigint() - tIter) / 1e6);
      assert.equal(notDue.spawned, false);
      assert.equal(notDue.reason, 'not_due');
    }
    samples.sort((a, b) => a - b);
    const medianMs = samples[Math.floor(samples.length / 2)];
    assert.ok(medianMs < 5, `fast-path check too slow: median ${medianMs.toFixed(2)}ms`);

    // (d) CLI status, config, and --background zero-stdout check
    const stRes = await runAutoUpdateCli(['status', '--json'], { env, rootDir: REPO_ROOT, nowMs: t0 });
    assert.equal(stRes.exitCode, 0);
    assert.ok(Buffer.byteLength(stRes.stdout, 'utf8') <= MAX_AUTO_UPDATE_CLI_BYTES);
    const stJson = JSON.parse(stRes.stdout);
    assert.equal(stJson.enabled, true);
    assert.equal(stJson.intervalHours, 24);
    assert.equal(stJson.isCliHarness, true);

    const cfgOff = await runAutoUpdateCli(['config', '--disable', '--json'], { env, rootDir: REPO_ROOT });
    assert.equal(JSON.parse(cfgOff.stdout).enabled, false);

    const cfg48 = await runAutoUpdateCli(['config', '--enable', '--interval-hours', '48', '--json'], {
      env,
      rootDir: REPO_ROOT,
    });
    assert.equal(JSON.parse(cfg48.stdout).intervalHours, 48);

    await assert.rejects(
      () => runAutoUpdateCli(['config', '--enable', '--disable'], { env, rootDir: REPO_ROOT }),
      /at most one/i
    );

    const bgCheck = await runAutoUpdateCli(['check', '--background', '--harness', 'antigravity'], {
      env,
      rootDir: REPO_ROOT,
      nowMs: t0 + 1000,
      fetchLatest: async () => {
        throw new Error('should be throttled');
      },
    });
    assert.equal(bgCheck.exitCode, 0);
    assert.equal(bgCheck.stdout, '');

    // Hostile harness IDs fail closed
    assert.equal(isRunningInCliHarness(env, '__proto__').isCliHarness, false);
    assert.equal(isRunningInCliHarness(env, 'toString').isCliHarness, false);
    assert.equal(isRunningInCliHarness(createCleanEnv(cfgDir, { CREW_HARNESS: 'not-a-harness' })).isCliHarness, false);

    // (e) End-to-end hooks/session-start.js emits exact 0 bytes in standby with auto-update trigger wired
    const hookEnv = createCleanEnv(cfgDir, {
      HOME: tmp,
      CLAUDECODE: '1',
      NECKBEARD_STATE_DIR: path.join(tmp, 'nb-state'),
      CREW_SESSION_STATE_DIR: path.join(tmp, 'crew-sessions'),
    });
    const hookRes = spawnSync(process.execPath, [path.join(REPO_ROOT, 'hooks', 'session-start.js')], {
      input: JSON.stringify({ session_id: 'auto-upd-standby', cwd: tmp, source: 'startup' }),
      encoding: 'utf8',
      env: hookEnv,
      timeout: 8000,
      shell: false,
    });
    assert.equal(hookRes.status, 0, hookRes.stderr);
    assert.equal(hookRes.stdout, '');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
