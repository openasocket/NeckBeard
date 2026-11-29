'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync, execFileSync } = require('child_process');

const ROOT = path.join(__dirname, '..');
const INSTALLER = path.join(ROOT, 'scripts', 'install-all.js');
const SESSION_START = path.join(ROOT, 'hooks', 'session-start.js');

const {
  parseCliArgs,
  syncAllHarnesses,
  formatSyncReport,
} = require('../scripts/install-all');
const {
  normalizeToolingMode,
  getNeckbeardConfigPath,
  resolveToolingInstallOptions,
  persistToolingConfig,
  resolveToolingRuntime,
  formatToolingContext,
} = require('../hooks/tooling');

function mkTempDir(prefix = 'nb-tooling-') {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

function makeFakeExecutable(dir, name) {
  const isWin = process.platform === 'win32';
  const filePath = path.join(dir, isWin ? `${name}.cmd` : name);
  fs.writeFileSync(filePath, isWin ? '@echo off\r\nexit /b 0\r\n' : '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  return filePath;
}

function runSessionStart(cwd, env) {
  const res = spawnSync(process.execPath, [SESSION_START], {
    input: JSON.stringify({ session_id: 'TOOLING-TEST', source: 'startup', cwd }),
    encoding: 'utf8',
    timeout: 8000,
    env: {
      PATH: '',
      CREW_SOLO_PERSONA: 'neckbeard',
      NECKBEARD_SURFACE: '0',
      ...env,
    },
  });
  assert.strictEqual(res.status, 0, res.stderr);
  const parsed = res.stdout ? JSON.parse(res.stdout) : null;
  return parsed && parsed.hookSpecificOutput ? parsed.hookSpecificOutput.additionalContext : '';
}

test('(a) CLI flag parsing supports tri-state SlopTimize & graph-nav flags and fails closed on invalid values', () => {
  assert.deepStrictEqual(
    {
      s: parseCliArgs([]).sloptimizeMode,
      g: parseCliArgs([]).graphNavigationMode,
    },
    { s: undefined, g: undefined }
  );

  const enabled = parseCliArgs(['--sloptimize', '--graph-nav']);
  assert.strictEqual(enabled.sloptimizeMode, 'enabled');
  assert.strictEqual(enabled.graphNavigationMode, 'enabled');

  const explicit = parseCliArgs(['--sloptimize=auto', '--graph-nav=disabled', '--dry-run', '--json', '--no-pull']);
  assert.strictEqual(explicit.sloptimizeMode, 'auto');
  assert.strictEqual(explicit.graphNavigationMode, 'disabled');
  assert.strictEqual(explicit.dryRun, true);
  assert.strictEqual(explicit.json, true);
  assert.strictEqual(explicit.autoPull, false);

  const negated = parseCliArgs(['--no-sloptimize', '--no-graph-nav']);
  assert.strictEqual(negated.sloptimizeMode, 'disabled');
  assert.strictEqual(negated.graphNavigationMode, 'disabled');

  assert.strictEqual(normalizeToolingMode('ENABLED'), 'enabled');
  assert.strictEqual(normalizeToolingMode('off'), 'disabled');
  assert.strictEqual(normalizeToolingMode(''), 'auto');

  // Hostile / invalid flag values fail closed
  for (const badArgs of [
    ['--sloptimize=invalid'],
    ['--sloptimize='],
    ['--sloptimize=enabled;rm -rf /'],
    ['--graph-nav=bogus'],
    ['--graph-nav='],
    ['--unknown-flag'],
  ]) {
    assert.throws(() => parseCliArgs(badArgs), /Invalid --(?:sloptimize|graph-nav)|Unknown installer option/);
  }

  // Real CLI invocation rejects invalid flag with exit code 1 and clean stderr (no stack trace)
  const cliBad = spawnSync(process.execPath, [INSTALLER, '--dry-run', '--sloptimize=bogus'], {
    encoding: 'utf8',
    timeout: 8000,
    env: { PATH: process.env.PATH || '' },
  });
  assert.strictEqual(cliBad.status, 1);
  assert.match(cliBad.stderr, /Invalid --sloptimize: expected auto, enabled, or disabled/);
  assert.ok(!cliBad.stderr.includes('    at '), 'CLI error must not leak stack traces');

  const cliBadGraph = spawnSync(process.execPath, [INSTALLER, '--dry-run', '--graph-nav=nope'], {
    encoding: 'utf8',
    timeout: 8000,
    env: { PATH: process.env.PATH || '' },
  });
  assert.strictEqual(cliBadGraph.status, 1);
  assert.match(cliBadGraph.stderr, /Invalid --graph-nav: expected auto, enabled, or disabled/);
});

test('(b) CREW_SLOPTIMIZE_MODE / CREW_GRAPH_NAVIGATION_MODE env inheritance from Crew & safe persistence', () => {
  const root = mkTempDir();
  try {
    const fakeHome = path.join(root, 'home');
    const xdgDir = path.join(root, 'xdg');
    const crewDir = path.join(root, 'crew');
    const promptsDir = path.join(root, 'prompts');
    fs.mkdirSync(fakeHome, { recursive: true });
    fs.mkdirSync(xdgDir, { recursive: true });
    fs.mkdirSync(crewDir, { recursive: true });
    fs.mkdirSync(promptsDir, { recursive: true });

    const stPrompt = path.join(promptsDir, 'sloptimize.md');
    const gnPrompt = path.join(promptsDir, 'graph-navigation.md');
    fs.writeFileSync(stPrompt, '# SlopTimize Guide\n');
    fs.writeFileSync(gnPrompt, '# Graph Nav Guide\n');

    // Pre-existing NeckBeard config key (defaultLevel) must be preserved
    const cfgPath = getNeckbeardConfigPath({ HOME: fakeHome, XDG_CONFIG_HOME: xdgDir });
    fs.mkdirSync(path.dirname(cfgPath), { recursive: true });
    fs.writeFileSync(cfgPath, JSON.stringify({ defaultLevel: 'paranoid' }, null, 2) + '\n');

    const crewEnv = {
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      XDG_CONFIG_HOME: xdgDir,
      CREW_CONFIG_DIR: crewDir,
      PATH: '',
      CREW_SLOPTIMIZE_MODE: 'enabled',
      CREW_GRAPH_NAVIGATION_MODE: 'disabled',
      CREW_SLOPTIMIZE_PROMPT: stPrompt,
      CREW_GRAPH_NAVIGATION_PROMPT: gnPrompt,
    };

    // Dry-run does not mutate config.json
    const dryReport = syncAllHarnesses({ dryRun: true, autoPull: false, skipDashboard: true, env: crewEnv });
    assert.strictEqual(dryReport.tooling.dryRun, true);
    assert.strictEqual(dryReport.tooling.persisted, false);
    assert.strictEqual(dryReport.tooling.tooling.sloptimize, 'enabled');
    assert.strictEqual(dryReport.tooling.tooling.graphNavigation, 'disabled');
    assert.strictEqual(JSON.parse(fs.readFileSync(cfgPath, 'utf8')).tooling, undefined);
    assert.match(formatSyncReport(dryReport), /Tooling Policy\s+: sloptimize=enabled, graph-nav=disabled/);

    // Live run inherits Crew env vars and persists cleanly, omitting disabled prompt path
    const liveReport = syncAllHarnesses({ dryRun: false, autoPull: false, skipDashboard: true, env: crewEnv });
    assert.strictEqual(liveReport.tooling.persisted, true);
    const saved = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
    assert.strictEqual(saved.defaultLevel, 'paranoid', 'must preserve existing config keys');
    assert.strictEqual(saved.tooling.sloptimize, 'enabled');
    assert.strictEqual(saved.tooling.graphNavigation, 'disabled');
    assert.strictEqual(saved.tooling.sloptimizePromptPath, stPrompt);
    assert.strictEqual(saved.tooling.graphNavigationPromptPath, undefined, 'disabled tool must not store prompt path');

    // Explicit CLI flag overrides inherited Crew env var (hermetic --dry-run CLI check + live persistence check)
    const cliRun = spawnSync(process.execPath, [INSTALLER, '--dry-run', '--no-pull', '--no-sloptimize', '--graph-nav=enabled', '--json'], {
      encoding: 'utf8',
      timeout: 8000,
      env: crewEnv,
    });
    assert.strictEqual(cliRun.status, 0, cliRun.stderr);
    const cliJson = JSON.parse(cliRun.stdout);
    assert.strictEqual(cliJson.tooling.dryRun, true);
    assert.strictEqual(cliJson.tooling.tooling.sloptimize, 'disabled');
    assert.strictEqual(cliJson.tooling.tooling.graphNavigation, 'enabled');

    const overrideReport = syncAllHarnesses({
      dryRun: false,
      autoPull: false,
      skipDashboard: true,
      sloptimizeMode: 'disabled',
      graphNavigationMode: 'enabled',
      env: crewEnv,
    });
    assert.strictEqual(overrideReport.tooling.persisted, true);
    const updated = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
    assert.strictEqual(updated.tooling.sloptimize, 'disabled');
    assert.strictEqual(updated.tooling.graphNavigation, 'enabled');
    assert.strictEqual(updated.tooling.sloptimizePromptPath, undefined);
    assert.strictEqual(updated.tooling.graphNavigationPromptPath, gnPrompt);

    // Invalid inherited env var fails closed during install
    assert.throws(
      () => resolveToolingInstallOptions({}, { ...crewEnv, CREW_SLOPTIMIZE_MODE: 'corrupted' }),
      /Invalid CREW_SLOPTIMIZE_MODE/
    );

    // Hostile symlink target at config.json is refused
    const symXdg = path.join(root, 'sym-xdg');
    const symNbDir = path.join(symXdg, 'neckbeard');
    const outsideFile = path.join(root, 'outside.json');
    fs.mkdirSync(symNbDir, { recursive: true });
    fs.writeFileSync(outsideFile, '{}');
    fs.symlinkSync(outsideFile, path.join(symNbDir, 'config.json'));
    assert.throws(
      () => persistToolingConfig({ sloptimize: 'auto', graphNavigation: 'auto' }, { HOME: fakeHome, XDG_CONFIG_HOME: symXdg }),
      /Refusing symlink target/
    );
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('(c) environment-validated lazy-load for both sloptimize and graph-navigation (verified vs absent/unconfigured)', () => {
  const root = mkTempDir();
  try {
    const fakeHome = path.join(root, 'home');
    const xdgDir = path.join(root, 'xdg');
    const crewDir = path.join(root, 'crew');
    const stateDir = path.join(root, 'state');
    const binDir = path.join(root, 'bin');
    const nonExecBinDir = path.join(root, 'nonexec-bin');
    const promptsDir = path.join(root, 'prompts');
    const plainRepo = path.join(root, 'plain-repo');
    const graphRepo = path.join(root, 'graph-repo');

    for (const d of [fakeHome, xdgDir, crewDir, stateDir, binDir, nonExecBinDir, promptsDir, plainRepo, path.join(graphRepo, 'rustygraphify-out')]) {
      fs.mkdirSync(d, { recursive: true });
    }

    makeFakeExecutable(binDir, 'st');
    makeFakeExecutable(binDir, 'rustygraphify');
    // Non-executable decoy file named `st` must not pass POSIX exec verification
    fs.writeFileSync(path.join(nonExecBinDir, 'st'), 'not executable\n', { mode: 0o644 });

    const stPrompt = path.join(promptsDir, 'sloptimize.md');
    const gnPrompt = path.join(promptsDir, 'graph-navigation.md');
    fs.writeFileSync(stPrompt, '# SlopTimize\n## 2. Everyday Usage\nst tee --key X\n');
    fs.writeFileSync(gnPrompt, '# Graph Nav\n## 2. Tool Routing\nst rustygraphify query --graph\n');
    fs.writeFileSync(path.join(graphRepo, 'rustygraphify-out', 'graph.json'), '{"nodes":[]}\n');

    // Crew registry provides validated prompt paths without hardcoded repo paths
    fs.writeFileSync(
      path.join(crewDir, 'registry.json'),
      JSON.stringify({
        executiveModel: {
          sloptimizePromptPath: stPrompt,
          graphNavigationPromptPath: gnPrompt,
          toolingIntegration: { sloptimize: 'auto', graphNavigation: 'auto' },
        },
      })
    );

    const baseEnv = {
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      XDG_CONFIG_HOME: xdgDir,
      CREW_CONFIG_DIR: crewDir,
      NECKBEARD_STATE_DIR: stateDir,
    };

    // 1. Empty PATH + unconfigured repo -> both inactive, 0 extra tooling context
    const absentState = resolveToolingRuntime(plainRepo, { ...baseEnv, PATH: '' });
    assert.strictEqual(absentState.sloptimize.active, false);
    assert.strictEqual(absentState.sloptimize.reason, 'st_absent');
    assert.strictEqual(absentState.sloptimize.promptPath, null);
    assert.strictEqual(absentState.graphNavigation.active, false);
    assert.strictEqual(absentState.graphNavigation.reason, 'tools_absent');
    assert.strictEqual(formatToolingContext(absentState), '');

    // 2. Non-executable `st` on POSIX is treated as absent
    if (process.platform !== 'win32') {
      const nonExecState = resolveToolingRuntime(plainRepo, { ...baseEnv, PATH: nonExecBinDir });
      assert.strictEqual(nonExecState.sloptimize.active, false);
      assert.strictEqual(nonExecState.sloptimize.reason, 'st_absent');
    }

    // 3. Verified `st` + `rustygraphify` on PATH, but plain repo (no graph.json) -> st active, graph-nav skipped cleanly
    const stOnlyState = resolveToolingRuntime(plainRepo, { ...baseEnv, PATH: binDir });
    assert.strictEqual(stOnlyState.sloptimize.active, true);
    assert.strictEqual(stOnlyState.sloptimize.promptPath, stPrompt);
    assert.strictEqual(stOnlyState.graphNavigation.active, false);
    assert.strictEqual(stOnlyState.graphNavigation.reason, 'repo_unconfigured');
    assert.strictEqual(stOnlyState.graphNavigation.promptPath, null);

    // 4. Verified `st` + `rustygraphify` + local graph.json -> both active, lazy-load pointers only, zero raw host path leak, zero eager guide bloat
    const bothState = resolveToolingRuntime(graphRepo, { ...baseEnv, PATH: binDir });
    assert.strictEqual(bothState.sloptimize.active, true);
    assert.strictEqual(bothState.sloptimize.promptPath, stPrompt);
    assert.strictEqual(bothState.graphNavigation.active, true);
    assert.strictEqual(bothState.graphNavigation.promptPath, gnPrompt);

    const sessionCtx = runSessionStart(graphRepo, { ...baseEnv, PATH: binDir });
    assert.ok(sessionCtx.includes('st=active'), 'SessionStart must report st=active when verified');
    assert.ok(sessionCtx.includes('graph-nav=active'), 'SessionStart must report graph-nav=active when verified');
    assert.ok(sessionCtx.includes('$CREW_SLOPTIMIZE_PROMPT'), 'SessionStart must reference $CREW_SLOPTIMIZE_PROMPT lazily');
    assert.ok(sessionCtx.includes('$CREW_GRAPH_NAVIGATION_PROMPT'), 'SessionStart must reference $CREW_GRAPH_NAVIGATION_PROMPT lazily');
    assert.ok(!sessionCtx.includes(stPrompt), 'SessionStart must not leak raw local host path in additionalContext');
    assert.ok(!sessionCtx.includes(gnPrompt), 'SessionStart must not leak raw local host path in additionalContext');
    assert.ok(!sessionCtx.includes('st tee --key'), 'SessionStart must not eagerly inline sloptimize.md body');
    assert.ok(!sessionCtx.includes('st rustygraphify query --graph'), 'SessionStart must not eagerly inline graph-navigation.md body');

    // 5. Symlinked or non-.md prompt paths in env fail closed (rejected)
    const symPrompt = path.join(promptsDir, 'symlink-prompt.md');
    fs.symlinkSync(stPrompt, symPrompt);
    const badExtPrompt = path.join(promptsDir, 'not-md.txt');
    fs.writeFileSync(badExtPrompt, 'nope');
    const hostilePromptState = resolveToolingRuntime(plainRepo, {
      ...baseEnv,
      CREW_CONFIG_DIR: path.join(root, 'empty-crew'),
      PATH: binDir,
      CREW_SLOPTIMIZE_PROMPT: symPrompt,
      CREW_GRAPH_NAVIGATION_PROMPT: badExtPrompt,
    });
    assert.strictEqual(hostilePromptState.sloptimize.promptPath, null);
    assert.strictEqual(hostilePromptState.graphNavigation.promptPath, null);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('(d) clean opt-out via disabled mode, persisted --no-sloptimize/--no-graph-nav, and ST_DISABLED=1', () => {
  const root = mkTempDir();
  try {
    const fakeHome = path.join(root, 'home');
    const xdgDir = path.join(root, 'xdg');
    const crewDir = path.join(root, 'crew');
    const stateDir = path.join(root, 'state');
    const binDir = path.join(root, 'bin');
    const graphRepo = path.join(root, 'graph-repo');

    for (const d of [fakeHome, xdgDir, crewDir, stateDir, binDir, path.join(graphRepo, 'rustygraphify-out')]) {
      fs.mkdirSync(d, { recursive: true });
    }
    makeFakeExecutable(binDir, 'st');
    makeFakeExecutable(binDir, 'rustygraphify');
    fs.writeFileSync(path.join(graphRepo, 'rustygraphify-out', 'graph.json'), '{"nodes":[]}\n');

    const baseEnv = {
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      XDG_CONFIG_HOME: xdgDir,
      CREW_CONFIG_DIR: crewDir,
      NECKBEARD_STATE_DIR: stateDir,
      PATH: binDir,
    };

    // 1. Persisted opt-out from installer (`--no-sloptimize` + `--no-graph-nav`) disables both even when tools & graph exist
    persistToolingConfig({ sloptimize: 'disabled', graphNavigation: 'disabled' }, baseEnv);
    const persistedOff = resolveToolingRuntime(graphRepo, baseEnv);
    assert.strictEqual(persistedOff.sloptimize.active, false);
    assert.strictEqual(persistedOff.sloptimize.disabled, true);
    assert.strictEqual(persistedOff.sloptimize.reason, 'disabled');
    assert.strictEqual(persistedOff.graphNavigation.active, false);
    assert.strictEqual(persistedOff.graphNavigation.disabled, true);
    assert.strictEqual(persistedOff.graphNavigation.reason, 'disabled');

    const ctxPersistedOff = runSessionStart(graphRepo, baseEnv);
    assert.ok(ctxPersistedOff.includes('st=disabled (ordinary cmds; zero st prefix)'));
    assert.ok(ctxPersistedOff.includes('graph-nav=disabled (ordinary search/reads)'));
    assert.ok(!ctxPersistedOff.includes('st=active'));
    assert.ok(!ctxPersistedOff.includes('graph-nav=active'));

    // 2. ST_DISABLED=1 forces clean SlopTimize opt-out even when CREW_SLOPTIMIZE_MODE=enabled and st is on PATH
    const stDisabledEnv = {
      ...baseEnv,
      CREW_SLOPTIMIZE_MODE: 'enabled',
      CREW_GRAPH_NAVIGATION_MODE: 'enabled',
      ST_DISABLED: '1',
    };
    const stDisabledState = resolveToolingRuntime(graphRepo, stDisabledEnv);
    assert.strictEqual(stDisabledState.sloptimize.active, false);
    assert.strictEqual(stDisabledState.sloptimize.disabled, true);
    assert.strictEqual(stDisabledState.sloptimize.reason, 'st_disabled_env');
    assert.strictEqual(stDisabledState.sloptimize.promptPath, null);
    assert.strictEqual(stDisabledState.graphNavigation.active, true, 'ST_DISABLED=1 must not disable graph-nav when rustygraphify is present');

    const ctxStDisabled = runSessionStart(graphRepo, stDisabledEnv);
    assert.ok(ctxStDisabled.includes('st=disabled (ordinary cmds; zero st prefix)'));
    assert.ok(!ctxStDisabled.includes('st=active'));

    // 3. Invalid runtime CREW_SLOPTIMIZE_MODE fails closed to disabled
    const invalidRuntime = resolveToolingRuntime(graphRepo, { ...baseEnv, CREW_SLOPTIMIZE_MODE: 'garbage' });
    assert.strictEqual(invalidRuntime.sloptimize.mode, 'disabled');
    assert.strictEqual(invalidRuntime.sloptimize.active, false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('(e) zero hardcoded local user paths across tooling files and all tracked non-test repo files', () => {
  const localPathRe = /\/(?:Users|home)\/[A-Za-z0-9._-]+\/|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+\\/i;
  const targets = new Set([
    'hooks/tooling.js',
    'hooks/session-start.js',
    'hooks/subagent-start.js',
    'scripts/install-all.js',
    'AGENTS.md',
    'skills/neckbeard/SKILL.md',
    'INSTALL.md',
  ]);
  const tracked = execFileSync('git', ['ls-files'], { cwd: ROOT, encoding: 'utf8' })
    .split('\n')
    .map((s) => s.trim())
    .filter((f) => f && !f.startsWith('test/') && !/\.(png|jpg|jpeg|gif|svg|ico|webp|pdf)$/i.test(f));
  for (const rel of tracked) targets.add(rel);

  for (const rel of targets) {
    const abs = path.join(ROOT, rel);
    if (!fs.existsSync(abs)) continue;
    const text = fs.readFileSync(abs, 'utf8');
    assert.ok(!localPathRe.test(text), `${rel} must not contain hardcoded local user paths`);
    assert.ok(!text.includes('dev-' + 'shit'), `${rel} must not contain local workspace paths`);
  }
});
