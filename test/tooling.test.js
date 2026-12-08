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
  FLASHMOB_OWNER,
  NECKBEARD_OWNER,
  normalizeToolingMode,
  getNeckbeardConfigPath,
  findCrewGraphBinary,
  readGraphOwner,
  findLocalCodeGraph,
  parseCodeGraph,
  readLocalCodeGraph,
  resolveGraphBuildPlan,
  runNeckbeardGraphBuild,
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

    for (const d of [fakeHome, xdgDir, crewDir, stateDir, binDir, nonExecBinDir, promptsDir, plainRepo, path.join(graphRepo, '.crew')]) {
      fs.mkdirSync(d, { recursive: true });
    }

    makeFakeExecutable(binDir, 'st');
    makeFakeExecutable(binDir, 'crew-graph');
    // Non-executable decoy file named `st` must not pass POSIX exec verification
    fs.writeFileSync(path.join(nonExecBinDir, 'st'), 'not executable\n', { mode: 0o644 });

    const stPrompt = path.join(promptsDir, 'sloptimize.md');
    const gnPrompt = path.join(promptsDir, 'graph-navigation.md');
    fs.writeFileSync(stPrompt, '# SlopTimize\n## 2. Everyday Usage\nst tee --key X\n');
    fs.writeFileSync(gnPrompt, '# Graph Nav\n## 2. Tool Routing\nst rustygraphify query --graph\n');
    fs.writeFileSync(
      path.join(graphRepo, '.crew', 'graph.json'),
      JSON.stringify({ schema: 'crew.code-graph.v1', owner: 'neckbeard', nodes: [], edges: [] }) + '\n'
    );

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

    // 3. Verified `st` + `crew-graph` on PATH, but plain repo (no graph.json) -> st active, graph-nav skipped cleanly
    const stOnlyState = resolveToolingRuntime(plainRepo, { ...baseEnv, PATH: binDir });
    assert.strictEqual(stOnlyState.sloptimize.active, true);
    assert.strictEqual(stOnlyState.sloptimize.promptPath, stPrompt);
    assert.strictEqual(stOnlyState.graphNavigation.active, false);
    assert.strictEqual(stOnlyState.graphNavigation.reason, 'repo_unconfigured');
    assert.strictEqual(stOnlyState.graphNavigation.promptPath, null);

    // 4. Verified `st` + `crew-graph` + local .crew/graph.json -> both active, lazy-load pointers only, zero raw host path leak, zero eager guide bloat
    const bothState = resolveToolingRuntime(graphRepo, { ...baseEnv, PATH: binDir });
    assert.strictEqual(bothState.sloptimize.active, true);
    assert.strictEqual(bothState.sloptimize.promptPath, stPrompt);
    assert.strictEqual(bothState.graphNavigation.active, true);
    assert.strictEqual(bothState.graphNavigation.localGraphPath, '.crew/graph.json');
    assert.strictEqual(bothState.graphNavigation.localGraphSource, 'crew-graph');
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

    for (const d of [fakeHome, xdgDir, crewDir, stateDir, binDir, path.join(graphRepo, '.crew')]) {
      fs.mkdirSync(d, { recursive: true });
    }
    makeFakeExecutable(binDir, 'st');
    makeFakeExecutable(binDir, 'crew-graph');
    fs.writeFileSync(
      path.join(graphRepo, '.crew', 'graph.json'),
      JSON.stringify({ schema: 'crew.code-graph.v1', owner: 'neckbeard', nodes: [], edges: [] }) + '\n'
    );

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
    assert.strictEqual(stDisabledState.graphNavigation.active, true, 'ST_DISABLED=1 must not disable graph-nav when crew-graph is present');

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

test('(f) Option A crew-graph discovery precedence, schema parsing, solo --owner neckbeard --respect-owner, CrewFlashMob deferral, and hostile symlink rejection', () => {
  const root = mkTempDir('nb-crew-graph-');
  try {
    const fakeHome = path.join(root, 'home');
    const crewDir = path.join(root, 'crew');
    const cargoBin = path.join(fakeHome, '.cargo', 'bin');
    const repo = path.join(root, 'repo');
    fs.mkdirSync(cargoBin, { recursive: true });
    fs.mkdirSync(crewDir, { recursive: true });
    fs.mkdirSync(path.join(repo, 'rustygraphify-out'), { recursive: true });

    const baseEnv = {
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      CREW_CONFIG_DIR: crewDir,
      PATH: '',
    };

    // 1. findCrewGraphBinary discovers ~/.cargo/bin/crew-graph even when PATH is empty
    const fakeCrewGraph = makeFakeExecutable(cargoBin, 'crew-graph');
    assert.strictEqual(findCrewGraphBinary(baseEnv, { allowLegacy: false }), fakeCrewGraph);

    // 2. Read-only legacy fallback order: rustygraphify-out/graph.json (when only legacy file exists)
    fs.writeFileSync(
      path.join(repo, 'rustygraphify-out', 'graph.json'),
      JSON.stringify({
        nodes: [
          { id: 'src/a.js', source_file: 'src/a.js' },
          { id: 'src/b.js', source_file: 'src/b.js' },
        ],
        links: [
          { source: 'src/a.js', target: 'src/b.js', relation: 'imports' },
          { source: 'src/a.js', target: 'src/a.js', relation: 'self' },
        ],
      }) + '\n'
    );
    const legacyRusty = readLocalCodeGraph(repo);
    assert.strictEqual(legacyRusty.relPath, 'rustygraphify-out/graph.json');
    assert.strictEqual(legacyRusty.sourceKind, 'rustygraphify');
    assert.strictEqual(legacyRusty.legacy, true);
    assert.strictEqual(legacyRusty.nodes.length, 2);
    assert.strictEqual(legacyRusty.edges.length, 1);
    assert.strictEqual(legacyRusty.edges[0].from, 'src/a.js');
    assert.strictEqual(legacyRusty.edges[0].to, 'src/b.js');

    // 3. .propellerhead-graph/graph.json takes precedence over rustygraphify-out/graph.json
    fs.mkdirSync(path.join(repo, '.propellerhead-graph'), { recursive: true });
    fs.writeFileSync(
      path.join(repo, '.propellerhead-graph', 'graph.json'),
      JSON.stringify({
        schema: 'propellerhead.code-graph.v1',
        nodes: [
          { id: 'lib/x.js', file: 'lib/x.js', language: 'javascript' },
          { id: 'lib/y.js', file: 'lib/y.js', language: 'javascript' },
        ],
        edges: [{ from: 'lib/x.js', to: 'lib/y.js', relation: 'imports', weight: 1 }],
      }) + '\n'
    );
    const legacyPropeller = readLocalCodeGraph(repo);
    assert.strictEqual(legacyPropeller.relPath, '.propellerhead-graph/graph.json');
    assert.strictEqual(legacyPropeller.sourceKind, 'propeller-graph');
    assert.strictEqual(legacyPropeller.schema, 'propellerhead.code-graph.v1');
    assert.strictEqual(legacyPropeller.legacy, true);
    assert.strictEqual(legacyPropeller.edges[0].from, 'lib/x.js');
    assert.strictEqual(legacyPropeller.edges[0].to, 'lib/y.js');

    // 4. Canonical .crew/graph.json (crew.code-graph.v1) takes highest precedence
    fs.mkdirSync(path.join(repo, '.crew'), { recursive: true });
    fs.writeFileSync(
      path.join(repo, '.crew', 'graph.json'),
      JSON.stringify({
        schema: 'crew.code-graph.v1',
        owner: 'neckbeard',
        nodes: [
          { id: 'hooks/tooling.js', file: 'hooks/tooling.js', language: 'javascript' },
          { id: 'lib/fs-safe.js', file: 'lib/fs-safe.js', language: 'javascript' },
        ],
        edges: [{ from: 'hooks/tooling.js', to: 'lib/fs-safe.js', relation: 'imports', weight: 1 }],
        summary: { nodeCount: 2, edgeCount: 1 },
      }) + '\n'
    );
    const canonical = readLocalCodeGraph(repo);
    assert.strictEqual(canonical.relPath, '.crew/graph.json');
    assert.strictEqual(canonical.sourceKind, 'crew-graph');
    assert.strictEqual(canonical.schema, 'crew.code-graph.v1');
    assert.strictEqual(canonical.owner, NECKBEARD_OWNER);
    assert.strictEqual(canonical.ownedByFlashmob, false);
    assert.strictEqual(canonical.legacy, false);
    assert.deepStrictEqual(canonical.summary, { nodeCount: 2, edgeCount: 1 });

    // 5. Solo persona mode: runNeckbeardGraphBuild passes --owner neckbeard --respect-owner with shell: false & scrubbed env
    const spawnCalls = [];
    const soloRes = runNeckbeardGraphBuild({
      cwd: repo,
      env: { ...baseEnv, NODE_OPTIONS: '--require=/tmp/evil.js', LD_PRELOAD: '/tmp/evil.so' },
      spawnFn: (bin, args, opts) => {
        spawnCalls.push({ bin, args, opts });
        return { status: 0, stdout: JSON.stringify({ ok: true, nodeCount: 2, edgeCount: 1 }) + '\n', stderr: '' };
      },
    });
    assert.strictEqual(soloRes.ok, true);
    assert.strictEqual(soloRes.deferred, false);
    assert.strictEqual(soloRes.owner, NECKBEARD_OWNER);
    assert.strictEqual(spawnCalls.length, 1);
    assert.strictEqual(spawnCalls[0].bin, fakeCrewGraph);
    assert.deepStrictEqual(spawnCalls[0].args, [
      'build', '--json', '--owner', 'neckbeard', '--respect-owner', '--root', repo,
    ]);
    assert.strictEqual(spawnCalls[0].opts.shell, false);
    assert.strictEqual(Object.prototype.hasOwnProperty.call(spawnCalls[0].opts.env, 'NODE_OPTIONS'), false);
    assert.strictEqual(Object.prototype.hasOwnProperty.call(spawnCalls[0].opts.env, 'LD_PRELOAD'), false);

    // 6. CrewFlashMob ownership via repo .crew/graph.json owner field yields without spawning
    fs.writeFileSync(
      path.join(repo, '.crew', 'graph.json'),
      JSON.stringify({
        schema: 'crew.code-graph.v1',
        owner: FLASHMOB_OWNER,
        nodes: [],
        edges: [],
      }) + '\n'
    );
    let spawnCalledRepoOwner = false;
    const repoYieldRes = runNeckbeardGraphBuild({
      cwd: repo,
      env: baseEnv,
      spawnFn: () => {
        spawnCalledRepoOwner = true;
        return { status: 0, stdout: '{}', stderr: '' };
      },
    });
    assert.strictEqual(spawnCalledRepoOwner, false);
    assert.strictEqual(repoYieldRes.ok, true);
    assert.strictEqual(repoYieldRes.deferred, true);
    assert.strictEqual(repoYieldRes.owner, FLASHMOB_OWNER);
    assert.strictEqual(repoYieldRes.delegateCommand, 'crew-flashmob graph refresh');

    // 7. CrewFlashMob ownership via $CREW_CONFIG_DIR/graph-owner.json yields writes & updates tooling context
    fs.writeFileSync(
      path.join(crewDir, 'graph-owner.json'),
      JSON.stringify({ schemaVersion: 1, owner: FLASHMOB_OWNER, version: '0.5.0' }) + '\n'
    );
    const ownerInfo = readGraphOwner({ env: baseEnv });
    assert.strictEqual(ownerInfo.exists, true);
    assert.strictEqual(ownerInfo.owner, FLASHMOB_OWNER);
    assert.strictEqual(ownerInfo.ownedByFlashmob, true);

    const buildPlan = resolveGraphBuildPlan(repo, baseEnv);
    assert.strictEqual(buildPlan.deferred, true);
    assert.strictEqual(buildPlan.owner, FLASHMOB_OWNER);
    assert.strictEqual(buildPlan.delegateCommand, 'crew-flashmob graph refresh');

    const runtimeFlashmob = resolveToolingRuntime(repo, baseEnv);
    assert.strictEqual(runtimeFlashmob.graphNavigation.active, true);
    assert.strictEqual(runtimeFlashmob.graphNavigation.ownedByFlashmob, true);
    assert.strictEqual(runtimeFlashmob.graphNavigation.graphOwner, FLASHMOB_OWNER);
    const formattedCtx = formatToolingContext(runtimeFlashmob);
    assert.ok(formattedCtx.includes('owner=crew-flashmob read-only'), formattedCtx);
    assert.ok(formattedCtx.includes('crew-flashmob graph refresh'), formattedCtx);

    // 8. Hostile symlink attacks on graph-owner.json and .crew/graph.json fail closed
    if (process.platform !== 'win32') {
      const symCrewDir = path.join(root, 'sym-crew');
      fs.mkdirSync(symCrewDir, { recursive: true });
      const outsideOwner = path.join(root, 'outside-owner.json');
      fs.writeFileSync(outsideOwner, JSON.stringify({ owner: 'evil' }) + '\n');
      fs.symlinkSync(outsideOwner, path.join(symCrewDir, 'graph-owner.json'));
      assert.throws(() => readGraphOwner({ env: { ...baseEnv, CREW_CONFIG_DIR: symCrewDir } }), /symlink/i);
      assert.throws(() => resolveGraphBuildPlan(repo, { ...baseEnv, CREW_CONFIG_DIR: symCrewDir }), /symlink/i);

      const symRepo = path.join(root, 'sym-repo');
      fs.mkdirSync(path.join(symRepo, '.crew'), { recursive: true });
      const outsideGraph = path.join(root, 'outside-graph.json');
      fs.writeFileSync(outsideGraph, '{"schema":"crew.code-graph.v1","nodes":[],"edges":[]}\n');
      fs.symlinkSync(outsideGraph, path.join(symRepo, '.crew', 'graph.json'));
      assert.strictEqual(findLocalCodeGraph(symRepo), null, 'findLocalCodeGraph must reject symlinked .crew/graph.json');
      assert.throws(() => parseCodeGraph(path.join(symRepo, '.crew', 'graph.json'), { repoRoot: symRepo }), /symlink/i);
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
