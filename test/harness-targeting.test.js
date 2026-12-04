'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.join(__dirname, '..');
const INSTALLER = path.join(ROOT, 'scripts', 'install-all.js');
const CANONICAL_HARNESSES = [
  'claude',
  'codex',
  'copilot',
  'cursor',
  'grok',
  'antigravity',
  'gemini',
  'pi',
  'opencode',
];

const {
  SUPPORTED_HARNESSES,
  HARNESS_LABELS,
  parseCliArgs,
  syncAllHarnesses,
  formatSyncReport,
} = require('../scripts/install-all');

function mkTempDir(prefix = 'nb-harness-target-') {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

test('crew-persona.json declares installerTargets with all 9 canonical harnesses matching SUPPORTED_HARNESSES', () => {
  const persona = JSON.parse(fs.readFileSync(path.join(ROOT, 'crew-persona.json'), 'utf8'));
  assert.deepStrictEqual(persona.installerTargets, {
    schemaVersion: 1,
    flag: '--harness',
    format: 'csv',
    harnesses: CANONICAL_HARNESSES,
  });

  // Exact set parity between crew-persona.json installerTargets.harnesses and SUPPORTED_HARNESSES
  assert.strictEqual(persona.installerTargets.harnesses.length, 9);
  assert.strictEqual(SUPPORTED_HARNESSES.length, 9);
  assert.deepStrictEqual(
    [...persona.installerTargets.harnesses].sort(),
    [...SUPPORTED_HARNESSES].sort(),
    'crew-persona.json installerTargets.harnesses must match SUPPORTED_HARNESSES'
  );

  // All 9 harnesses have explicit display labels (never undefined)
  for (const id of CANONICAL_HARNESSES) {
    assert.ok(SUPPORTED_HARNESSES.includes(id), `SUPPORTED_HARNESSES missing ${id}`);
    assert.strictEqual(typeof HARNESS_LABELS[id], 'string', `HARNESS_LABELS missing ${id}`);
    assert.ok(HARNESS_LABELS[id].trim().length > 0, `HARNESS_LABELS[${id}] must be non-empty`);
    assert.ok(!HARNESS_LABELS[id].includes('undefined'), `HARNESS_LABELS[${id}] must not contain undefined`);
  }
});

test('parseCliArgs and CLI fail closed on invalid/empty --harness and accept repeatable/CSV --harness & --harnesses', () => {
  assert.strictEqual(parseCliArgs([]).harnesses, null);
  assert.deepStrictEqual(parseCliArgs(['--harness', 'claude']).harnesses, ['claude']);
  assert.deepStrictEqual(parseCliArgs(['--harness=claude,codex']).harnesses, ['claude', 'codex']);
  assert.deepStrictEqual(parseCliArgs(['--harnesses', 'copilot,grok']).harnesses, ['copilot', 'grok']);
  assert.deepStrictEqual(parseCliArgs(['--harnesses=antigravity,gemini,pi,opencode,cursor']).harnesses, [
    'antigravity',
    'gemini',
    'pi',
    'opencode',
    'cursor',
  ]);
  assert.deepStrictEqual(
    parseCliArgs(['--harness', 'claude', '--harnesses=codex,claude', '--harness', 'CURSOR']).harnesses,
    ['claude', 'codex', 'cursor']
  );

  for (const badArgs of [
    ['--harness', 'bogus'],
    ['--harness=bogus'],
    ['--harnesses', 'bogus'],
    ['--harnesses=claude,bogus'],
    ['--harness'],
    ['--harnesses'],
    ['--harness='],
    ['--harnesses='],
    ['--harness', ''],
    ['--harness', '   '],
    ['--harness', 'claude,'],
    ['--harness', ',claude'],
    ['--harness', 'claude,,codex'],
    ['--harness', '--dry-run'],
  ]) {
    assert.throws(() => parseCliArgs(badArgs), /Invalid --harness/, `expected throw for ${JSON.stringify(badArgs)}`);
  }

  assert.throws(() => syncAllHarnesses({ harnesses: ['bogus'], dryRun: true, autoPull: false }), /Invalid --harness/);
  assert.throws(() => syncAllHarnesses({ harnesses: [], dryRun: true, autoPull: false }), /Invalid harnesses selection/);

  const helpRes = spawnSync(process.execPath, [INSTALLER, '--help'], {
    encoding: 'utf8',
    timeout: 8000,
    env: { PATH: process.env.PATH || '' },
  });
  assert.strictEqual(helpRes.status, 0, helpRes.stderr);
  assert.ok(helpRes.stdout.includes('--harness <id[,id...]>'), '--help must document --harness <id[,id...]>');

  const bogusRes = spawnSync(process.execPath, [INSTALLER, '--harness', 'bogus', '--no-pull'], {
    encoding: 'utf8',
    timeout: 8000,
    env: { PATH: process.env.PATH || '' },
  });
  assert.strictEqual(bogusRes.status, 1, 'invalid --harness bogus must exit 1');
  assert.match(bogusRes.stderr, /Invalid --harness "bogus"/);

  const emptyRes = spawnSync(process.execPath, [INSTALLER, '--harness=', '--no-pull'], {
    encoding: 'utf8',
    timeout: 8000,
    env: { PATH: process.env.PATH || '' },
  });
  assert.strictEqual(emptyRes.status, 1, 'empty --harness= must exit 1');
  assert.match(emptyRes.stderr, /Invalid --harness/);
});

test('scripts/install-all.js --harness claude targets ONLY claude, leaves unselected harnesses untouched, and strips installerTargets from drop-in registry JSON', () => {
  const root = mkTempDir();
  try {
    const fakeHome = path.join(root, 'home');
    const crewDir = path.join(root, 'crew-config');
    const xdgDir = path.join(root, 'xdg');
    fs.mkdirSync(fakeHome, { recursive: true });
    fs.mkdirSync(crewDir, { recursive: true });
    fs.mkdirSync(xdgDir, { recursive: true });

    // Seed Claude (selected)
    const claudeDir = path.join(fakeHome, '.claude');
    fs.mkdirSync(path.join(claudeDir, 'plugins'), { recursive: true });
    fs.writeFileSync(path.join(claudeDir, 'settings.json'), JSON.stringify({ enabledPlugins: {} }, null, 2) + '\n');

    // Seed ALL other harnesses on disk (unselected) with sentinel files that must NOT be mutated
    const codexDir = path.join(fakeHome, '.codex');
    const codexOriginal = '[plugins."ponytail@ponytail"]\nenabled = true\n';
    fs.mkdirSync(codexDir, { recursive: true });
    fs.writeFileSync(path.join(codexDir, 'config.toml'), codexOriginal);

    const grokDir = path.join(fakeHome, '.grok');
    const grokOriginal = '[plugins]\nenabled = ["propellerhead"]\n';
    fs.mkdirSync(path.join(grokDir, 'installed-plugins'), { recursive: true });
    fs.writeFileSync(path.join(grokDir, 'config.toml'), grokOriginal);

    const geminiDir = path.join(fakeHome, '.gemini');
    const geminiMdOriginal = '# User Gemini Rules\n';
    fs.mkdirSync(path.join(geminiDir, 'config', 'plugins'), { recursive: true });
    fs.mkdirSync(path.join(geminiDir, 'extensions'), { recursive: true });
    fs.writeFileSync(path.join(geminiDir, 'GEMINI.md'), geminiMdOriginal);

    const piDir = path.join(fakeHome, '.pi', 'agent', 'extensions');
    fs.mkdirSync(piDir, { recursive: true });

    const opencodeDir = path.join(fakeHome, '.config', 'opencode');
    fs.mkdirSync(opencodeDir, { recursive: true });

    const cursorDir = path.join(fakeHome, '.cursor');
    const cursorHooksOriginal = JSON.stringify({ version: 1, hooks: { sessionStart: [] } }) + '\n';
    fs.mkdirSync(cursorDir, { recursive: true });
    fs.writeFileSync(path.join(cursorDir, 'hooks.json'), cursorHooksOriginal);

    const fakeBin = path.join(root, 'fake-bin');
    fs.mkdirSync(fakeBin, { recursive: true });
    const claudeStub = path.join(fakeBin, process.platform === 'win32' ? 'claude.cmd' : 'claude');
    if (process.platform === 'win32') {
      fs.writeFileSync(claudeStub, '@echo off\r\nexit /b 0\r\n');
    } else {
      fs.writeFileSync(claudeStub, '#!/bin/sh\nexit 0\n');
      fs.chmodSync(claudeStub, 0o755);
    }

    const isolatedEnv = {
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      CLAUDE_CONFIG_DIR: claudeDir,
      CODEX_HOME: codexDir,
      CURSOR_CONFIG_DIR: cursorDir,
      XDG_CONFIG_HOME: xdgDir,
      CREW_CONFIG_DIR: crewDir,
      PATH: fakeBin,
      ...(process.platform === 'win32' && process.env.ComSpec ? { ComSpec: process.env.ComSpec } : {}),
      ...(process.platform === 'win32' && process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}),
    };

    // Exercise the CLI entrypoint with --harness claude --dry-run --no-pull --json (fast, no sibling-repo dashboard scan)
    const cliDryRes = spawnSync(
      process.execPath,
      [INSTALLER, '--harness', 'claude', '--dry-run', '--no-pull', '--json'],
      {
        cwd: ROOT,
        env: isolatedEnv,
        encoding: 'utf8',
        timeout: 10000,
      }
    );
    assert.strictEqual(cliDryRes.status, 0, `installer CLI dry-run failed: ${cliDryRes.stderr}`);
    const cliDryReport = JSON.parse(cliDryRes.stdout);
    assert.deepStrictEqual(cliDryReport.selectedHarnesses, ['claude']);
    assert.strictEqual(cliDryReport.results.length, 1);
    assert.strictEqual(cliDryReport.results[0].id, 'claude');
    assert.strictEqual(cliDryReport.results[0].binary, claudeStub);

    // Run live sync with skipDashboard: true (avoids scanning sibling repos outside tmp) and stubbed claude binary
    const report = syncAllHarnesses({
      harnesses: ['claude'],
      dryRun: false,
      autoPull: false,
      skipDashboard: true,
      env: isolatedEnv,
    });

    // Only Claude was targeted and reported (using the fakeBin stub, never host claude)
    assert.deepStrictEqual(report.selectedHarnesses, ['claude']);
    assert.strictEqual(report.results.length, 1);
    assert.strictEqual(report.results[0].id, 'claude');
    assert.strictEqual(report.results[0].harness, 'Claude Code');
    assert.strictEqual(report.results[0].detected, true);
    assert.strictEqual(report.results[0].binary, claudeStub);

    // Claude WAS synced
    const claudeSettings = JSON.parse(fs.readFileSync(path.join(claudeDir, 'settings.json'), 'utf8'));
    assert.strictEqual(claudeSettings.enabledPlugins['neckbeard@neckbeard'], true);
    assert.strictEqual(
      fs.existsSync(path.join(claudeDir, 'plugins', 'marketplaces', 'neckbeard', 'crew-persona.json')),
      true
    );

    // Unselected harnesses were NOT touched at all
    assert.strictEqual(fs.readFileSync(path.join(codexDir, 'config.toml'), 'utf8'), codexOriginal);
    assert.strictEqual(fs.existsSync(path.join(codexDir, 'plugins')), false);

    assert.strictEqual(fs.readFileSync(path.join(grokDir, 'config.toml'), 'utf8'), grokOriginal);
    assert.strictEqual(fs.existsSync(path.join(grokDir, 'installed-plugins', 'neckbeard-local')), false);
    assert.strictEqual(fs.existsSync(path.join(grokDir, 'installed-plugins', 'registry.json')), false);

    assert.strictEqual(fs.readFileSync(path.join(geminiDir, 'GEMINI.md'), 'utf8'), geminiMdOriginal);
    assert.strictEqual(fs.existsSync(path.join(geminiDir, 'config', 'plugins', 'neckbeard')), false);
    assert.strictEqual(fs.existsSync(path.join(geminiDir, 'extensions', 'neckbeard')), false);

    assert.strictEqual(fs.existsSync(path.join(opencodeDir, 'plugins', 'neckbeard.mjs')), false);

    assert.strictEqual(fs.readFileSync(path.join(cursorDir, 'hooks.json'), 'utf8'), cursorHooksOriginal);
    assert.strictEqual(fs.existsSync(path.join(cursorDir, 'plugins')), false);
    assert.strictEqual(fs.existsSync(path.join(cursorDir, 'rules')), false);

    // Drop-in descriptor strips installerTargets for Rust #[serde(deny_unknown_fields)] compatibility
    const dropInPath = path.join(crewDir, 'registry', 'personas', 'neckbeard.json');
    assert.strictEqual(fs.existsSync(dropInPath), true);
    const dropIn = JSON.parse(fs.readFileSync(dropInPath, 'utf8'));
    assert.strictEqual(dropIn.id, 'neckbeard');
    assert.strictEqual('installerTargets' in dropIn, false, 'installerTargets must be stripped from drop-in descriptor');

    // Repo crew-persona.json still retains installerTargets
    const repoManifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'crew-persona.json'), 'utf8'));
    assert.ok(repoManifest.installerTargets && Array.isArray(repoManifest.installerTargets.harnesses));

    // Verify Cursor display label renders cleanly when targeted (never "undefined (cursor)")
    const cursorDry = syncAllHarnesses({
      harnesses: ['cursor'],
      dryRun: true,
      autoPull: false,
      skipDashboard: true,
      env: isolatedEnv,
    });
    assert.strictEqual(cursorDry.results.length, 1);
    assert.strictEqual(cursorDry.results[0].id, 'cursor');
    assert.strictEqual(cursorDry.results[0].harness, 'Cursor');
    const formatted = formatSyncReport(cursorDry);
    assert.ok(formatted.includes('Cursor'), 'formatted report must include Cursor display label');
    assert.ok(!formatted.includes('undefined'), 'formatted report must never contain undefined');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
