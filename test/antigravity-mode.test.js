'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.join(__dirname, '..');
const INSTALLER = path.join(ROOT, 'scripts', 'install-all.js');

const {
  parseCliArgs,
  syncAllHarnesses,
  formatSyncReport,
  normalizeAntigravityMode,
  resolveAntigravityMode,
  applyAntigravityPluginMode,
  syncAntigravityGlobalRule,
} = require('../scripts/install-all');
const {
  RULE_START,
  RULE_END,
} = require('../scripts/antigravity-mode');

function mkTempDir(prefix = 'nb-agy-mode-') {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

test('CLI flag parsing & normalization for --antigravity-mode, --antigravity-skills, and --antigravity-agents', () => {
  assert.strictEqual(parseCliArgs([]).antigravityMode, undefined);
  assert.strictEqual(parseCliArgs(['--antigravity-skills']).antigravityMode, 'skills');
  assert.strictEqual(parseCliArgs(['--antigravity-agents']).antigravityMode, 'agents');
  assert.strictEqual(parseCliArgs(['--antigravity-mode=skills']).antigravityMode, 'skills');
  assert.strictEqual(parseCliArgs(['--antigravity-mode=agents']).antigravityMode, 'agents');
  assert.strictEqual(parseCliArgs(['--antigravity-mode=1x']).antigravityMode, 'skills');
  assert.strictEqual(parseCliArgs(['--antigravity-mode=4x']).antigravityMode, 'agents');

  assert.strictEqual(normalizeAntigravityMode(undefined), 'skills');
  assert.strictEqual(normalizeAntigravityMode(''), 'skills');
  for (const s of ['skills', 'skill', '1x', 'off', 'disabled', 'false', '0', ' SKILLS ']) {
    assert.strictEqual(normalizeAntigravityMode(s), 'skills');
  }
  for (const a of ['agents', 'agent', 'custom', '4x', 'on', 'enabled', 'true', '1', ' AGENTS ']) {
    assert.strictEqual(normalizeAntigravityMode(a), 'agents');
  }

  for (const bad of [
    ['--antigravity-mode='],
    ['--antigravity-mode=invalid'],
    ['--antigravity-mode=2x'],
  ]) {
    assert.throws(() => parseCliArgs(bad), /Invalid --antigravity-mode: expected skills or agents/);
  }
  assert.throws(
    () => normalizeAntigravityMode('', '--antigravity-mode', { requireValue: true }),
    /Invalid --antigravity-mode: expected skills or agents/
  );

  const helpRes = spawnSync(process.execPath, [INSTALLER, '--help'], {
    encoding: 'utf8',
    timeout: 8000,
    env: { PATH: process.env.PATH || '' },
  });
  assert.strictEqual(helpRes.status, 0, helpRes.stderr);
  assert.ok(helpRes.stdout.includes('--antigravity-mode=<skills|agents>'));
  assert.ok(helpRes.stdout.includes('--antigravity-skills'));
  assert.ok(helpRes.stdout.includes('--antigravity-agents'));

  const badCli = spawnSync(process.execPath, [INSTALLER, '--dry-run', '--antigravity-mode=bogus'], {
    encoding: 'utf8',
    timeout: 8000,
    env: { PATH: process.env.PATH || '' },
  });
  assert.strictEqual(badCli.status, 1);
  assert.match(badCli.stderr, /Invalid --antigravity-mode: expected skills or agents/);
});

test('resolveAntigravityMode defaults to skills, honors CREW_ANTIGRAVITY_MODE, and lets CLI override env', () => {
  assert.strictEqual(resolveAntigravityMode({}, {}), 'skills');
  assert.strictEqual(resolveAntigravityMode({}, { CREW_ANTIGRAVITY_MODE: '' }), 'skills');
  assert.strictEqual(resolveAntigravityMode({}, { CREW_ANTIGRAVITY_MODE: 'agents' }), 'agents');
  assert.strictEqual(resolveAntigravityMode({}, { CREW_ANTIGRAVITY_MODE: '4x' }), 'agents');
  assert.strictEqual(resolveAntigravityMode({ antigravityMode: 'skills' }, { CREW_ANTIGRAVITY_MODE: 'agents' }), 'skills');
  assert.strictEqual(resolveAntigravityMode({ antigravityMode: '4x' }, { CREW_ANTIGRAVITY_MODE: '1x' }), 'agents');

  assert.throws(
    () => resolveAntigravityMode({}, { CREW_ANTIGRAVITY_MODE: 'invalid' }),
    /Invalid CREW_ANTIGRAVITY_MODE: expected skills or agents/
  );
});

test('standalone syncAllHarnesses round-trip (skills -> agents) with temp HOME', () => {
  const root = mkTempDir();
  try {
    // 1) When Antigravity is NOT installed, GEMINI.md must not be created or modified
    const noAgyHome = path.join(root, 'no-agy-home');
    const noAgyCrew = path.join(root, 'no-agy-crew');
    fs.mkdirSync(noAgyHome, { recursive: true });
    fs.mkdirSync(noAgyCrew, { recursive: true });
    const noAgyReport = syncAllHarnesses({
      dryRun: false,
      autoPull: false,
      skipDashboard: true,
      env: {
        HOME: noAgyHome,
        USERPROFILE: noAgyHome,
        XDG_CONFIG_HOME: path.join(noAgyHome, '.config'),
        CREW_CONFIG_DIR: noAgyCrew,
        PATH: '',
      },
    });
    assert.strictEqual(noAgyReport.antigravityMode, 'skills');
    assert.strictEqual(fs.existsSync(path.join(noAgyHome, '.gemini', 'GEMINI.md')), false);

    // 2) When Antigravity plugin dir exists, dry-run is side-effect-free and real sync round-trips cleanly
    const fakeHome = path.join(root, 'home');
    const xdgDir = path.join(root, 'xdg');
    const crewDir = path.join(root, 'crew');
    const agyPluginsRoot = path.join(fakeHome, '.gemini', 'config', 'plugins');
    const agyPluginDir = path.join(agyPluginsRoot, 'neckbeard');
    const geminiMdPath = path.join(fakeHome, '.gemini', 'GEMINI.md');
    fs.mkdirSync(agyPluginsRoot, { recursive: true });
    fs.mkdirSync(xdgDir, { recursive: true });
    fs.mkdirSync(crewDir, { recursive: true });

    const originalGeminiMd = '# My Existing Gemini Rules\n\nKeep this section intact.\n';
    fs.writeFileSync(geminiMdPath, originalGeminiMd, 'utf8');

    const baseEnv = {
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      XDG_CONFIG_HOME: xdgDir,
      CREW_CONFIG_DIR: crewDir,
      PATH: '',
    };

    const dryReport = syncAllHarnesses({
      dryRun: true,
      autoPull: false,
      skipDashboard: true,
      env: baseEnv,
    });
    assert.strictEqual(dryReport.antigravityMode, 'skills');
    const dryAgy = dryReport.results.find((r) => r.harness === 'Antigravity CLI');
    assert.ok(dryAgy && dryAgy.detected);
    assert.match(dryAgy.action, /mode=skills/);
    assert.match(formatSyncReport(dryReport), /Antigravity Mode\s+: skills/);
    assert.strictEqual(fs.existsSync(agyPluginDir), false);
    assert.strictEqual(fs.readFileSync(geminiMdPath, 'utf8'), originalGeminiMd);

    // Real sync in default 'skills' mode
    const skillsReport = syncAllHarnesses({
      dryRun: false,
      autoPull: false,
      skipDashboard: true,
      env: baseEnv,
    });
    assert.strictEqual(skillsReport.antigravityMode, 'skills');
    assert.strictEqual(fs.existsSync(path.join(agyPluginDir, 'agents')), false);
    assert.strictEqual(fs.existsSync(path.join(agyPluginDir, 'agents.disabled', 'neckbeard.md')), true);
    assert.strictEqual(fs.existsSync(path.join(agyPluginDir, 'agents.disabled', 'neckbeard-reviewer.md')), true);
    assert.strictEqual(fs.existsSync(path.join(agyPluginDir, 'skills', 'neckbeard', 'SKILL.md')), true);
    const agyRootManifestSkills = JSON.parse(fs.readFileSync(path.join(agyPluginDir, 'plugin.json'), 'utf8'));
    const agyCursorManifestSkills = JSON.parse(fs.readFileSync(path.join(agyPluginDir, '.cursor-plugin', 'plugin.json'), 'utf8'));
    assert.strictEqual(Object.prototype.hasOwnProperty.call(agyRootManifestSkills, 'agents'), false);
    assert.strictEqual(Object.prototype.hasOwnProperty.call(agyCursorManifestSkills, 'agents'), false);

    const afterSkillsMd = fs.readFileSync(geminiMdPath, 'utf8');
    assert.ok(afterSkillsMd.includes('# My Existing Gemini Rules'));
    assert.ok(afterSkillsMd.includes('Keep this section intact.'));
    assert.ok(afterSkillsMd.includes(RULE_START));
    assert.ok(afterSkillsMd.includes(RULE_END));
    assert.ok(afterSkillsMd.includes('define_subagent'));
    assert.ok(afterSkillsMd.includes('agents.disabled'));
    assert.ok(afterSkillsMd.includes('--antigravity-mode=agents'));

    // Re-running in skills mode does not duplicate the fenced block
    syncAllHarnesses({
      dryRun: false,
      autoPull: false,
      skipDashboard: true,
      env: baseEnv,
    });
    const afterSecondSkillsMd = fs.readFileSync(geminiMdPath, 'utf8');
    assert.strictEqual(afterSecondSkillsMd.split(RULE_START).length - 1, 1);

    // Round-trip back to 'agents' mode via CREW_ANTIGRAVITY_MODE
    const agentsReport = syncAllHarnesses({
      dryRun: false,
      autoPull: false,
      skipDashboard: true,
      env: { ...baseEnv, CREW_ANTIGRAVITY_MODE: 'agents' },
    });
    assert.strictEqual(agentsReport.antigravityMode, 'agents');
    assert.match(formatSyncReport(agentsReport), /Antigravity Mode\s+: agents/);
    assert.strictEqual(fs.existsSync(path.join(agyPluginDir, 'agents.disabled')), false);
    assert.strictEqual(fs.existsSync(path.join(agyPluginDir, 'agents', 'neckbeard.md')), true);
    assert.strictEqual(fs.existsSync(path.join(agyPluginDir, 'agents', 'neckbeard-reviewer.md')), true);
    const agyRootManifestAgents = JSON.parse(fs.readFileSync(path.join(agyPluginDir, 'plugin.json'), 'utf8'));
    const agyCursorManifestAgents = JSON.parse(fs.readFileSync(path.join(agyPluginDir, '.cursor-plugin', 'plugin.json'), 'utf8'));
    assert.strictEqual(agyRootManifestAgents.agents, './agents');
    assert.strictEqual(agyCursorManifestAgents.agents, './agents');
    assert.strictEqual(fs.readFileSync(geminiMdPath, 'utf8'), originalGeminiMd);

    // Repo's own agents/*.md must remain intact
    assert.strictEqual(fs.existsSync(path.join(ROOT, 'agents', 'neckbeard.md')), true);
    assert.strictEqual(fs.existsSync(path.join(ROOT, 'agents', 'neckbeard-reviewer.md')), true);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('symlink rejection (fail closed) on pluginDir, agents, agents.disabled, .gemini, and GEMINI.md', () => {
  const root = mkTempDir();
  try {
    const outsideDir = path.join(root, 'outside-dir');
    const outsideFile = path.join(root, 'outside.md');
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.writeFileSync(path.join(outsideDir, 'secret.md'), 'do not touch\n');
    fs.writeFileSync(outsideFile, 'do not overwrite\n');

    // Symlinked pluginDir
    const symPlugin = path.join(root, 'sym-plugin');
    fs.symlinkSync(outsideDir, symPlugin);
    assert.throws(() => applyAntigravityPluginMode(symPlugin, 'skills'), /Refusing symlink/);

    // Symlinked agents/ inside real pluginDir
    const pluginWithSymAgents = path.join(root, 'plugin-sym-agents');
    fs.mkdirSync(pluginWithSymAgents, { recursive: true });
    fs.symlinkSync(outsideDir, path.join(pluginWithSymAgents, 'agents'));
    assert.throws(() => applyAntigravityPluginMode(pluginWithSymAgents, 'skills'), /Refusing symlink/);
    assert.strictEqual(fs.existsSync(path.join(outsideDir, 'secret.md')), true);

    // Symlinked agents.disabled/ inside real pluginDir
    const pluginWithSymDisabled = path.join(root, 'plugin-sym-disabled');
    fs.mkdirSync(pluginWithSymDisabled, { recursive: true });
    fs.symlinkSync(outsideDir, path.join(pluginWithSymDisabled, 'agents.disabled'));
    assert.throws(() => applyAntigravityPluginMode(pluginWithSymDisabled, 'agents'), /Refusing symlink/);
    assert.strictEqual(fs.existsSync(path.join(outsideDir, 'secret.md')), true);

    // Symlinked .gemini directory
    const symGeminiHome = path.join(root, 'sym-gemini-home');
    fs.mkdirSync(symGeminiHome, { recursive: true });
    fs.symlinkSync(outsideDir, path.join(symGeminiHome, '.gemini'));
    assert.throws(() => syncAntigravityGlobalRule(symGeminiHome, 'skills'), /Refusing symlink/);

    // Symlinked GEMINI.md file
    const symMdHome = path.join(root, 'sym-md-home');
    fs.mkdirSync(path.join(symMdHome, '.gemini'), { recursive: true });
    fs.symlinkSync(outsideFile, path.join(symMdHome, '.gemini', 'GEMINI.md'));
    assert.throws(() => syncAntigravityGlobalRule(symMdHome, 'skills'), /Refusing symlink/);
    assert.throws(() => syncAntigravityGlobalRule(symMdHome, 'agents'), /Refusing symlink/);
    assert.strictEqual(fs.readFileSync(outsideFile, 'utf8'), 'do not overwrite\n');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('applyAntigravityPluginMode reconciles plugin.json and .cursor-plugin/plugin.json and heals dangling agents entries', () => {
  const root = mkTempDir('nb-agy-manifest-');
  try {
    const pluginDir = path.join(root, 'neckbeard');
    const agentsDir = path.join(pluginDir, 'agents');
    const disabledDir = path.join(pluginDir, 'agents.disabled');
    const rootManifest = path.join(pluginDir, 'plugin.json');
    const cursorManifestDir = path.join(pluginDir, '.cursor-plugin');
    const cursorManifest = path.join(cursorManifestDir, 'plugin.json');

    fs.mkdirSync(agentsDir, { recursive: true });
    fs.mkdirSync(cursorManifestDir, { recursive: true });
    fs.writeFileSync(path.join(agentsDir, 'neckbeard.md'), '# agent\n', 'utf8');
    fs.writeFileSync(
      rootManifest,
      JSON.stringify({ name: 'neckbeard', skills: './skills', agents: './agents' }, null, 2) + '\n',
      'utf8'
    );
    fs.writeFileSync(
      cursorManifest,
      JSON.stringify({ name: 'neckbeard', skills: './skills', agents: './agents' }, null, 2) + '\n',
      'utf8'
    );

    // 1) skills mode moves agents/ -> agents.disabled/ AND removes "agents" from BOTH manifests
    const toSkills = applyAntigravityPluginMode(pluginDir, 'skills');
    assert.strictEqual(toSkills.changed, true);
    assert.strictEqual(fs.existsSync(agentsDir), false);
    assert.strictEqual(fs.existsSync(path.join(disabledDir, 'neckbeard.md')), true);
    assert.strictEqual(toSkills.manifestsUpdated.length, 2);

    const rootAfterSkills = JSON.parse(fs.readFileSync(rootManifest, 'utf8'));
    const cursorAfterSkills = JSON.parse(fs.readFileSync(cursorManifest, 'utf8'));
    assert.strictEqual(Object.prototype.hasOwnProperty.call(rootAfterSkills, 'agents'), false);
    assert.strictEqual(Object.prototype.hasOwnProperty.call(cursorAfterSkills, 'agents'), false);

    // Re-running skills mode is idempotent (changed: false)
    const skillsAgain = applyAntigravityPluginMode(pluginDir, 'skills');
    assert.strictEqual(skillsAgain.changed, false);

    // 2) Healing: if agents/ is already disabled and manifests still have dangling "agents": "./agents", skills mode heals them
    fs.writeFileSync(
      rootManifest,
      JSON.stringify({ name: 'neckbeard', skills: './skills', agents: './agents' }, null, 2) + '\n',
      'utf8'
    );
    fs.writeFileSync(
      cursorManifest,
      JSON.stringify({ name: 'neckbeard', skills: './skills', agents: './agents' }, null, 2) + '\n',
      'utf8'
    );

    // dryRun reports would-change without modifying disk
    const dryHeal = applyAntigravityPluginMode(pluginDir, 'skills', { dryRun: true });
    assert.strictEqual(dryHeal.changed, true);
    assert.strictEqual(dryHeal.manifestsUpdated.length, 2);
    assert.strictEqual(JSON.parse(fs.readFileSync(rootManifest, 'utf8')).agents, './agents');

    const healed = applyAntigravityPluginMode(pluginDir, 'skills');
    assert.strictEqual(healed.changed, true);
    assert.strictEqual(healed.manifestsUpdated.length, 2);
    assert.strictEqual(Object.prototype.hasOwnProperty.call(JSON.parse(fs.readFileSync(rootManifest, 'utf8')), 'agents'), false);
    assert.strictEqual(Object.prototype.hasOwnProperty.call(JSON.parse(fs.readFileSync(cursorManifest, 'utf8')), 'agents'), false);

    // 3) agents mode restores agents/ AND restores "agents": "./agents" in BOTH manifests
    const toAgents = applyAntigravityPluginMode(pluginDir, 'agents');
    assert.strictEqual(toAgents.changed, true);
    assert.strictEqual(fs.existsSync(disabledDir), false);
    assert.strictEqual(fs.existsSync(path.join(agentsDir, 'neckbeard.md')), true);
    assert.strictEqual(toAgents.manifestsUpdated.length, 2);
    assert.strictEqual(JSON.parse(fs.readFileSync(rootManifest, 'utf8')).agents, './agents');
    assert.strictEqual(JSON.parse(fs.readFileSync(cursorManifest, 'utf8')).agents, './agents');

    // Re-running agents mode is idempotent
    const agentsAgain = applyAntigravityPluginMode(pluginDir, 'agents');
    assert.strictEqual(agentsAgain.changed, false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('nested destination symlinks inside agents.disabled/ or agents/ are rejected fail-closed', () => {
  const root = mkTempDir('nb-agy-nested-sym-');
  try {
    const outsideTarget = path.join(root, 'outside-secret.md');
    fs.writeFileSync(outsideTarget, 'ORIGINAL_SECRET\n', 'utf8');

    // Case 1: nested symlink inside agents.disabled/ when switching to skills mode
    const pluginA = path.join(root, 'plugin-a');
    fs.mkdirSync(path.join(pluginA, 'agents'), { recursive: true });
    fs.writeFileSync(path.join(pluginA, 'agents', 'neckbeard.md'), 'OVERWRITE_ATTEMPT\n', 'utf8');
    fs.mkdirSync(path.join(pluginA, 'agents.disabled'), { recursive: true });
    fs.symlinkSync(outsideTarget, path.join(pluginA, 'agents.disabled', 'neckbeard.md'));

    assert.throws(() => applyAntigravityPluginMode(pluginA, 'skills'), /Refusing symlink/);
    assert.strictEqual(fs.readFileSync(outsideTarget, 'utf8'), 'ORIGINAL_SECRET\n');
    assert.strictEqual(fs.existsSync(path.join(pluginA, 'agents', 'neckbeard.md')), true);

    // Case 2: nested symlink inside agents/ when switching to agents mode
    const pluginB = path.join(root, 'plugin-b');
    fs.mkdirSync(path.join(pluginB, 'agents.disabled'), { recursive: true });
    fs.writeFileSync(path.join(pluginB, 'agents.disabled', 'neckbeard.md'), 'OVERWRITE_ATTEMPT\n', 'utf8');
    fs.mkdirSync(path.join(pluginB, 'agents'), { recursive: true });
    fs.symlinkSync(outsideTarget, path.join(pluginB, 'agents', 'neckbeard.md'));

    assert.throws(() => applyAntigravityPluginMode(pluginB, 'agents'), /Refusing symlink/);
    assert.strictEqual(fs.readFileSync(outsideTarget, 'utf8'), 'ORIGINAL_SECRET\n');
    assert.strictEqual(fs.existsSync(path.join(pluginB, 'agents.disabled', 'neckbeard.md')), true);

    // Case 3: symlinked plugin.json manifest rejected fail-closed
    const pluginC = path.join(root, 'plugin-c');
    fs.mkdirSync(path.join(pluginC, 'agents.disabled'), { recursive: true });
    fs.symlinkSync(outsideTarget, path.join(pluginC, 'plugin.json'));

    assert.throws(() => applyAntigravityPluginMode(pluginC, 'skills'), /Refusing symlink/);
    assert.strictEqual(fs.readFileSync(outsideTarget, 'utf8'), 'ORIGINAL_SECRET\n');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
