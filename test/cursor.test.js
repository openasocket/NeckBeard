'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.join(__dirname, '..');
const { runCursorEvent, mapCursorToolName } = require('../hooks/cursor-adapter');
const { syncCursorHarness, mergeCursorHooksJson, findCursorBinary, assertSafeAdapterPath } = require('../scripts/cursor-sync');
const { detectCrewEnsemble } = require('../hooks/ensemble');

function makeTmpDir(prefix = 'cursor-test-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('Cursor plugin manifests, .mdc rule, and cursor-hooks.json match package.json and keep hooks/hooks.json absent', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const claudePlugin = JSON.parse(fs.readFileSync(path.join(ROOT, '.claude-plugin', 'plugin.json'), 'utf8'));
  const cursorPlugin = JSON.parse(fs.readFileSync(path.join(ROOT, '.cursor-plugin', 'plugin.json'), 'utf8'));
  const cursorMp = JSON.parse(fs.readFileSync(path.join(ROOT, '.cursor-plugin', 'marketplace.json'), 'utf8'));
  const cursorHooks = JSON.parse(fs.readFileSync(path.join(ROOT, 'hooks', 'cursor-hooks.json'), 'utf8'));
  const mdcRule = fs.readFileSync(path.join(ROOT, 'rules', 'neckbeard.mdc'), 'utf8');

  assert.strictEqual(fs.existsSync(path.join(ROOT, 'hooks', 'hooks.json')), false, 'hooks/hooks.json must remain absent');
  assert.strictEqual(cursorPlugin.name, 'neckbeard');
  assert.strictEqual(cursorPlugin.version, pkg.version);
  assert.strictEqual(cursorPlugin.description, claudePlugin.description);
  assert.strictEqual(cursorPlugin.hooks, './hooks/cursor-hooks.json');
  assert.strictEqual(cursorPlugin.rules, './rules');
  assert.strictEqual(cursorPlugin.skills, './skills');
  assert.strictEqual(cursorPlugin.agents, './agents');

  assert.strictEqual(cursorMp.name, 'neckbeard');
  assert.strictEqual(cursorMp.plugins[0].name, 'neckbeard');
  assert.strictEqual(cursorMp.plugins[0].source, './');

  assert.strictEqual(cursorHooks.version, 1);
  for (const ev of ['sessionStart', 'subagentStart', 'beforeSubmitPrompt', 'preToolUse']) {
    assert.ok(Array.isArray(cursorHooks.hooks[ev]) && cursorHooks.hooks[ev].length >= 1, `missing cursor hook ${ev}`);
    assert.ok(cursorHooks.hooks[ev][0].command.includes('cursor-adapter.js'));
  }

  assert.ok(mdcRule.startsWith('---\n'), '.mdc rule must have YAML frontmatter');
  assert.ok(mdcRule.includes('alwaysApply: false'), '.mdc rule must default to lazy alwaysApply: false');
});

test('hooks/cursor-adapter.js translates Cursor lifecycle events and fails closed with exit 2 on secret write', () => {
  assert.strictEqual(mapCursorToolName('Shell'), 'Bash');
  assert.strictEqual(mapCursorToolName('StrReplace'), 'Edit');

  const tmpHome = makeTmpDir('cursor-home-');
  const tmpCwd = makeTmpDir('cursor-cwd-');
  const env = {
    ...process.env,
    HOME: tmpHome,
    USERPROFILE: tmpHome,
    XDG_CONFIG_HOME: path.join(tmpHome, '.config'),
    CREW_SOLO_PERSONA: 'neckbeard',
  };
  delete env.CLAUDE_CONFIG_DIR;
  delete env.CODEX_HOME;

  // 1. sessionStart returns additional_context
  const startRes = runCursorEvent('sessionStart', { conversation_id: 'cur-1', workspace_roots: [tmpCwd] }, env);
  assert.strictEqual(startRes.exitCode, 0);
  assert.ok(typeof startRes.output.additional_context === 'string' && startRes.output.additional_context.length > 50);

  // 2. beforeSubmitPrompt returns continue: true
  const promptRes = runCursorEvent('beforeSubmitPrompt', { conversation_id: 'cur-1', workspace_roots: [tmpCwd], prompt: 'hello world' }, env);
  assert.strictEqual(promptRes.exitCode, 0);
  assert.strictEqual(promptRes.output.continue, true);

  // 3. subagentStart returns permission: allow
  const subRes = runCursorEvent('subagentStart', { conversation_id: 'cur-1', workspace_roots: [tmpCwd], subagent_type: 'neckbeard' }, env);
  assert.strictEqual(subRes.exitCode, 0);
  assert.strictEqual(subRes.output.permission, 'allow');

  // 4. preToolUse blocks hardcoded AWS secret with exitCode 2 and permission: deny
  const secretPayload = 'AKIA' + '1234567890ABCDEF';
  const denyRes = runCursorEvent(
    'preToolUse',
    {
      conversation_id: 'cur-1',
      workspace_roots: [tmpCwd],
      tool_name: 'Write',
      tool_input: { file_path: 'src/config.js', content: `const key = "${secretPayload}";` },
    },
    env
  );
  assert.strictEqual(denyRes.exitCode, 2);
  assert.strictEqual(denyRes.output.permission, 'deny');
  assert.ok(typeof denyRes.output.agentMessage === 'string' && denyRes.output.agentMessage.length > 0);

  // 5. preToolUse allows clean edits
  const allowRes = runCursorEvent(
    'preToolUse',
    {
      conversation_id: 'cur-1',
      workspace_roots: [tmpCwd],
      tool_name: 'Write',
      tool_input: { file_path: 'src/ok.js', content: 'export const ok = true;\n' },
    },
    env
  );
  assert.strictEqual(allowRes.exitCode, 0);
  assert.strictEqual(allowRes.output.permission, 'allow');

  fs.rmSync(tmpHome, { recursive: true, force: true });
  fs.rmSync(tmpCwd, { recursive: true, force: true });
});

test('Cursor sync installs plugin/skills/agents/rules, preserves sibling hooks in hooks.json, and detectCrewEnsemble detects Cursor peers', () => {
  const tmpHome = makeTmpDir('cursor-sync-home-');
  const tmpCwd = makeTmpDir('cursor-sync-cwd-');
  const cursorDir = path.join(tmpHome, '.cursor');
  fs.mkdirSync(cursorDir, { recursive: true });
  fs.writeFileSync(
    path.join(cursorDir, 'hooks.json'),
    JSON.stringify({
      version: 1,
      hooks: {
        sessionStart: [{ command: 'node "/other/custom-hook.js"' }],
      },
    })
  );

  const env = {
    ...process.env,
    HOME: tmpHome,
    USERPROFILE: tmpHome,
    XDG_CONFIG_HOME: path.join(tmpHome, '.config'),
    PATH: '',
  };
  delete env.CURSOR_CONFIG_DIR;
  delete env.CLAUDE_CONFIG_DIR;
  delete env.CODEX_HOME;
  delete env.CREW_SOLO_PERSONA;

  // Dry run leaves disk untouched
  const dry = syncCursorHarness({ rootDir: ROOT, pluginId: 'neckbeard', version: '0.3.8', env, home: tmpHome, dryRun: true });
  assert.strictEqual(dry.detected, true);
  assert.strictEqual(dry.status, 'would-sync');
  assert.strictEqual(fs.existsSync(path.join(cursorDir, 'plugins', 'neckbeard')), false);

  // Live sync writes plugin, rule, skills, agents, and merges hooks.json without clobbering user hooks
  const live = syncCursorHarness({ rootDir: ROOT, pluginId: 'neckbeard', version: '0.3.8', env, home: tmpHome, dryRun: false });
  assert.strictEqual(live.detected, true);
  assert.strictEqual(live.status, 'synced');
  assert.strictEqual(fs.existsSync(path.join(cursorDir, 'plugins', 'neckbeard', '.cursor-plugin', 'plugin.json')), true);
  assert.strictEqual(fs.existsSync(path.join(cursorDir, 'plugins', 'neckbeard', 'lib', 'fs-safe.js')), true);
  assert.strictEqual(fs.existsSync(path.join(cursorDir, 'rules', 'neckbeard.mdc')), true);
  assert.strictEqual(fs.existsSync(path.join(cursorDir, 'skills', 'neckbeard', 'SKILL.md')), true);
  assert.strictEqual(fs.existsSync(path.join(cursorDir, 'agents', 'neckbeard.md')), true);

  // Execute the synced cursor-adapter.js standalone to verify it loads ../lib/fs-safe and blocks secrets (exit 2, not fail-open)
  const syncedAdapter = path.join(cursorDir, 'plugins', 'neckbeard', 'hooks', 'cursor-adapter.js');
  const fakeAwsKey = 'AKIA' + '1234567890ABCDEF';
  const adapterRun = spawnSync(process.execPath, [syncedAdapter, 'preToolUse'], {
    input: JSON.stringify({
      conversation_id: 'cur-synced-1',
      workspace_roots: [tmpCwd],
      tool_name: 'Write',
      tool_input: { file_path: 'src/config.js', content: `const key = "${fakeAwsKey}";` },
    }),
    encoding: 'utf8',
    timeout: 10000,
    env: { ...env, CREW_SOLO_PERSONA: 'neckbeard' },
  });
  assert.strictEqual(adapterRun.status, 2, `synced cursor-adapter.js must exit 2 on AWS key write; stdout=${adapterRun.stdout} stderr=${adapterRun.stderr}`);
  const adapterOut = JSON.parse(adapterRun.stdout);
  assert.strictEqual(adapterOut.permission, 'deny');
  assert.ok(typeof adapterOut.agentMessage === 'string' && adapterOut.agentMessage.length > 0);

  const hooksAfter = JSON.parse(fs.readFileSync(path.join(cursorDir, 'hooks.json'), 'utf8'));
  assert.strictEqual(hooksAfter.hooks.sessionStart.length, 2);
  assert.ok(hooksAfter.hooks.sessionStart.some((h) => h.command.includes('custom-hook.js')));
  assert.ok(hooksAfter.hooks.sessionStart.some((h) => h.command.includes('neckbeard/hooks/cursor-adapter.js')));

  // Second merge is idempotent (no duplicate entries)
  const mergedAgain = mergeCursorHooksJson(hooksAfter, 'neckbeard', path.join(cursorDir, 'plugins', 'neckbeard'));
  assert.strictEqual(mergedAgain.hooks.sessionStart.length, 2);

  // detectCrewEnsemble detects sibling Cursor plugins in ~/.cursor/plugins/<peer>
  const siblingPeer = 'neckbeard' === 'neckbeard' ? 'hipster' : 'neckbeard';
  fs.mkdirSync(path.join(cursorDir, 'plugins', siblingPeer), { recursive: true });
  const ens = detectCrewEnsemble('neckbeard', tmpCwd, env);
  assert.strictEqual(ens.isEnsemble, true);
  assert.ok(ens.installedPeers.includes(siblingPeer), `expected detectCrewEnsemble to detect Cursor peer ${siblingPeer}`);

  fs.rmSync(tmpHome, { recursive: true, force: true });
  fs.rmSync(tmpCwd, { recursive: true, force: true });
});

test('Cursor sync rejects nested destination symlinks fail-closed and leaves outside targets untouched', () => {
  const root = fs.realpathSync(makeTmpDir('cursor-sym-'));
  try {
    const outsideSecret = path.join(root, 'outside-secret.md');
    fs.writeFileSync(outsideSecret, 'DO_NOT_TOUCH\n', 'utf8');

    // Case 1: nested symlink inside ~/.cursor/skills/neckbeard/
    const homeA = path.join(root, 'home-a');
    const cursorA = path.join(homeA, '.cursor');
    fs.mkdirSync(path.join(cursorA, 'skills', 'neckbeard'), { recursive: true });
    fs.symlinkSync(outsideSecret, path.join(cursorA, 'skills', 'neckbeard', 'SKILL.md'));

    assert.throws(
      () => syncCursorHarness({
        rootDir: ROOT,
        pluginId: 'neckbeard',
        version: '0.3.12',
        env: { HOME: homeA, USERPROFILE: homeA, PATH: '' },
        home: homeA,
        dryRun: false,
      }),
      /Refusing symlink/
    );
    assert.strictEqual(fs.readFileSync(outsideSecret, 'utf8'), 'DO_NOT_TOUCH\n');

    // Case 2: nested symlink inside ~/.cursor/plugins/neckbeard/
    const homeB = path.join(root, 'home-b');
    const cursorB = path.join(homeB, '.cursor');
    fs.mkdirSync(path.join(cursorB, 'plugins', 'neckbeard', 'skills'), { recursive: true });
    fs.symlinkSync(outsideSecret, path.join(cursorB, 'plugins', 'neckbeard', 'skills', 'evil-link'));

    assert.throws(
      () => syncCursorHarness({
        rootDir: ROOT,
        pluginId: 'neckbeard',
        version: '0.3.12',
        env: { HOME: homeB, USERPROFILE: homeB, PATH: '' },
        home: homeB,
        dryRun: false,
      }),
      /Refusing symlink/
    );
    assert.strictEqual(fs.readFileSync(outsideSecret, 'utf8'), 'DO_NOT_TOUCH\n');

    // Case 3: dangling symlink at ~/.cursor itself fails closed
    const homeC = path.join(root, 'home-c');
    fs.mkdirSync(homeC, { recursive: true });
    fs.symlinkSync(path.join(root, 'does-not-exist'), path.join(homeC, '.cursor'));

    assert.throws(
      () => syncCursorHarness({
        rootDir: ROOT,
        pluginId: 'neckbeard',
        version: '0.3.12',
        env: { HOME: homeC, USERPROFILE: homeC, PATH: '' },
        home: homeC,
        dryRun: false,
      }),
      /Refusing symlink/
    );
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Cursor sync fails closed on corrupt or non-object hooks.json without clobbering original file', () => {
  const root = fs.realpathSync(makeTmpDir('cursor-hooks-corrupt-'));
  try {
    const cases = [
      { name: 'corrupt-json', content: '{not valid json\n', pattern: /Invalid JSON in Cursor hooks\.json/ },
      { name: 'array-json', content: '[]\n', pattern: /Expected JSON object in Cursor hooks\.json/ },
      { name: 'bad-hooks-field', content: '{"version":1,"hooks":[]}\n', pattern: /expected "hooks" to be a plain object/ },
    ];

    for (const tc of cases) {
      const fakeHome = path.join(root, tc.name);
      const cursorDir = path.join(fakeHome, '.cursor');
      fs.mkdirSync(cursorDir, { recursive: true });
      const hooksFile = path.join(cursorDir, 'hooks.json');
      fs.writeFileSync(hooksFile, tc.content, 'utf8');

      assert.throws(
        () => syncCursorHarness({
          rootDir: ROOT,
          pluginId: 'neckbeard',
          version: '0.3.12',
          env: { HOME: fakeHome, USERPROFILE: fakeHome, PATH: '' },
          home: fakeHome,
          dryRun: false,
        }),
        tc.pattern
      );
      assert.strictEqual(
        fs.readFileSync(hooksFile, 'utf8'),
        tc.content,
        `original hooks.json must be preserved untouched for ${tc.name}`
      );
    }

    // Reject shell metacharacters, Windows cmd.exe expansion chars, control chars, and trailing backslash in adapter path
    for (const badDir of [
      '/tmp/evil$(id)/neckbeard',
      '/tmp/evil;rm/neckbeard',
      '/tmp/%TEMP%/neckbeard',
      '/tmp/!PATH!/neckbeard',
      '/tmp/evil^cmd/neckbeard',
      '/tmp/evil\x07bell/neckbeard',
      '/tmp/evil\x7fdel/neckbeard',
    ]) {
      assert.throws(
        () => mergeCursorHooksJson({}, 'neckbeard', badDir),
        /Unsafe Cursor hook adapter path/,
        `mergeCursorHooksJson must reject unsafe path: ${JSON.stringify(badDir)}`
      );
      assert.throws(
        () => assertSafeAdapterPath(badDir),
        /Unsafe Cursor hook adapter path/,
        `assertSafeAdapterPath must reject unsafe path: ${JSON.stringify(badDir)}`
      );
    }
    assert.throws(
      () => assertSafeAdapterPath('C:\\Users\\dev\\.cursor\\plugins\\neckbeard\\'),
      /Unsafe Cursor hook adapter path/,
      'assertSafeAdapterPath must reject trailing backslash'
    );
    assert.throws(
      () => assertSafeAdapterPath('/tmp/adapter\\'),
      /Unsafe Cursor hook adapter path/,
      'assertSafeAdapterPath must reject POSIX path with trailing backslash'
    );
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('findCursorBinary skips non-executable 0o644 file and finds 0o755 executable on POSIX', { skip: process.platform === 'win32' }, () => {
  const root = fs.realpathSync(makeTmpDir('cursor-bin-'));
  try {
    const dirNonExec = path.join(root, 'bin-nonexec');
    const dirExec = path.join(root, 'bin-exec');
    fs.mkdirSync(dirNonExec, { recursive: true });
    fs.mkdirSync(dirExec, { recursive: true });

    const nonExecBin = path.join(dirNonExec, 'cursor');
    const execBin = path.join(dirExec, 'cursor');
    fs.writeFileSync(nonExecBin, '#!/bin/sh\nexit 0\n', { mode: 0o644 });
    fs.chmodSync(nonExecBin, 0o644);
    fs.writeFileSync(execBin, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    fs.chmodSync(execBin, 0o755);

    const found = findCursorBinary({
      HOME: root,
      PATH: `${dirNonExec}:${dirExec}`,
    });
    assert.strictEqual(found, execBin);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
