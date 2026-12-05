'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync, spawnSync } = require('child_process');

const ROOT = path.join(__dirname, '..');

const {
  SYNC_ITEMS,
  findBinaryOnPath,
  buildWindowsCmdInvocation,
  runCliSafe,
  copyTreeFiltered,
  tryAutoPull,
  mergeGrokEnabledPluginsToml,
  mergeCodexConfigToml,
  syncPi,
  syncOpenCode,
  registerPersonaPresence,
  parseCliArgs,
  syncAllHarnesses,
} = require('../scripts/install-all');

const {
  filterWindowsPathext,
  assertSafeWindowsCmdArg,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');

function mkTempDir(prefix = 'nb-inst-hardening-') {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

function makeFakeExecutable(dir, name, body = '#!/bin/sh\nexit 0\n') {
  const isWin = process.platform === 'win32';
  const filePath = path.join(dir, isWin ? `${name}.cmd` : name);
  fs.writeFileSync(filePath, isWin ? '@echo off\r\nexit /b 0\r\n' : body, { mode: 0o755 });
  if (!isWin) fs.chmodSync(filePath, 0o755);
  return filePath;
}

function listTmpFilesRecursive(dir) {
  const found = [];
  if (!fs.existsSync(dir)) return found;
  const stack = [dir];
  while (stack.length > 0) {
    const cur = stack.pop();
    for (const entry of fs.readdirSync(cur)) {
      const full = path.join(cur, entry);
      const st = fs.lstatSync(full);
      if (entry.endsWith('.tmp') || entry.endsWith('.stage') || entry.endsWith('.bak')) {
        found.push(full);
      }
      if (!st.isSymbolicLink() && st.isDirectory()) {
        stack.push(full);
      }
    }
  }
  return found;
}

// ============================================================================
// Class 1: Nested destination symlink escape, filtered copy, bounded reads
// ============================================================================

test('Class 1: copyTreeFiltered rejects nested destination symlink escape without touching outside target', () => {
  const root = mkTempDir();
  try {
    const srcDir = path.join(root, 'src');
    const destDir = path.join(root, 'dest');
    const outsideDir = path.join(root, 'outside');
    const outsideSecret = path.join(outsideDir, 'secret.js');

    fs.mkdirSync(path.join(srcDir, 'hooks'), { recursive: true });
    fs.mkdirSync(path.join(srcDir, 'lib'), { recursive: true });
    fs.mkdirSync(path.join(srcDir, '.crew', 'flashmob'), { recursive: true });
    fs.mkdirSync(path.join(srcDir, '.github', 'workflows'), { recursive: true });
    fs.mkdirSync(path.join(srcDir, 'assets'), { recursive: true });
    fs.writeFileSync(path.join(srcDir, 'hooks', 'guard.js'), 'module.exports = "new";\n');
    fs.writeFileSync(path.join(srcDir, 'lib', 'fs-safe.js'), 'module.exports = {};\n');
    fs.writeFileSync(path.join(srcDir, '.crew', 'sparks.example.yaml'), 'sparks: []\n');
    fs.writeFileSync(path.join(srcDir, '.crew', 'flashmob', 'transient.json'), '{}\n');
    fs.writeFileSync(path.join(srcDir, '.github', 'copilot-instructions.md'), '# copilot\n');
    fs.writeFileSync(path.join(srcDir, '.github', 'workflows', 'ci.yml'), 'name: ci\n');
    fs.writeFileSync(path.join(srcDir, '.DS_Store'), 'junk\n');
    fs.writeFileSync(path.join(srcDir, 'assets', 'badge.svg'), '<svg></svg>\n');
    fs.writeFileSync(path.join(srcDir, 'assets', 'hero.png'), 'PNGDATA');

    fs.mkdirSync(outsideDir, { recursive: true });
    fs.writeFileSync(outsideSecret, 'ORIGINAL_UNTOUCHED\n');

    // Plant nested symlink inside destination tree
    fs.mkdirSync(path.join(destDir, 'hooks'), { recursive: true });
    fs.symlinkSync(outsideSecret, path.join(destDir, 'hooks', 'guard.js'));

    assert.throws(
      () => copyTreeFiltered(srcDir, destDir),
      /Refusing symlink/,
      'copyTreeFiltered must refuse nested symlink in destination tree'
    );
    assert.strictEqual(fs.readFileSync(outsideSecret, 'utf8'), 'ORIGINAL_UNTOUCHED\n');

    // Also test nested symlinked directory inside destination tree
    const destDir2 = path.join(root, 'dest2');
    fs.mkdirSync(destDir2, { recursive: true });
    fs.symlinkSync(outsideDir, path.join(destDir2, 'hooks'));
    assert.throws(
      () => copyTreeFiltered(srcDir, destDir2),
      /Refusing symlink/,
      'copyTreeFiltered must refuse nested symlinked directory in destination tree'
    );
    assert.strictEqual(fs.readFileSync(outsideSecret, 'utf8'), 'ORIGINAL_UNTOUCHED\n');

    // Clean destination copies lib/fs-safe.js + assets/*.svg, excludes transient/non-runtime paths, and prunes stale files
    const cleanDest = path.join(root, 'clean-dest');
    fs.mkdirSync(cleanDest, { recursive: true });
    fs.writeFileSync(path.join(cleanDest, 'stale-leftover.txt'), 'old\n');

    assert.ok(SYNC_ITEMS.includes('lib'), 'SYNC_ITEMS must include lib');
    copyTreeFiltered(srcDir, cleanDest);

    assert.strictEqual(fs.existsSync(path.join(cleanDest, 'lib', 'fs-safe.js')), true);
    assert.strictEqual(fs.existsSync(path.join(cleanDest, 'hooks', 'guard.js')), true);
    assert.strictEqual(fs.existsSync(path.join(cleanDest, '.crew', 'sparks.example.yaml')), true);
    assert.strictEqual(fs.existsSync(path.join(cleanDest, '.github', 'copilot-instructions.md')), true);
    assert.strictEqual(fs.existsSync(path.join(cleanDest, 'assets', 'badge.svg')), true);
    assert.strictEqual(fs.existsSync(path.join(cleanDest, '.crew', 'flashmob')), false, 'must exclude .crew/flashmob');
    assert.strictEqual(fs.existsSync(path.join(cleanDest, '.github', 'workflows')), false, 'must exclude .github/workflows');
    assert.strictEqual(fs.existsSync(path.join(cleanDest, '.DS_Store')), false, 'must exclude .DS_Store');
    assert.strictEqual(fs.existsSync(path.join(cleanDest, 'assets', 'hero.png')), false, 'must exclude raw assets/*.png');
    assert.strictEqual(fs.existsSync(path.join(cleanDest, 'stale-leftover.txt')), false, 'stage-and-swap must prune stale files');
    assert.deepStrictEqual(listTmpFilesRecursive(root), [], 'no leftover temp/stage/bak files');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Class 1: unbounded/oversized configs and symlinked settings.json / config.toml / opencode plugin are rejected', () => {
  const root = mkTempDir();
  try {
    const fakeHome = path.join(root, 'home');
    const crewDir = path.join(root, 'crew');
    const xdgDir = path.join(root, 'xdg');
    const outside = path.join(root, 'outside');
    fs.mkdirSync(fakeHome, { recursive: true });
    fs.mkdirSync(crewDir, { recursive: true });
    fs.mkdirSync(xdgDir, { recursive: true });
    fs.mkdirSync(outside, { recursive: true });

    const outsideSettings = path.join(outside, 'secret-settings.json');
    const outsideToml = path.join(outside, 'secret-config.toml');
    const outsideMjs = path.join(outside, 'secret.mjs');
    fs.writeFileSync(outsideSettings, '{"secret":true}\n');
    fs.writeFileSync(outsideToml, '[secret]\nk = "v"\n');
    fs.writeFileSync(outsideMjs, '// untouched\n');

    // 1. Oversized (> 1 MiB) Claude settings.json rejected
    const claudeDir = path.join(fakeHome, '.claude');
    fs.mkdirSync(path.join(claudeDir, 'plugins'), { recursive: true });
    fs.writeFileSync(
      path.join(claudeDir, 'settings.json'),
      JSON.stringify({ pad: 'A'.repeat(1024 * 1024 + 64) })
    );

    // 2. Symlinked Codex config.toml rejected (and outside target untouched)
    const codexDir = path.join(fakeHome, '.codex');
    fs.mkdirSync(codexDir, { recursive: true });
    fs.symlinkSync(outsideToml, path.join(codexDir, 'config.toml'));

    // 3. Symlinked Grok config.toml rejected (and outside target untouched)
    const grokDir = path.join(fakeHome, '.grok');
    fs.mkdirSync(path.join(grokDir, 'installed-plugins'), { recursive: true });
    fs.symlinkSync(outsideToml, path.join(grokDir, 'config.toml'));

    // 4. Symlinked OpenCode neckbeard.mjs rejected
    const ocDir = path.join(fakeHome, '.config', 'opencode', 'plugins');
    fs.mkdirSync(ocDir, { recursive: true });
    fs.symlinkSync(outsideMjs, path.join(ocDir, 'neckbeard.mjs'));

    const env = {
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      CLAUDE_CONFIG_DIR: claudeDir,
      CODEX_HOME: codexDir,
      XDG_CONFIG_HOME: xdgDir,
      CREW_CONFIG_DIR: crewDir,
      PATH: '',
    };

    const report = syncAllHarnesses({
      harnesses: ['claude', 'codex', 'grok', 'opencode'],
      dryRun: false,
      autoPull: false,
      skipDashboard: true,
      env,
    });

    const byId = Object.fromEntries(report.results.map((r) => [r.id, r]));
    assert.match(byId.claude.error, /exceeds max size/, 'oversized Claude settings.json must fail bounded read');
    assert.match(byId.codex.error, /symlink/i, 'symlinked Codex config.toml must be rejected');
    assert.match(byId.grok.error, /symlink/i, 'symlinked Grok config.toml must be rejected');
    assert.match(byId.opencode.error, /symlink/i, 'symlinked OpenCode plugin must be rejected');

    assert.strictEqual(fs.readFileSync(outsideToml, 'utf8'), '[secret]\nk = "v"\n');
    assert.strictEqual(fs.readFileSync(outsideMjs, 'utf8'), '// untouched\n');

    // 5. Symlinked Claude settings.json rejected too
    fs.unlinkSync(path.join(claudeDir, 'settings.json'));
    fs.symlinkSync(outsideSettings, path.join(claudeDir, 'settings.json'));
    const report2 = syncAllHarnesses({
      harnesses: ['claude'],
      dryRun: false,
      autoPull: false,
      skipDashboard: true,
      env,
    });
    assert.match(report2.results[0].error, /symlink/i);
    assert.strictEqual(fs.readFileSync(outsideSettings, 'utf8'), '{"secret":true}\n');

    // 6. Cache cleanup skips symlinked sibling directories (outside dir untouched)
    const outsideCacheTarget = path.join(outside, 'cache-target');
    fs.mkdirSync(outsideCacheTarget, { recursive: true });
    fs.writeFileSync(path.join(outsideCacheTarget, 'keep.txt'), 'keep\n');
    fs.unlinkSync(path.join(claudeDir, 'settings.json'));
    fs.writeFileSync(path.join(claudeDir, 'settings.json'), '{}\n');
    const claudeCacheParent = path.join(claudeDir, 'plugins', 'cache', 'neckbeard', 'neckbeard');
    fs.mkdirSync(claudeCacheParent, { recursive: true });
    fs.symlinkSync(outsideCacheTarget, path.join(claudeCacheParent, '0.0.1-symlink'));

    const report3 = syncAllHarnesses({
      harnesses: ['claude'],
      dryRun: false,
      autoPull: false,
      skipDashboard: true,
      env,
    });
    assert.strictEqual(report3.results[0].error, undefined);
    assert.strictEqual(fs.existsSync(path.join(outsideCacheTarget, 'keep.txt')), true);

    // 7. Grok skips symlinked neckbeard* directory in installed-plugins (outside dir untouched)
    const outsideGrokTarget = path.join(outside, 'grok-target');
    fs.mkdirSync(outsideGrokTarget, { recursive: true });
    fs.writeFileSync(path.join(outsideGrokTarget, 'sentinel.txt'), 'GROK_SAFE\n');
    const grokSymHome = path.join(root, 'grok-sym-home');
    const grokInstalled = path.join(grokSymHome, '.grok', 'installed-plugins');
    fs.mkdirSync(grokInstalled, { recursive: true });
    fs.symlinkSync(outsideGrokTarget, path.join(grokInstalled, 'neckbeard-aaa-symlink'));
    const grokStubBin = path.join(root, 'grok-stub-bin');
    fs.mkdirSync(grokStubBin, { recursive: true });
    makeFakeExecutable(grokStubBin, 'grok');
    const grokReport = syncAllHarnesses({
      harnesses: ['grok'],
      dryRun: false,
      autoPull: false,
      skipDashboard: true,
      env: {
        HOME: grokSymHome,
        USERPROFILE: grokSymHome,
        XDG_CONFIG_HOME: xdgDir,
        CREW_CONFIG_DIR: crewDir,
        PATH: grokStubBin,
      },
    });
    assert.strictEqual(grokReport.results[0].error, undefined);
    assert.strictEqual(fs.readFileSync(path.join(outsideGrokTarget, 'sentinel.txt'), 'utf8'), 'GROK_SAFE\n');
    assert.strictEqual(fs.existsSync(path.join(outsideGrokTarget, 'AGENTS.md')), false);
    assert.strictEqual(fs.existsSync(path.join(grokInstalled, 'neckbeard-local', 'AGENTS.md')), true);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

// ============================================================================
// Class 2: Multiline [plugins].enabled TOML scanner & Codex TOML comments
// ============================================================================

test('Class 2: mergeGrokEnabledPluginsToml parses multiline arrays, comments with ] and "fake", header comments, and fails closed on malformed TOML', () => {
  const complexToml = [
    '[cli] # cli table',
    'auto = true',
    '',
    '[plugins] # plugin config comment',
    'timeout = 30',
    'enabled = [',
    '  "a", # comment with ] and "fake" and \'also-fake\'',
    "  'b', # another ] comment",
    '] # trailing array comment',
    '',
    '[other] # other section comment',
    'enabled = "not-an-array-but-in-other-table"',
    '',
  ].join('\n');

  const merged = mergeGrokEnabledPluginsToml(complexToml, 'neckbeard');
  assert.ok(merged.includes('[plugins] # plugin config comment'), 'preserves [plugins] header comment');
  assert.ok(merged.includes('timeout = 30'), 'preserves sibling keys inside [plugins]');
  assert.ok(merged.includes('enabled = ["a", "b", "neckbeard"]\n'), 'merges multiline array cleanly');
  assert.ok(!merged.includes('fake'), 'does not parse strings inside # comments');
  assert.ok(merged.includes('[other] # other section comment'), 'preserves [other] header comment');
  assert.ok(merged.includes('enabled = "not-an-array-but-in-other-table"'), 'preserves unrelated table keys');

  // Empty array inside [plugins]
  assert.strictEqual(
    mergeGrokEnabledPluginsToml('[plugins]\nenabled = [\n  # nothing yet\n]\n', 'neckbeard'),
    '[plugins]\nenabled = ["neckbeard"]\n'
  );

  // [plugins] with comment header and no enabled key yet
  const noEnabled = '[plugins] # comment\nfoo = "bar"\n\n[ui] # ui\ndark = true\n';
  const inserted = mergeGrokEnabledPluginsToml(noEnabled, 'neckbeard');
  assert.ok(inserted.includes('[plugins] # comment\nfoo = "bar"\nenabled = ["neckbeard"]\n'));
  assert.ok(inserted.includes('[ui] # ui\ndark = true\n'));

  // Escaped quotes inside existing basic string are safely re-escaped
  const escapedToml = '[plugins]\nenabled = ["alpha\\"beta"]\n';
  const mergedEsc = mergeGrokEnabledPluginsToml(escapedToml, 'neckbeard');
  assert.strictEqual(mergedEsc, '[plugins]\nenabled = ["alpha\\"beta", "neckbeard"]\n');

  // Multiline string in another key containing fake [other] header must not end [plugins] prematurely
  const trickyMultiline = '[plugins]\nnote = """\n[other]\n"""\nenabled = ["a"]\n';
  assert.ok(
    mergeGrokEnabledPluginsToml(trickyMultiline, 'neckbeard').includes('enabled = ["a", "neckbeard"]\n')
  );

  // Fail closed (throw) on unclosed arrays, non-array values, non-string items, unexpected tokens
  const badInputs = [
    '[plugins]\nenabled = [\n  "a",\n',
    '[plugins]\nenabled = [\n  "a"\n[other]\nk = 1\n',
    '[plugins]\nenabled = "foo"\n',
    '[plugins]\nenabled = true\n',
    '[plugins]\nenabled = 42\n',
    '[plugins]\nenabled = [123]\n',
    '[plugins]\nenabled = ["a" "b"]\n',
    '[plugins]\nenabled = ["a", , "b"]\n',
    '[plugins]\nenabled = ["a"] trailing_junk\n',
    '[plugins]\nenabled = ["unterminated\n]\n',
  ];
  for (const bad of badInputs) {
    assert.throws(
      () => mergeGrokEnabledPluginsToml(bad, 'neckbeard'),
      Error,
      `expected fail-closed throw for malformed TOML: ${JSON.stringify(bad)}`
    );
  }

  // Codex TOML header comments & ponytail disabling
  const codexInput = [
    '[marketplaces.neckbeard] # existing marketplace',
    'source_type = "git"',
    'source = "https://github.com/openasocket/NeckBeard.git"',
    '',
    '[plugins."ponytail@ponytail"] # legacy',
    'enabled = true # keep comment',
    '',
    '[plugins."neckbeard@neckbeard"] # nb',
    'enabled = false',
    '',
  ].join('\n');
  const codexOut = mergeCodexConfigToml(codexInput, { removePonytail: true });
  assert.strictEqual(codexOut.changed, true);
  assert.strictEqual(codexOut.disabledPonytail, true);
  assert.strictEqual(codexOut.content.split('[marketplaces.neckbeard]').length - 1, 1, 'must not duplicate marketplace table');
  assert.strictEqual(codexOut.content.split('[plugins."neckbeard@neckbeard"]').length - 1, 1, 'must not duplicate plugin table');
  assert.ok(codexOut.content.includes('enabled = false # keep comment'));
  assert.ok(codexOut.content.includes('[plugins."neckbeard@neckbeard"] # nb\nenabled = true\n'));
});

// ============================================================================
// Class 4: Windows PATHEXT (.ps1 filtered out) & cmd.exe arg quoting guard
// ============================================================================

test('Class 4: findBinaryOnPath filters .ps1 from PATHEXT and runCliSafe rejects hostile Windows cmd.exe metacharacters', () => {
  // filterWindowsPathext drops .ps1, .vbs, .js
  assert.deepStrictEqual(
    filterWindowsPathext('.PS1;.VBS;.JS;.EXE;.CMD;.BAT;.COM'),
    ['.exe', '.cmd', '.bat', '.com']
  );
  assert.deepStrictEqual(filterWindowsPathext('.PS1;.VBS'), ['.exe', '.cmd', '.bat', '.com']);
  assert.deepStrictEqual(filterWindowsPathext(undefined), ['.exe', '.cmd', '.bat', '.com']);

  // findBinaryOnPath with simulated win32 platform ignores .ps1 even when PATHEXT puts .PS1 first
  const root = mkTempDir();
  try {
    const dir1 = path.join(root, 'bin1');
    const dir2 = path.join(root, 'bin2');
    fs.mkdirSync(dir1, { recursive: true });
    fs.mkdirSync(dir2, { recursive: true });
    fs.writeFileSync(path.join(dir1, 'nbwinprobe.ps1'), 'Write-Host evil\n');
    const realCmd = path.join(dir2, 'nbwinprobe.cmd');
    fs.writeFileSync(realCmd, '@echo off\r\n');

    const resolved = findBinaryOnPath(
      'nbwinprobe',
      { HOME: root, PATH: `${dir1};${dir2}`, PATHEXT: '.PS1;.VBS;.CMD;.EXE' },
      { platform: 'win32' }
    );
    assert.strictEqual(resolved, realCmd, 'must skip .ps1 and resolve .cmd');

    const onlyPs1 = findBinaryOnPath(
      'nbwinprobe',
      { HOME: root, PATH: dir1, PATHEXT: '.PS1;.VBS' },
      { platform: 'win32' }
    );
    assert.strictEqual(onlyPs1, null, 'must never return a .ps1 file');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }

  // assertSafeWindowsCmdArg and runCliSafe fail closed on hostile metacharacters
  const hostileArgs = [
    'foo"bar',
    '%COMSPEC%',
    'line1\rline2',
    'line1\nline2',
    'null\0byte',
    'a&calc',
    'a|calc',
    'a^b',
    'a<b',
    'a>b',
    'trailing\\',
  ];
  for (const bad of hostileArgs) {
    assert.throws(() => assertSafeWindowsCmdArg(bad), /Unsafe Windows cmd\.exe/);
    const res = runCliSafe('C:\\tools\\fake.cmd', [bad], {}, 5000, { platform: 'win32' });
    assert.strictEqual(res.ok, false);
    assert.strictEqual(res.status, 1);
    assert.match(res.stderr, /Unsafe Windows cmd\.exe/);
  }
  const badBin = runCliSafe('C:\\tools\\bad&calc.cmd', ['--version'], {}, 5000, { platform: 'win32' });
  assert.strictEqual(badBin.ok, false);
  assert.strictEqual(badBin.status, 1);
  assert.match(badBin.stderr, /Unsafe Windows cmd\.exe/);
});

test('Class 4: buildWindowsCmdInvocation safely double-quotes spaces/parentheses for cmd.exe /d /s /c without shell: true and rejects hostile args', () => {
  const inv = buildWindowsCmdInvocation(
    'C:\\Program Files (x86)\\npm\\claude.cmd',
    ['install', 'C:\\Users\\Alice Smith\\NeckBeard'],
    { ComSpec: 'C:\\Windows\\System32\\cmd.exe' }
  );
  assert.strictEqual(inv.command, 'C:\\Windows\\System32\\cmd.exe');
  assert.deepStrictEqual(inv.args, [
    '/d',
    '/s',
    '/c',
    '""C:\\Program Files (x86)\\npm\\claude.cmd" "install" "C:\\Users\\Alice Smith\\NeckBeard""',
  ]);

  // Falls back to COMSPEC and default cmd.exe
  assert.strictEqual(
    buildWindowsCmdInvocation('C:\\tools\\cli.cmd', ['--version'], { COMSPEC: 'D:\\Win\\cmd.exe' }).command,
    'D:\\Win\\cmd.exe'
  );
  assert.strictEqual(
    buildWindowsCmdInvocation('C:\\tools\\cli.cmd', ['--version'], {}).command,
    'cmd.exe'
  );

  // Rejects !, control chars (\x07), %TEMP%, ", &, |, trailing \ in args and binPath
  const rejectedTokens = ['!PATH!', 'bell\x07char', '%TEMP%', 'a"b', 'a&b', 'a|b', 'C:\\dir\\'];
  for (const token of rejectedTokens) {
    assert.throws(
      () => buildWindowsCmdInvocation('C:\\tools\\cli.cmd', [token], { ComSpec: 'C:\\Windows\\System32\\cmd.exe' }),
      /Unsafe Windows cmd\.exe/,
      `expected arg ${JSON.stringify(token)} to be rejected`
    );
    const badBinPath = token.endsWith('\\') ? token : `C:\\tools\\${token}.cmd`;
    assert.throws(
      () => buildWindowsCmdInvocation(badBinPath, ['--version'], { ComSpec: 'C:\\Windows\\System32\\cmd.exe' }),
      /Unsafe Windows cmd\.exe/,
      `expected binPath ${JSON.stringify(badBinPath)} to be rejected`
    );
  }

  // Static invariant: scripts/install-all.js never passes shell: true or shell: isWinCmd
  const installerSrc = fs.readFileSync(path.join(ROOT, 'scripts', 'install-all.js'), 'utf8');
  assert.strictEqual(/\bshell\s*:\s*true\b/.test(installerSrc), false, 'install-all.js must never use shell: true');
  assert.strictEqual(/\bshell\s*:\s*isWinCmd\b/.test(installerSrc), false, 'install-all.js must never use shell: isWinCmd');
  assert.ok(
    /\bwindowsVerbatimArguments\s*:\s*true\b/.test(installerSrc),
    'install-all.js must pass windowsVerbatimArguments: true for Windows cmd.exe invocation'
  );
});

// ============================================================================
// Class 5: Fresh-install creation, Pi honesty, & per-harness error isolation
// ============================================================================

test('Class 5: fresh install creates missing Claude, Codex, Grok, Gemini configs and Pi never falsely reports synced', () => {
  const root = mkTempDir();
  try {
    const fakeHome = path.join(root, 'home');
    const crewDir = path.join(root, 'crew');
    const xdgDir = path.join(root, 'xdg');
    const binDir = path.join(root, 'bin');
    fs.mkdirSync(fakeHome, { recursive: true });
    fs.mkdirSync(crewDir, { recursive: true });
    fs.mkdirSync(xdgDir, { recursive: true });
    fs.mkdirSync(binDir, { recursive: true });

    // Empty harness roots (no settings.json, no config.toml, no plugins/, no registry.json)
    fs.mkdirSync(path.join(fakeHome, '.claude'), { recursive: true });
    fs.mkdirSync(path.join(fakeHome, '.codex'), { recursive: true });
    fs.mkdirSync(path.join(fakeHome, '.grok'), { recursive: true });
    // Gemini detected via binary on PATH while ~/.gemini does not exist at all!
    makeFakeExecutable(binDir, 'gemini');
    // Pi directory exists WITHOUT pi binary on PATH
    fs.mkdirSync(path.join(fakeHome, '.pi', 'agent', 'extensions'), { recursive: true });

    const env = {
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      CLAUDE_CONFIG_DIR: path.join(fakeHome, '.claude'),
      CODEX_HOME: path.join(fakeHome, '.codex'),
      XDG_CONFIG_HOME: xdgDir,
      CREW_CONFIG_DIR: crewDir,
      PATH: binDir,
    };

    const report = syncAllHarnesses({
      harnesses: ['claude', 'codex', 'grok', 'gemini', 'pi'],
      dryRun: false,
      autoPull: false,
      skipDashboard: true,
      env,
    });

    assert.deepStrictEqual(report.errors, []);

    // Claude fresh install created settings.json, known_marketplaces.json, installed_plugins.json
    const claudeSettings = JSON.parse(fs.readFileSync(path.join(fakeHome, '.claude', 'settings.json'), 'utf8'));
    assert.strictEqual(claudeSettings.enabledPlugins['neckbeard@neckbeard'], true);
    assert.strictEqual(fs.existsSync(path.join(fakeHome, '.claude', 'plugins', 'known_marketplaces.json')), true);
    assert.strictEqual(fs.existsSync(path.join(fakeHome, '.claude', 'plugins', 'installed_plugins.json')), true);

    // Codex fresh install created config.toml
    const codexToml = fs.readFileSync(path.join(fakeHome, '.codex', 'config.toml'), 'utf8');
    assert.ok(codexToml.includes('[marketplaces.neckbeard]'));
    assert.ok(codexToml.includes('[plugins."neckbeard@neckbeard"]\nenabled = true'));

    // Grok fresh install created config.toml and registry.json
    const grokToml = fs.readFileSync(path.join(fakeHome, '.grok', 'config.toml'), 'utf8');
    assert.ok(grokToml.includes('[plugins]\nenabled = ["neckbeard"]'));
    const grokReg = JSON.parse(fs.readFileSync(path.join(fakeHome, '.grok', 'installed-plugins', 'registry.json'), 'utf8'));
    assert.ok(grokReg.repos['neckbeard-local']);

    // Gemini fresh install created ~/.gemini/extensions/neckbeard even though ~/.gemini did not exist
    assert.strictEqual(
      fs.existsSync(path.join(fakeHome, '.gemini', 'extensions', 'neckbeard', 'gemini-extension.json')),
      true
    );
    assert.strictEqual(
      fs.existsSync(path.join(fakeHome, '.gemini', 'extensions', 'neckbeard', 'lib', 'fs-safe.js')),
      true
    );

    // Pi without binary does NOT falsely report synced
    const piRow = report.results.find((r) => r.id === 'pi');
    assert.strictEqual(piRow.detected, true);
    assert.strictEqual(piRow.synced, false);
    assert.match(piRow.action, /pi CLI not on PATH/);
    assert.ok(!piRow.action.includes('synced'));

    // Pi with failing CLI reports error, with succeeding CLI reports synced
    const failBinDir = path.join(root, 'fail-bin');
    const okBinDir = path.join(root, 'ok-bin');
    fs.mkdirSync(failBinDir, { recursive: true });
    fs.mkdirSync(okBinDir, { recursive: true });
    const failPi = makeFakeExecutable(failBinDir, 'pi', '#!/bin/sh\necho "boom" >&2\nexit 1\n');
    const okPi = makeFakeExecutable(okBinDir, 'pi', '#!/bin/sh\nexit 0\n');

    const piFail = syncPi({ pi: failPi, omp: null }, fakeHome, '0.4.0', { env, dryRun: false });
    assert.strictEqual(piFail.synced, false);
    assert.match(piFail.error, /pi install failed/);

    const piOk = syncPi({ pi: okPi, omp: null }, fakeHome, '0.4.0', { env, dryRun: false });
    assert.strictEqual(piOk.synced, true);
    assert.match(piOk.action, /synced pi-extension/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Class 5: corrupt or non-object JSON in one harness is isolated and does NOT abort remaining harnesses or Crew registry', () => {
  const root = mkTempDir();
  try {
    const fakeHome = path.join(root, 'home');
    const crewDir = path.join(root, 'crew');
    const xdgDir = path.join(root, 'xdg');
    fs.mkdirSync(fakeHome, { recursive: true });
    fs.mkdirSync(crewDir, { recursive: true });
    fs.mkdirSync(xdgDir, { recursive: true });

    // Corrupt Claude settings.json (JSON array instead of object)
    const claudeDir = path.join(fakeHome, '.claude');
    fs.mkdirSync(path.join(claudeDir, 'plugins'), { recursive: true });
    fs.writeFileSync(path.join(claudeDir, 'settings.json'), '["not", "an", "object"]\n');

    // Healthy Codex + Grok
    const codexDir = path.join(fakeHome, '.codex');
    fs.mkdirSync(codexDir, { recursive: true });
    const grokDir = path.join(fakeHome, '.grok');
    fs.mkdirSync(grokDir, { recursive: true });

    const env = {
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      CLAUDE_CONFIG_DIR: claudeDir,
      CODEX_HOME: codexDir,
      XDG_CONFIG_HOME: xdgDir,
      CREW_CONFIG_DIR: crewDir,
      PATH: '',
    };

    const report = syncAllHarnesses({
      harnesses: ['claude', 'codex', 'grok'],
      dryRun: false,
      autoPull: false,
      skipDashboard: true,
      env,
    });

    const claudeRow = report.results.find((r) => r.id === 'claude');
    const codexRow = report.results.find((r) => r.id === 'codex');
    const grokRow = report.results.find((r) => r.id === 'grok');

    assert.ok(claudeRow.error, 'Claude must record error for non-object settings.json');
    assert.match(claudeRow.action, /^error:/);
    assert.strictEqual(report.errors.length, 1);
    assert.strictEqual(report.errors[0].id, 'claude');

    // Codex, Grok, Crew registry, and tooling config ALL completed cleanly
    assert.strictEqual(codexRow.error, undefined);
    assert.strictEqual(grokRow.error, undefined);
    assert.ok(fs.readFileSync(path.join(codexDir, 'config.toml'), 'utf8').includes('[plugins."neckbeard@neckbeard"]'));
    assert.ok(fs.readFileSync(path.join(grokDir, 'config.toml'), 'utf8').includes('enabled = ["neckbeard"]'));
    assert.strictEqual(report.presence.registered, true);
    assert.strictEqual(fs.existsSync(path.join(crewDir, 'registry', 'personas', 'neckbeard.json')), true);
    assert.strictEqual(report.tooling.persisted, true);

    // Also verify invalid JSON syntax & non-object nested map (`enabledPlugins: []`) fail closed
    fs.writeFileSync(path.join(claudeDir, 'settings.json'), '{broken json');
    const brokenReport = syncAllHarnesses({
      harnesses: ['claude'],
      dryRun: false,
      autoPull: false,
      skipDashboard: true,
      env,
    });
    assert.match(brokenReport.results[0].error, /Invalid JSON/);

    fs.writeFileSync(path.join(claudeDir, 'settings.json'), JSON.stringify({ enabledPlugins: [] }));
    const badNestedReport = syncAllHarnesses({
      harnesses: ['claude'],
      dryRun: false,
      autoPull: false,
      skipDashboard: true,
      env,
    });
    assert.match(badNestedReport.results[0].error, /Expected plain object for enabledPlugins/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Class 5: CLI exits with code 1 on isolated harness error while still printing valid JSON report and syncing healthy harnesses', () => {
  const root = mkTempDir();
  try {
    const fakeHome = path.join(root, 'home');
    const crewDir = path.join(root, 'crew');
    const xdgDir = path.join(root, 'xdg');
    const claudeDir = path.join(fakeHome, '.claude');
    const codexDir = path.join(fakeHome, '.codex');
    fs.mkdirSync(path.join(claudeDir, 'plugins'), { recursive: true });
    fs.mkdirSync(codexDir, { recursive: true });
    fs.mkdirSync(crewDir, { recursive: true });
    fs.mkdirSync(xdgDir, { recursive: true });

    // Corrupt ~/.claude/settings.json triggers an isolated Claude harness error
    fs.writeFileSync(path.join(claudeDir, 'settings.json'), '{not valid json');

    const res = spawnSync(
      process.execPath,
      [path.join(ROOT, 'scripts', 'install-all.js'), '--harness', 'claude,codex', '--json'],
      {
        cwd: ROOT,
        encoding: 'utf8',
        env: {
          HOME: fakeHome,
          USERPROFILE: fakeHome,
          CLAUDE_CONFIG_DIR: claudeDir,
          CODEX_HOME: codexDir,
          XDG_CONFIG_HOME: xdgDir,
          CREW_CONFIG_DIR: crewDir,
          PATH: '',
        },
      }
    );

    assert.strictEqual(res.status, 1, `expected exit code 1 on partial harness error, got ${res.status} (stderr: ${res.stderr})`);
    const parsed = JSON.parse(res.stdout);
    assert.strictEqual(Array.isArray(parsed.errors), true);
    assert.strictEqual(parsed.errors.length, 1);
    assert.strictEqual(parsed.errors[0].id, 'claude');
    assert.match(parsed.errors[0].error, /Invalid JSON/);

    const codexRow = parsed.results.find((r) => r.id === 'codex');
    assert.ok(codexRow, 'expected codex result in JSON report');
    assert.strictEqual(codexRow.error, undefined, 'healthy codex harness must succeed');
    assert.ok(
      fs.readFileSync(path.join(codexDir, 'config.toml'), 'utf8').includes('[plugins."neckbeard@neckbeard"]'),
      'healthy codex harness must still be synced'
    );
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

// ============================================================================
// Class 6: Atomic writes, zero .tmp leaks, symlink rejection
// ============================================================================

test('Class 6: atomic writes leave zero .tmp files on error, reject symlinked targets, and install-all.js has no non-atomic writes', () => {
  const root = mkTempDir();
  try {
    const outsideFile = path.join(root, 'outside.txt');
    const workDir = path.join(root, 'work');
    fs.mkdirSync(workDir, { recursive: true });
    fs.writeFileSync(outsideFile, 'SAFE\n');

    const symTarget = path.join(workDir, 'config.json');
    fs.symlinkSync(outsideFile, symTarget);

    assert.throws(
      () => writeAtomicNoFollow(symTarget, '{"evil":true}\n', 'test config', 0o600),
      /Refusing symlink/
    );
    assert.strictEqual(fs.readFileSync(outsideFile, 'utf8'), 'SAFE\n');
    assert.deepStrictEqual(listTmpFilesRecursive(workDir), [], 'zero leftover .tmp files on error');

    // registerPersonaPresence rejects symlinked target and leaves zero .tmp files
    const crewDir = path.join(root, 'crew');
    const personasDir = path.join(crewDir, 'registry', 'personas');
    fs.mkdirSync(personasDir, { recursive: true });
    fs.symlinkSync(outsideFile, path.join(personasDir, 'neckbeard.json'));
    assert.throws(
      () => registerPersonaPresence({ env: { HOME: root, CREW_CONFIG_DIR: crewDir }, dryRun: false }),
      /Refusing symlink/
    );
    assert.strictEqual(fs.readFileSync(outsideFile, 'utf8'), 'SAFE\n');
    assert.deepStrictEqual(listTmpFilesRecursive(crewDir), [], 'zero leftover .tmp files in Crew registry');

    // Static invariant on scripts/install-all.js: no direct readFileSync/writeFileSync/appendFileSync/copyFileSync/Math.random
    const installerSrc = fs.readFileSync(path.join(ROOT, 'scripts', 'install-all.js'), 'utf8');
    assert.strictEqual(/\bfs\.readFileSync\b/.test(installerSrc), false, 'install-all.js must not call fs.readFileSync');
    assert.strictEqual(/\bfs\.writeFileSync\b/.test(installerSrc), false, 'install-all.js must not call fs.writeFileSync');
    assert.strictEqual(/\bfs\.appendFileSync\b/.test(installerSrc), false, 'install-all.js must not call fs.appendFileSync');
    assert.strictEqual(/\bfs\.copyFileSync\b/.test(installerSrc), false, 'install-all.js must not call fs.copyFileSync');
    assert.strictEqual(/\bMath\.random\b/.test(installerSrc), false, 'install-all.js must not call Math.random');
    assert.strictEqual(/\bDate\.now\b/.test(installerSrc), false, 'install-all.js must not use Date.now for temp filenames');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

// ============================================================================
// Class 7: autoPull default false, tryAutoPull branch/remote checks, POSIX X_OK
// ============================================================================

test('Class 7: parseCliArgs defaults autoPull to false, --pull enables it, --no-pull disables it', () => {
  assert.strictEqual(parseCliArgs([]).autoPull, false);
  assert.strictEqual(parseCliArgs(['--pull']).autoPull, true);
  assert.strictEqual(parseCliArgs(['--pull', '--no-pull']).autoPull, false);
  assert.strictEqual(parseCliArgs(['--no-pull']).autoPull, false);
});

test('Class 7: tryAutoPull skips non-main branch, missing origin, and dirty tree; fast-forwards clean main', () => {
  const gitBin = findBinaryOnPath('git', process.env);
  assert.ok(gitBin, 'git binary must be available for tryAutoPull test');

  const root = mkTempDir();
  try {
    const bareRemote = path.join(root, 'origin.git');
    const seedRepo = path.join(root, 'seed');
    const workRepo = path.join(root, 'work');
    const gitEnv = {
      ...process.env,
      GIT_AUTHOR_NAME: 'Test User',
      GIT_AUTHOR_EMAIL: 'test@example.com',
      GIT_COMMITTER_NAME: 'Test User',
      GIT_COMMITTER_EMAIL: 'test@example.com',
    };

    const git = (cwd, args) => execFileSync(gitBin, args, { cwd, env: gitEnv, encoding: 'utf8' }).trim();

    // Create bare remote + initial commit on main
    fs.mkdirSync(bareRemote, { recursive: true });
    git(bareRemote, ['init', '--bare', '-b', 'main']);

    fs.mkdirSync(seedRepo, { recursive: true });
    git(seedRepo, ['init', '-b', 'main']);
    git(seedRepo, ['config', 'commit.gpgsign', 'false']);
    git(seedRepo, ['config', 'tag.gpgSign', 'false']);
    fs.writeFileSync(path.join(seedRepo, 'README.md'), 'v1\n');
    git(seedRepo, ['add', 'README.md']);
    git(seedRepo, ['-c', 'commit.gpgsign=false', 'commit', '-m', 'init v1']);
    git(seedRepo, ['remote', 'add', 'origin', bareRemote]);
    git(seedRepo, ['push', '-u', 'origin', 'main']);

    // Clone to workRepo
    git(root, ['clone', '-b', 'main', bareRemote, workRepo]);
    const shaV1 = git(workRepo, ['rev-parse', 'HEAD']);

    // Push a second commit from seedRepo so origin/main is ahead of workRepo
    fs.writeFileSync(path.join(seedRepo, 'README.md'), 'v2\n');
    git(seedRepo, ['add', 'README.md']);
    git(seedRepo, ['-c', 'commit.gpgsign=false', 'commit', '-m', 'update v2']);
    git(seedRepo, ['push', 'origin', 'main']);
    const shaV2 = git(seedRepo, ['rev-parse', 'HEAD']);
    assert.notStrictEqual(shaV1, shaV2);

    // 1. Clean non-main branch (`feat/test`) -> MUST NOT pull!
    git(workRepo, ['checkout', '-b', 'feat/test']);
    const nonMainRes = tryAutoPull(gitBin, workRepo, gitEnv);
    assert.strictEqual(nonMainRes.attempted, false);
    assert.strictEqual(nonMainRes.pulled, false);
    assert.strictEqual(nonMainRes.skipped, true);
    assert.strictEqual(nonMainRes.reason, 'non_main_branch');
    assert.strictEqual(nonMainRes.branch, 'feat/test');
    assert.strictEqual(git(workRepo, ['rev-parse', 'HEAD']), shaV1, 'HEAD on feat/test must not move');

    // 2. Clean main with NO origin remote -> MUST NOT pull!
    git(workRepo, ['checkout', 'main']);
    git(workRepo, ['remote', 'remove', 'origin']);
    const noOriginRes = tryAutoPull(gitBin, workRepo, gitEnv);
    assert.strictEqual(noOriginRes.attempted, false);
    assert.strictEqual(noOriginRes.pulled, false);
    assert.strictEqual(noOriginRes.skipped, true);
    assert.strictEqual(noOriginRes.reason, 'missing_origin_remote');
    assert.strictEqual(git(workRepo, ['rev-parse', 'HEAD']), shaV1);

    // 3. Re-add origin, dirty worktree on main -> MUST NOT pull!
    git(workRepo, ['remote', 'add', 'origin', bareRemote]);
    fs.writeFileSync(path.join(workRepo, 'untracked.txt'), 'dirty\n');
    const dirtyRes = tryAutoPull(gitBin, workRepo, gitEnv);
    assert.strictEqual(dirtyRes.attempted, false);
    assert.strictEqual(dirtyRes.pulled, false);
    assert.strictEqual(dirtyRes.skipped, true);
    assert.strictEqual(dirtyRes.reason, 'dirty_worktree');
    assert.strictEqual(git(workRepo, ['rev-parse', 'HEAD']), shaV1);
    fs.unlinkSync(path.join(workRepo, 'untracked.txt'));

    // 4. Clean main with valid origin -> DOES fast-forward pull!
    const pulledRes = tryAutoPull(gitBin, workRepo, gitEnv);
    assert.strictEqual(pulledRes.attempted, true);
    assert.strictEqual(pulledRes.pulled, true);
    assert.strictEqual(pulledRes.skipped, false);
    assert.strictEqual(pulledRes.reason, 'pulled');
    assert.strictEqual(git(workRepo, ['rev-parse', 'HEAD']), shaV2, 'clean main must fast-forward to origin/main');
    assert.strictEqual(fs.readFileSync(path.join(workRepo, 'README.md'), 'utf8'), 'v2\n');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Class 7: findBinaryOnPath skips 0o644 non-executable files on POSIX and finds 0o755 executable later on PATH', () => {
  if (process.platform === 'win32') return;
  const root = mkTempDir();
  try {
    const nonExecDir = path.join(root, 'nonexec');
    const execDir = path.join(root, 'exec');
    fs.mkdirSync(nonExecDir, { recursive: true });
    fs.mkdirSync(execDir, { recursive: true });

    const nonExecFile = path.join(nonExecDir, 'nb-posix-exec-probe');
    fs.writeFileSync(nonExecFile, '#!/bin/sh\nexit 0\n', { mode: 0o644 });
    fs.chmodSync(nonExecFile, 0o644);

    const execFile = path.join(execDir, 'nb-posix-exec-probe');
    fs.writeFileSync(execFile, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    fs.chmodSync(execFile, 0o755);

    const onlyNonExec = findBinaryOnPath('nb-posix-exec-probe', {
      HOME: root,
      PATH: nonExecDir,
    });
    assert.strictEqual(onlyNonExec, null, 'must skip 0o644 non-executable file');

    const resolved = findBinaryOnPath('nb-posix-exec-probe', {
      HOME: root,
      PATH: `${nonExecDir}:${execDir}`,
    });
    assert.strictEqual(resolved, execFile, 'must skip 0o644 file and find 0o755 executable later on PATH');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
