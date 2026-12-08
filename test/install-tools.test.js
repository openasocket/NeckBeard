'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const INSTALL_TOOLS_PATH = path.join(__dirname, '..', 'scripts', 'install-tools.js');
const {
  TOOL_CATALOG,
  TOOL_INSTALL_RECIPES,
  CREW_GRAPH_RELEASE_BASE_URL,
  CREW_GRAPH_RELEASE_ASSETS,
  VALID_CATEGORIES,
  SCRUBBED_ENV_KEYS,
  PACKAGE_MANAGER_BINARIES,
  MAX_JSON_REPORT_BYTES,
  scrubChildEnv,
  findExecutable,
  detectPackageManagers,
  normalizePlatform,
  selectTargetTools,
  resolveInstallCommand,
  resolveWindowsSafeInvocation,
  buildInstallPlan,
  executeInstallPlan,
  formatJsonReport,
  parseCliArgs,
} = require('../scripts/install-tools');

const EXPECTED_TOOL_IDS = [
  'hyperfine',
  'oha',
  'k6',
  'ast-grep',
  'shellcheck',
  'biome',
  'ruff',
  'cargo-mutants',
  'cargo-audit',
  'cargo-deny',
  'samply',
  'inferno',
  'crew-graph',
];

const DANGEROUS_ENV_VARS = [
  'NODE_OPTIONS',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'BASH_ENV',
  'ENV',
  'PROMPT_COMMAND',
  'GIT_SSH_COMMAND',
  'GIT_EXEC_PATH',
];

function makeTmpDir(prefix = 'nb-install-tools-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeExecutableStub(dir, name, markerFile) {
  const fullPath = path.join(dir, name);
  const content = [
    '#!/bin/sh',
    `printf "%s\\n" "$0 $*" >> "${markerFile}"`,
    'exit 0',
  ].join('\n') + '\n';
  fs.writeFileSync(fullPath, content, { mode: 0o755 });
  fs.chmodSync(fullPath, 0o755);
  return fullPath;
}

function runCli(args, envOverrides = {}) {
  const env = { ...process.env, ...envOverrides };
  return spawnSync(process.execPath, [INSTALL_TOOLS_PATH, ...args], {
    env,
    encoding: 'utf8',
    shell: false,
    timeout: 15000,
  });
}

test('--check, --list, and --dry-run --category all produce <= 8 KiB valid JSON across darwin, linux, and win32 without spawning mutating installers', () => {
  const tmpRoot = makeTmpDir('nb-cli-modes-');
  const fakeBin = path.join(tmpRoot, 'bin');
  const fakeHome = path.join(tmpRoot, 'home');
  const markerFile = path.join(tmpRoot, 'mutating-installer-invoked.log');
  fs.mkdirSync(fakeBin, { recursive: true });
  fs.mkdirSync(fakeHome, { recursive: true });

  try {
    // Seed sentinel stubs for package managers across all platforms.
    // If the CLI ever spawned any installer during --check/--list/--dry-run, markerFile would appear.
    for (const bin of ['brew', 'cargo', 'uv', 'pipx', 'apt-get', 'dnf', 'pacman', 'sudo']) {
      writeExecutableStub(fakeBin, bin, markerFile);
    }
    for (const winBin of ['winget.exe', 'scoop.exe', 'choco.exe', 'cargo.exe', 'uv.exe', 'pipx.exe']) {
      writeExecutableStub(fakeBin, winBin, markerFile);
    }

    const modes = [
      ['--check', '--json'],
      ['--list', '--json'],
      ['--dry-run', '--category', 'all', '--json'],
    ];

    for (const platform of ['darwin', 'linux', 'win32']) {
      for (const modeArgs of modes) {
        const res = runCli([...modeArgs, '--platform', platform], {
          PATH: fakeBin,
          HOME: fakeHome,
          USERPROFILE: fakeHome,
          CREW_CONFIG_DIR: path.join(tmpRoot, 'crew-solo'),
          PATHEXT: '.EXE;.CMD;.BAT',
        });

        assert.strictEqual(
          res.status,
          0,
          `Expected exit 0 for ${platform} ${modeArgs.join(' ')}, got ${res.status}; stderr=${res.stderr}`
        );
        assert.strictEqual(res.error, undefined);

        const byteLen = Buffer.byteLength(res.stdout || '', 'utf8');
        assert.ok(
          byteLen > 0 && byteLen <= MAX_JSON_REPORT_BYTES,
          `Expected JSON stdout for ${platform} ${modeArgs.join(' ')} to be 1..${MAX_JSON_REPORT_BYTES} bytes, got ${byteLen}`
        );

        const parsed = JSON.parse(res.stdout);
        assert.strictEqual(parsed.platform, platform);
        assert.strictEqual(parsed.dryRun, true);
        assert.strictEqual(parsed.summary.total, EXPECTED_TOOL_IDS.length);
        assert.strictEqual(parsed.summary.installed, 0);
        assert.strictEqual(parsed.summary.failed, 0);
        assert.ok(Array.isArray(parsed.results), 'results must be an array');
        assert.strictEqual(parsed.results.length, EXPECTED_TOOL_IDS.length);

        const returnedIds = parsed.results.map((r) => r.id).sort();
        assert.deepStrictEqual(returnedIds, [...EXPECTED_TOOL_IDS].sort());

        for (const item of parsed.results) {
          assert.ok(
            ['skipped-installed', 'would-install', 'manual-required'].includes(item.status),
            `Unexpected dry-run/check status "${item.status}" for ${item.id} on ${platform}`
          );
        }
      }
    }

    assert.strictEqual(
      fs.existsSync(markerFile),
      false,
      'Mutating package manager stub was invoked during --check/--list/--dry-run'
    );

    // Direct API check: executeInstallPlan with dryRun: true must never invoke spawnFn.
    let spawnCount = 0;
    const plan = buildInstallPlan({
      platform: 'darwin',
      env: { HOME: fakeHome, CREW_CONFIG_DIR: path.join(tmpRoot, 'crew-solo') },
      managers: { brew: '/opt/homebrew/bin/brew', cargo: '/usr/local/bin/cargo' },
      skipDetectInstalled: true,
      includeDefaultDirs: false,
    });
    const report = executeInstallPlan(plan, {
      dryRun: true,
      spawnFn: () => {
        spawnCount += 1;
        throw new Error('spawnFn must not be called in dryRun mode');
      },
    });
    assert.strictEqual(spawnCount, 0);
    assert.strictEqual(report.dryRun, true);
    assert.strictEqual(report.summary.wouldInstall, EXPECTED_TOOL_IDS.length);
    assert.strictEqual(report.summary.installed, 0);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('formatJsonReport enforces <= 8 KiB deterministic cap even on oversized synthetic reports', () => {
  const hugeResults = Array.from({ length: 40 }, (_, i) => ({
    id: `tool-${i}`,
    category: 'bench',
    installed: false,
    action: 'install',
    status: 'would-install',
    ok: true,
    manager: 'cargo',
    command: `cargo install --locked tool-${i} ` + 'x'.repeat(250),
    note: 'N'.repeat(400),
    error: 'E'.repeat(400),
  }));
  const hugeReport = {
    platform: 'linux',
    dryRun: true,
    noSudo: true,
    managers: ['cargo'],
    summary: { total: 40, alreadyInstalled: 0, installed: 0, wouldInstall: 40, failed: 0, manualRequired: 0 },
    results: hugeResults,
  };

  const formatted = formatJsonReport(hugeReport, { maxBytes: MAX_JSON_REPORT_BYTES });
  assert.ok(Buffer.byteLength(formatted, 'utf8') <= MAX_JSON_REPORT_BYTES);
  const parsed = JSON.parse(formatted);
  assert.strictEqual(parsed.platform, 'linux');
  assert.strictEqual(parsed.summary.total, 40);

  const tinyFormatted = formatJsonReport(hugeReport, { maxBytes: 600 });
  assert.ok(Buffer.byteLength(tinyFormatted, 'utf8') <= 600);
  const tinyParsed = JSON.parse(tinyFormatted);
  assert.strictEqual(tinyParsed.truncated, true);
});

test('--no-sudo skips needsRoot Linux managers (apt, dnf, pacman) and chooses user-space managers or manual-required', () => {
  const isoRoot = makeTmpDir('nb-nosudo-env-');
  const soloEnv = { HOME: isoRoot, CREW_CONFIG_DIR: path.join(isoRoot, 'crew-solo') };
  const rootOnlyManagers = {
    apt: '/usr/bin/apt-get',
    dnf: '/usr/bin/dnf',
    pacman: '/usr/bin/pacman',
    sudo: '/usr/bin/sudo',
  };

  try {
  // Case 1: Only root managers available -> --no-sudo forces manual-required for all 13 tools (even if isRoot).
  for (const isRoot of [false, true]) {
    const plan = buildInstallPlan({
      platform: 'linux',
      env: soloEnv,
      managers: rootOnlyManagers,
      noSudo: true,
      isRoot,
      skipDetectInstalled: true,
      includeDefaultDirs: false,
    });
    assert.strictEqual(plan.noSudo, true);
    assert.strictEqual(plan.toInstall, 0);
    assert.strictEqual(plan.manualRequired, EXPECTED_TOOL_IDS.length);
    for (const item of plan.items) {
      assert.strictEqual(item.action, 'manual-required', `${item.id} must be manual-required under --no-sudo`);
      assert.strictEqual(item.manager, null);
      assert.strictEqual(item.binary, null);
      assert.ok(item.note && item.note.length > 0, `${item.id} must provide manual guidance note`);
    }
  }

  // Case 2: Root managers + cargo + uv (no brew) -> cargo/uv tools install in user-space; k6/shellcheck/biome report manual-required.
  const partialUserspacePlan = buildInstallPlan({
    platform: 'linux',
    env: soloEnv,
    managers: {
      ...rootOnlyManagers,
      cargo: '/home/ci/.cargo/bin/cargo',
      uv: '/home/ci/.local/bin/uv',
    },
    noSudo: true,
    isRoot: false,
    skipDetectInstalled: true,
    includeDefaultDirs: false,
  });
  const byId = Object.fromEntries(partialUserspacePlan.items.map((i) => [i.id, i]));
  for (const cargoTool of ['hyperfine', 'oha', 'ast-grep', 'cargo-mutants', 'cargo-audit', 'cargo-deny', 'samply', 'inferno', 'crew-graph']) {
    assert.strictEqual(byId[cargoTool].action, 'install');
    assert.strictEqual(byId[cargoTool].manager, 'cargo');
  }
  assert.strictEqual(byId.ruff.action, 'install');
  assert.strictEqual(byId.ruff.manager, 'uv');
  for (const rootOrBrewOnly of ['k6', 'shellcheck', 'biome']) {
    assert.strictEqual(byId[rootOrBrewOnly].action, 'manual-required');
    assert.strictEqual(byId[rootOrBrewOnly].manager, null);
    assert.match(byId[rootOrBrewOnly].note, /--no-sudo/i);
  }

  // Case 3: Root managers + pipx -> ruff picks pipx instead of apt/dnf/pacman.
  const pipxCmd = resolveInstallCommand('ruff', {
    platform: 'linux',
    managers: { ...rootOnlyManagers, pipx: '/home/ci/.local/bin/pipx' },
    noSudo: true,
    isRoot: false,
  });
  assert.strictEqual(pipxCmd.manager, 'pipx');
  assert.deepStrictEqual(pipxCmd.args, ['install', 'ruff']);

  // Case 4: Root managers + brew -> k6, shellcheck, biome pick brew in user-space.
  const brewPlan = buildInstallPlan({
    platform: 'linux',
    env: soloEnv,
    managers: { ...rootOnlyManagers, brew: '/home/linuxbrew/.linuxbrew/bin/brew' },
    noSudo: true,
    isRoot: false,
    skipDetectInstalled: true,
    includeDefaultDirs: false,
  });
  for (const item of brewPlan.items) {
    assert.ok(
      !['apt', 'dnf', 'pacman', 'sudo'].includes(item.manager),
      `${item.id} selected disallowed root manager ${item.manager}`
    );
  }
  const brewById = Object.fromEntries(brewPlan.items.map((i) => [i.id, i]));
  assert.strictEqual(brewById.k6.manager, 'brew');
  assert.strictEqual(brewById.shellcheck.manager, 'brew');
  assert.strictEqual(brewById.biome.manager, 'brew');
  assert.strictEqual(brewById.inferno.action, 'manual-required');

  // Case 5 (control): Without --no-sudo on Linux non-root, apt + sudo wraps via sudo argv array.
  const sudoCmd = resolveInstallCommand('shellcheck', {
    platform: 'linux',
    managers: { apt: '/usr/bin/apt-get', sudo: '/usr/bin/sudo' },
    noSudo: false,
    isRoot: false,
  });
  assert.strictEqual(sudoCmd.manager, 'apt');
  assert.strictEqual(sudoCmd.binary, '/usr/bin/sudo');
  assert.deepStrictEqual(sudoCmd.args, ['/usr/bin/apt-get', 'install', '-y', 'shellcheck']);

  // Case 6 (CLI subprocess): --platform linux --no-sudo never emits apt/dnf/pacman/sudo commands.
  const tmpRoot = makeTmpDir('nb-nosudo-cli-');
  const fakeBin = path.join(tmpRoot, 'bin');
  const fakeHome = path.join(tmpRoot, 'home');
  const markerFile = path.join(tmpRoot, 'invoked.log');
  fs.mkdirSync(fakeBin, { recursive: true });
  fs.mkdirSync(fakeHome, { recursive: true });
  try {
    for (const bin of ['apt-get', 'dnf', 'pacman', 'sudo']) {
      writeExecutableStub(fakeBin, bin, markerFile);
    }
    const res = runCli(['--dry-run', '--category', 'all', '--platform', 'linux', '--no-sudo', '--json'], {
      PATH: fakeBin,
      HOME: fakeHome,
      CREW_CONFIG_DIR: path.join(tmpRoot, 'crew-solo'),
    });
    assert.strictEqual(res.status, 0, `stderr=${res.stderr}`);
    const parsed = JSON.parse(res.stdout);
    assert.strictEqual(parsed.noSudo, true);
    assert.strictEqual(parsed.platform, 'linux');
    for (const item of parsed.results) {
      assert.ok(
        !['apt', 'dnf', 'pacman', 'sudo'].includes(item.manager),
        `CLI --no-sudo must never choose root manager for ${item.id}, got ${item.manager}`
      );
      if (item.command) {
        assert.doesNotMatch(item.command, /^(?:sudo|apt-get|dnf|pacman)\b/);
      }
      if (item.status === 'would-install') {
        assert.ok(
          ['brew', 'cargo', 'uv', 'pipx'].includes(item.manager),
          `Expected user-space manager for ${item.id}, got ${item.manager}`
        );
      }
    }
    assert.strictEqual(fs.existsSync(markerFile), false);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
  } finally {
    fs.rmSync(isoRoot, { recursive: true, force: true });
  }
});

test('unknown --category, --tools, --platform, unknown flags, and missing flag values fail closed with exit code 2', () => {
  const invalidInvocations = [
    ['--dry-run', '--category', 'unknown-cat'],
    ['--dry-run', '--category=bench,not-a-category'],
    ['--dry-run', '--tools', 'nonexistent-tool'],
    ['--dry-run', '--tools=hyperfine,evil;rm'],
    ['--dry-run', '--platform', 'freebsd'],
    ['--dry-run', '--platform=solaris'],
    ['--unknown-flag'],
    ['-z'],
    ['unexpected-positional'],
    ['--category'],
    ['--category', '--json'],
    ['--tools'],
    ['--tools', '--json'],
    ['--platform'],
    ['--platform', '--json'],
    ['--platform='],
  ];

  for (const args of invalidInvocations) {
    const res = runCli(args);
    assert.strictEqual(
      res.status,
      2,
      `Expected exit code 2 for args ${JSON.stringify(args)}, got ${res.status}; stdout=${res.stdout}; stderr=${res.stderr}`
    );
    assert.strictEqual((res.stdout || '').trim(), '', `Expected empty stdout on failure for ${JSON.stringify(args)}`);
    assert.match(res.stderr || '', /\[neckbeard-install-tools\]/);
  }

  // Unit API fail-closed checks
  assert.throws(
    () => parseCliArgs(['--bogus-option']),
    (err) => err && err.exitCode === 2
  );
  assert.throws(
    () => selectTargetTools({ categories: ['bogus'] }),
    (err) => err && err.exitCode === 2
  );
  assert.throws(
    () => selectTargetTools({ tools: ['not-real'] }),
    (err) => err && err.exitCode === 2
  );
  assert.throws(
    () => normalizePlatform('plan9'),
    (err) => err && err.exitCode === 2
  );

  // Positive selection checks across all valid categories
  assert.deepStrictEqual(selectTargetTools({ categories: ['bench'] }), ['hyperfine', 'oha', 'k6']);
  assert.deepStrictEqual(selectTargetTools({ categories: ['lint'] }), ['ast-grep', 'shellcheck', 'biome', 'ruff']);
  assert.deepStrictEqual(selectTargetTools({ categories: ['rust'] }), ['cargo-mutants', 'cargo-audit', 'cargo-deny']);
  assert.deepStrictEqual(selectTargetTools({ categories: ['profile'] }), ['samply', 'inferno']);
  assert.deepStrictEqual(selectTargetTools({ categories: ['graph'] }), ['crew-graph']);
  assert.strictEqual(selectTargetTools({ categories: ['all'] }).length, 13);
  assert.deepStrictEqual(
    selectTargetTools({ tools: ['hyperfine', 'ruff'], categories: ['lint'] }),
    ['ruff']
  );
});

test('scrubChildEnv strips all 10 dangerous variables and shellshock/null vectors while preserving safe PATH/HOME entries', () => {
  for (const key of DANGEROUS_ENV_VARS) {
    assert.ok(SCRUBBED_ENV_KEYS.has(key), `SCRUBBED_ENV_KEYS missing ${key}`);
  }
  assert.strictEqual(SCRUBBED_ENV_KEYS.size, DANGEROUS_ENV_VARS.length);

  const hostileEnv = {
    PATH: '/usr/local/bin:/usr/bin:/bin',
    HOME: '/tmp/nb-safe-home',
    USERPROFILE: 'C:\\Users\\ci',
    CARGO_HOME: '/tmp/nb-safe-home/.cargo',
    LANG: 'en_US.UTF-8',
    TERM: 'xterm-256color',
    // All 10 dangerous variables
    NODE_OPTIONS: '--require=/tmp/pwn.js',
    LD_PRELOAD: '/tmp/evil.so',
    LD_LIBRARY_PATH: '/tmp/evil-libs',
    DYLD_INSERT_LIBRARIES: '/tmp/evil.dylib',
    DYLD_LIBRARY_PATH: '/tmp/evil-dyld',
    BASH_ENV: '/tmp/evil.sh',
    ENV: '/tmp/evil-posix.sh',
    PROMPT_COMMAND: 'id > /tmp/pwned',
    GIT_SSH_COMMAND: 'sh -c evil',
    GIT_EXEC_PATH: '/tmp/evil-git',
    // Case-variant and Shellshock / null-byte / non-string attacks
    node_options: '--inspect=0.0.0.0:9229',
    ld_preload: '/tmp/evil2.so',
    'BASH_FUNC_myfunc%%': '() { :; }; echo pwn',
    'BAD\0KEY': '1',
    NULL_VAL: 'safe\0injected',
    NON_STRING: 42,
  };

  const clean = scrubChildEnv(hostileEnv);

  for (const key of DANGEROUS_ENV_VARS) {
    assert.strictEqual(Object.prototype.hasOwnProperty.call(clean, key), false, `${key} must be stripped`);
  }
  assert.strictEqual(Object.prototype.hasOwnProperty.call(clean, 'node_options'), false);
  assert.strictEqual(Object.prototype.hasOwnProperty.call(clean, 'ld_preload'), false);
  assert.strictEqual(Object.prototype.hasOwnProperty.call(clean, 'BASH_FUNC_myfunc%%'), false);
  assert.strictEqual(Object.prototype.hasOwnProperty.call(clean, 'BAD\0KEY'), false);
  assert.strictEqual(Object.prototype.hasOwnProperty.call(clean, 'NULL_VAL'), false);
  assert.strictEqual(Object.prototype.hasOwnProperty.call(clean, 'NON_STRING'), false);

  // Safe entries must remain intact
  assert.strictEqual(clean.PATH, hostileEnv.PATH);
  assert.strictEqual(clean.HOME, hostileEnv.HOME);
  assert.strictEqual(clean.USERPROFILE, hostileEnv.USERPROFILE);
  assert.strictEqual(clean.CARGO_HOME, hostileEnv.CARGO_HOME);
  assert.strictEqual(clean.LANG, hostileEnv.LANG);
  assert.strictEqual(clean.TERM, hostileEnv.TERM);

  // Verify executeInstallPlan propagates scrubbed env + shell: false to spawnFn
  const calls = [];
  const plan = buildInstallPlan({
    platform: 'darwin',
    tools: ['hyperfine'],
    managers: { brew: '/opt/homebrew/bin/brew' },
    skipDetectInstalled: true,
    includeDefaultDirs: false,
  });
  const execReport = executeInstallPlan(plan, {
    dryRun: false,
    env: hostileEnv,
    spawnFn: (binary, args, opts) => {
      calls.push({ binary, args, opts });
      return { status: 0, stdout: 'installed\n', stderr: '' };
    },
  });

  assert.strictEqual(execReport.summary.installed, 1);
  assert.strictEqual(calls.length, 1);
  assert.strictEqual(calls[0].binary, '/opt/homebrew/bin/brew');
  assert.deepStrictEqual(calls[0].args, ['install', 'hyperfine']);
  assert.strictEqual(calls[0].opts.shell, false);
  for (const key of DANGEROUS_ENV_VARS) {
    assert.strictEqual(Object.prototype.hasOwnProperty.call(calls[0].opts.env, key), false);
  }
  assert.strictEqual(calls[0].opts.env.PATH, hostileEnv.PATH);
  assert.strictEqual(calls[0].opts.env.HOME, hostileEnv.HOME);
});

test('static security check on scripts/install-tools.js and full cross-platform recipe validation', () => {
  const src = fs.readFileSync(INSTALL_TOOLS_PATH, 'utf8');

  // Static security invariants: zero shell: true, zero exec/execSync, zero curl/wget pipe-to-shell
  assert.doesNotMatch(src, /shell\s*:\s*true/i, 'scripts/install-tools.js must never set shell: true');
  assert.doesNotMatch(src, /\bexec(?:Sync)?\s*\(/, 'scripts/install-tools.js must never call exec() or execSync()');
  assert.doesNotMatch(
    src,
    /\b(?:curl|wget)\b[^\n]*\|\s*(?:sh|bash|zsh|pwsh|powershell)/i,
    'scripts/install-tools.js must never contain curl|sh or wget|sh patterns'
  );
  assert.doesNotMatch(
    src,
    /\b(?:curl|wget)\b/i,
    'scripts/install-tools.js must not invoke curl or wget remote installers'
  );
  assert.match(src, /shell\s*:\s*false/, 'scripts/install-tools.js must explicitly pass shell: false');

  // Validate TOOL_CATALOG completeness (13 tools, 5 categories)
  const catalogIds = Object.keys(TOOL_CATALOG);
  assert.deepStrictEqual([...catalogIds].sort(), [...EXPECTED_TOOL_IDS].sort());
  for (const cat of ['bench', 'lint', 'rust', 'profile', 'graph', 'all']) {
    assert.ok(VALID_CATEGORIES.has(cat), `Missing valid category: ${cat}`);
  }

  const SHELL_META_RE = /[|;&`$><\r\n]/;
  const ROOT_MANAGERS = new Set(['apt', 'dnf', 'pacman']);
  const USERSPACE_MANAGERS = new Set(['brew', 'cargo', 'uv', 'pipx']);

  for (const toolId of catalogIds) {
    const spec = TOOL_CATALOG[toolId];
    assert.strictEqual(spec.id, toolId);
    assert.ok(VALID_CATEGORIES.has(spec.category) && spec.category !== 'all');
    assert.ok(Array.isArray(spec.binaries) && spec.binaries.length > 0);

    const recipe = TOOL_INSTALL_RECIPES[toolId];
    assert.ok(recipe && typeof recipe === 'object', `Missing TOOL_INSTALL_RECIPES entry for ${toolId}`);
    assert.match(recipe.homepage || '', /^https:\/\//, `Recipe homepage for ${toolId} must be https://`);

    for (const platform of ['darwin', 'linux', 'win32']) {
      const strategies = recipe[platform];
      assert.ok(
        Array.isArray(strategies) && strategies.length > 0,
        `Tool ${toolId} must have at least one argv-array recipe for ${platform}`
      );
      for (const strat of strategies) {
        assert.ok(
          typeof strat.manager === 'string' && Object.prototype.hasOwnProperty.call(PACKAGE_MANAGER_BINARIES, strat.manager),
          `Tool ${toolId} (${platform}) references unknown manager "${strat.manager}"`
        );
        assert.ok(
          Array.isArray(strat.args) && strat.args.length > 0,
          `Tool ${toolId} (${platform}/${strat.manager}) must define non-empty args array`
        );
        for (const arg of strat.args) {
          assert.strictEqual(typeof arg, 'string', `Non-string arg in ${toolId} (${platform}/${strat.manager})`);
          assert.ok(arg.length > 0, `Empty arg in ${toolId} (${platform}/${strat.manager})`);
          assert.doesNotMatch(
            arg,
            SHELL_META_RE,
            `Shell metacharacter found in ${toolId} (${platform}/${strat.manager}) arg "${arg}"`
          );
          assert.doesNotMatch(
            arg,
            /[\x00-\x1f\x7f]/,
            `Control character found in ${toolId} (${platform}/${strat.manager}) arg`
          );
        }

        if (platform === 'linux' && ROOT_MANAGERS.has(strat.manager)) {
          assert.strictEqual(
            strat.needsRoot,
            true,
            `Linux root manager ${strat.manager} for ${toolId} must declare needsRoot: true`
          );
        }
        if (USERSPACE_MANAGERS.has(strat.manager)) {
          assert.notStrictEqual(
            strat.needsRoot,
            true,
            `User-space manager ${strat.manager} for ${toolId} must not declare needsRoot: true`
          );
        }
      }
    }
  }
});

test('hostile Windows .cmd/.bat metacharacter args, control chars, and path traversal fail closed without spawning', () => {
  const tmpRoot = makeTmpDir('nb-hostile-win-');
  try {
    // 1. Hostile Windows .cmd argument injection must throw fail-closed.
    const hostileArgs = [
      ['install', 'hyperfine&calc.exe'],
      ['install', 'hyperfine|whoami'],
      ['install', '%PATH%'],
      ['install', 'foo^bar'],
      ['install', 'foo\ncalc'],
    ];
    for (const args of hostileArgs) {
      assert.throws(
        () => resolveWindowsSafeInvocation('C:\\tools\\scoop.cmd', args, {}, { platform: 'win32' }),
        /unsafe|control|invalid/i,
        `Expected Windows .cmd injection args ${JSON.stringify(args)} to fail closed`
      );
    }

    // 2. Hostile binary with control characters fails closed in executeInstallPlan without calling spawnFn.
    let spawnCalled = false;
    const hostilePlan = {
      platform: 'win32',
      noSudo: false,
      managers: ['scoop'],
      totalSelected: 2,
      alreadyInstalled: 0,
      toInstall: 2,
      manualRequired: 0,
      items: [
        {
          id: 'hyperfine',
          category: 'bench',
          binaries: ['hyperfine'],
          installed: false,
          installedPath: null,
          action: 'install',
          manager: 'scoop',
          binary: 'C:\\tools\\scoop.cmd',
          args: ['install', 'hyperfine&calc.exe'],
          command: 'scoop.cmd install hyperfine&calc.exe',
          note: null,
          homepage: 'https://github.com/sharkdp/hyperfine',
          suggestedManagers: [],
        },
        {
          id: 'oha',
          category: 'bench',
          binaries: ['oha'],
          installed: false,
          installedPath: null,
          action: 'install',
          manager: 'scoop',
          binary: 'C:\\tools\\scoop\0.exe',
          args: ['install', 'oha'],
          command: 'scoop install oha',
          note: null,
          homepage: 'https://github.com/hatoo/oha',
          suggestedManagers: [],
        },
      ],
    };

    const res = executeInstallPlan(hostilePlan, {
      dryRun: false,
      spawnFn: () => {
        spawnCalled = true;
        return { status: 0, stdout: '', stderr: '' };
      },
    });
    assert.strictEqual(spawnCalled, false, 'spawnFn must never be invoked for hostile binary/args');
    assert.strictEqual(res.summary.failed, 2);
    assert.strictEqual(res.summary.installed, 0);

    // 3. Regular sibling .ps1 uses pwsh/powershell -File; symlinked .ps1 is rejected and falls back safely.
    const shimDir = path.join(tmpRoot, 'shims');
    fs.mkdirSync(shimDir, { recursive: true });
    const regularCmd = path.join(shimDir, 'scoop.cmd');
    const regularPs1 = path.join(shimDir, 'scoop.ps1');
    fs.writeFileSync(regularCmd, '@echo off\r\n');
    fs.writeFileSync(regularPs1, 'Write-Output ok\n');

    const psInv = resolveWindowsSafeInvocation(regularCmd, ['install', 'hyperfine'], {}, { platform: 'win32' });
    assert.strictEqual(psInv.windowsVerbatimArguments, false);
    assert.ok(psInv.args.includes('-File') && psInv.args.includes(regularPs1));

    const symCmd = path.join(shimDir, 'evil.cmd');
    const symPs1 = path.join(shimDir, 'evil.ps1');
    fs.writeFileSync(symCmd, '@echo off\r\n');
    fs.symlinkSync(regularPs1, symPs1);
    const symInv = resolveWindowsSafeInvocation(
      symCmd,
      ['install', 'hyperfine'],
      { ComSpec: 'C:\\Windows\\System32\\cmd.exe' },
      { platform: 'win32' }
    );
    assert.strictEqual(symInv.binary, 'C:\\Windows\\System32\\cmd.exe');
    assert.strictEqual(symInv.windowsVerbatimArguments, true);
    assert.ok(!symInv.args.includes(symPs1));

    // 4. findExecutable rejects path traversal and shell metacharacter binary names.
    for (const badBin of ['../sh', 'bin/hyperfine', 'foo;bar', 'foo&bar', '']) {
      assert.strictEqual(
        findExecutable(badBin, { PATH: shimDir }, { platform: 'linux', includeDefaultDirs: false }),
        null
      );
    }

    // 5. detectPackageManagers hermetically discovers executables in an isolated PATH.
    const isoBin = path.join(tmpRoot, 'iso-bin');
    fs.mkdirSync(isoBin, { recursive: true });
    const marker = path.join(tmpRoot, 'unused.log');
    writeExecutableStub(isoBin, 'cargo', marker);
    writeExecutableStub(isoBin, 'uv', marker);
    const detected = detectPackageManagers(
      { PATH: isoBin, HOME: tmpRoot },
      { platform: 'linux', includeDefaultDirs: false }
    );
    assert.deepStrictEqual(Object.keys(detected).sort(), ['cargo', 'uv']);
    assert.strictEqual(fs.existsSync(marker), false);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Option A crew-graph solo install recipe and CrewFlashMob graph-owner.json deferral', () => {
  const tmpRoot = makeTmpDir('nb-crew-graph-install-');
  try {
    const fakeHome = path.join(tmpRoot, 'home');
    const soloCrewDir = path.join(tmpRoot, 'crew-solo');
    const flashmobCrewDir = path.join(tmpRoot, 'crew-flashmob');
    fs.mkdirSync(fakeHome, { recursive: true });
    fs.mkdirSync(soloCrewDir, { recursive: true });
    fs.mkdirSync(flashmobCrewDir, { recursive: true });

    // 1. Release asset metadata points to public openasocket/crew-graph releases + SHA256SUMS.txt
    assert.strictEqual(
      CREW_GRAPH_RELEASE_BASE_URL,
      'https://github.com/openasocket/crew-graph/releases/latest/download'
    );
    assert.strictEqual(CREW_GRAPH_RELEASE_ASSETS.checksums, 'SHA256SUMS.txt');
    assert.strictEqual(CREW_GRAPH_RELEASE_ASSETS['darwin-arm64'], 'crew-graph-aarch64-apple-darwin.tar.gz');

    // 2. Solo persona mode (no graph-owner.json): plans cargo install from openasocket/crew-graph.git
    const soloPlan = buildInstallPlan({
      platform: 'darwin',
      tools: ['crew-graph'],
      env: { HOME: fakeHome, CREW_CONFIG_DIR: soloCrewDir },
      managers: { cargo: '/usr/local/bin/cargo' },
      skipDetectInstalled: true,
      includeDefaultDirs: false,
    });
    assert.strictEqual(soloPlan.items.length, 1);
    assert.strictEqual(soloPlan.items[0].action, 'install');
    assert.strictEqual(soloPlan.items[0].manager, 'cargo');
    assert.deepStrictEqual(soloPlan.items[0].args, [
      'install',
      '--git',
      'https://github.com/openasocket/crew-graph.git',
      '--locked',
      'crew-graph',
    ]);

    // 3. CrewFlashMob ownership mode: $CREW_CONFIG_DIR/graph-owner.json has owner === "crew-flashmob"
    fs.writeFileSync(
      path.join(flashmobCrewDir, 'graph-owner.json'),
      JSON.stringify({ schemaVersion: 1, owner: 'crew-flashmob', version: '0.5.0' }) + '\n'
    );
    const fmPlan = buildInstallPlan({
      platform: 'darwin',
      tools: ['crew-graph'],
      env: { HOME: fakeHome, CREW_CONFIG_DIR: flashmobCrewDir },
      managers: { cargo: '/usr/local/bin/cargo' },
      skipDetectInstalled: true,
      includeDefaultDirs: false,
    });
    assert.strictEqual(fmPlan.graphOwner, 'crew-flashmob');
    assert.strictEqual(fmPlan.deferredToOwner, 1);
    assert.strictEqual(fmPlan.items[0].action, 'managed-by-crew-flashmob');
    assert.strictEqual(fmPlan.items[0].managedBy, 'crew-flashmob');

    let spawnCalled = false;
    const fmReport = executeInstallPlan(fmPlan, {
      dryRun: false,
      spawnFn: () => {
        spawnCalled = true;
        return { status: 0, stdout: '', stderr: '' };
      },
    });
    assert.strictEqual(spawnCalled, false, 'must not spawn cargo when crew-flashmob owns graph tooling');
    assert.strictEqual(fmReport.summary.deferredToOwner, 1);
    assert.strictEqual(fmReport.summary.failed, 0);
    assert.strictEqual(fmReport.results[0].status, 'deferred-to-crew-flashmob');
    assert.strictEqual(fmReport.results[0].ok, true);

    // 4. Hostile symlinked graph-owner.json fails closed
    if (process.platform !== 'win32') {
      const symCrewDir = path.join(tmpRoot, 'crew-sym');
      fs.mkdirSync(symCrewDir, { recursive: true });
      const outside = path.join(tmpRoot, 'outside.json');
      fs.writeFileSync(outside, '{"owner":"crew-flashmob"}\n');
      fs.symlinkSync(outside, path.join(symCrewDir, 'graph-owner.json'));
      assert.throws(
        () => buildInstallPlan({
          platform: 'darwin',
          tools: ['crew-graph'],
          env: { HOME: fakeHome, CREW_CONFIG_DIR: symCrewDir },
          managers: { cargo: '/usr/local/bin/cargo' },
          skipDetectInstalled: true,
          includeDefaultDirs: false,
        }),
        /symlink/i
      );
    }
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});
