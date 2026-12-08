#!/usr/bin/env node
'use strict';
// NeckBeard Cross-Platform Safe Local CLI Tool Installer (macOS / Linux / Windows).
// Explicit, user-invoked installer for all 13 NeckBeard domain tools across
// bench, lint, rust, profile, and graph categories.
// NEVER invoked automatically by hooks, scripts/install-all.js, or engine checks.
// Security invariants:
//   - shell: false everywhere (strict argv arrays, zero remote shell pipe installers)
//   - scrubbed child environment (strips NODE_OPTIONS, LD_PRELOAD, DYLD_*, BASH_ENV, etc.)
//   - Windows .cmd/.bat argument safety via lib/fs-safe.js (assertSafeWindowsCmdArg, filterWindowsPathext)
//   - fail-closed CLI validation (exit code 2 on unknown flags, categories, tools, or platforms)
//   - compact deterministic JSON output strictly <= 8192 UTF-8 bytes

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { filterWindowsPathext, assertSafeWindowsCmdArg } = require('../lib/fs-safe');
const { getHomeDir } = require('../hooks/ensemble');
const { FLASHMOB_OWNER, CREW_GRAPH_REPO_URL, readGraphOwner } = require('../hooks/tooling');

const MAX_JSON_REPORT_BYTES = 8192;
const MAX_PATH_ENTRIES = 128;
const SG_VERIFY_TIMEOUT_MS = 3000;
const SAFE_BINARY_NAME_RE = /^[A-Za-z0-9._-]+$/;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const VALID_CATEGORIES = Object.freeze(new Set(['bench', 'lint', 'rust', 'profile', 'graph', 'all']));

const CREW_GRAPH_RELEASE_BASE_URL = `${CREW_GRAPH_REPO_URL}/releases/latest/download`;
const CREW_GRAPH_RELEASE_ASSETS = Object.freeze({
  'darwin-arm64': 'crew-graph-aarch64-apple-darwin.tar.gz',
  'darwin-x64': 'crew-graph-x86_64-apple-darwin.tar.gz',
  'linux-x64': 'crew-graph-x86_64-unknown-linux-gnu.tar.gz',
  'linux-arm64': 'crew-graph-aarch64-unknown-linux-gnu.tar.gz',
  'win32-x64': 'crew-graph-x86_64-pc-windows-msvc.zip',
  checksums: 'SHA256SUMS.txt',
});

const SCRUBBED_ENV_KEYS = Object.freeze(new Set([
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
]));

function deepFreeze(obj) {
  if (!obj || typeof obj !== 'object') return obj;
  Object.freeze(obj);
  for (const val of Object.values(obj)) {
    if (val && typeof val === 'object' && !Object.isFrozen(val)) {
      deepFreeze(val);
    }
  }
  return obj;
}

const TOOL_CATALOG = deepFreeze({
  hyperfine: {
    id: 'hyperfine',
    category: 'bench',
    binaries: ['hyperfine'],
    description: 'Command-line benchmarking tool',
  },
  oha: {
    id: 'oha',
    category: 'bench',
    binaries: ['oha'],
    description: 'HTTP load generator with real-time latency distribution',
  },
  k6: {
    id: 'k6',
    category: 'bench',
    binaries: ['k6'],
    description: 'Load and performance testing engine',
  },
  'ast-grep': {
    id: 'ast-grep',
    category: 'lint',
    binaries: ['ast-grep', 'sg'],
    description: 'Structural AST code search and lint CLI',
  },
  shellcheck: {
    id: 'shellcheck',
    category: 'lint',
    binaries: ['shellcheck'],
    description: 'Static analysis tool for shell scripts',
  },
  biome: {
    id: 'biome',
    category: 'lint',
    binaries: ['biome'],
    description: 'Fast JavaScript, TypeScript, and JSON linter and formatter',
  },
  ruff: {
    id: 'ruff',
    category: 'lint',
    binaries: ['ruff'],
    description: 'Fast Python linter and formatter',
  },
  'cargo-mutants': {
    id: 'cargo-mutants',
    category: 'rust',
    binaries: ['cargo-mutants'],
    description: 'Mutation testing tool for Rust crates',
  },
  'cargo-audit': {
    id: 'cargo-audit',
    category: 'rust',
    binaries: ['cargo-audit'],
    description: 'RustSec vulnerability scanner for Cargo.lock',
  },
  'cargo-deny': {
    id: 'cargo-deny',
    category: 'rust',
    binaries: ['cargo-deny'],
    description: 'Cargo dependency advisory, license, and ban linter',
  },
  samply: {
    id: 'samply',
    category: 'profile',
    binaries: ['samply'],
    description: 'Sampling CPU profiler with Firefox Profiler UI',
  },
  inferno: {
    id: 'inferno',
    category: 'profile',
    binaries: ['inferno-collapse-perf', 'inferno-flamegraph'],
    description: 'Rust FlameGraph stack-collapse and SVG generation subcommands',
  },
  'crew-graph': {
    id: 'crew-graph',
    category: 'graph',
    binaries: ['crew-graph'],
    description: 'Standalone pure-Rust 25-language code-graph builder (AGPL-3.0-only) producing .crew/graph.json',
  },
});

// Each recipe strategy specifies:
//   manager: key in PACKAGE_MANAGER_BINARIES
//   args: strict argv array passed to the manager binary (shell: false)
//   needsRoot?: true when a Linux system package manager requires root/sudo
//   note?: optional platform guidance
const TOOL_INSTALL_RECIPES = deepFreeze({
  hyperfine: {
    homepage: 'https://github.com/sharkdp/hyperfine',
    darwin: [
      { manager: 'brew', args: ['install', 'hyperfine'] },
      { manager: 'cargo', args: ['install', '--locked', 'hyperfine'] },
    ],
    linux: [
      { manager: 'brew', args: ['install', 'hyperfine'] },
      { manager: 'cargo', args: ['install', '--locked', 'hyperfine'] },
      { manager: 'apt', args: ['install', '-y', 'hyperfine'], needsRoot: true },
      { manager: 'dnf', args: ['install', '-y', 'hyperfine'], needsRoot: true },
      { manager: 'pacman', args: ['-S', '--noconfirm', 'hyperfine'], needsRoot: true },
    ],
    win32: [
      { manager: 'winget', args: ['install', '--id', 'sharkdp.hyperfine', '-e', '--accept-package-agreements', '--accept-source-agreements'] },
      { manager: 'scoop', args: ['install', 'hyperfine'] },
      { manager: 'choco', args: ['install', 'hyperfine', '-y'] },
      { manager: 'cargo', args: ['install', '--locked', 'hyperfine'] },
    ],
  },
  oha: {
    homepage: 'https://github.com/hatoo/oha',
    darwin: [
      { manager: 'brew', args: ['install', 'oha'] },
      { manager: 'cargo', args: ['install', '--locked', 'oha'] },
    ],
    linux: [
      { manager: 'brew', args: ['install', 'oha'] },
      { manager: 'cargo', args: ['install', '--locked', 'oha'] },
      { manager: 'pacman', args: ['-S', '--noconfirm', 'oha'], needsRoot: true },
    ],
    win32: [
      { manager: 'winget', args: ['install', '--id', 'hatoo.oha', '-e', '--accept-package-agreements', '--accept-source-agreements'] },
      { manager: 'scoop', args: ['install', 'oha'] },
      { manager: 'cargo', args: ['install', '--locked', 'oha'] },
    ],
  },
  k6: {
    homepage: 'https://grafana.com/docs/k6/latest/set-up/install-k6/',
    darwin: [
      { manager: 'brew', args: ['install', 'k6'] },
    ],
    linux: [
      { manager: 'brew', args: ['install', 'k6'] },
      { manager: 'apt', args: ['install', '-y', 'k6'], needsRoot: true, note: 'Requires the Grafana k6 apt repository if not provided by distro repos.' },
      { manager: 'dnf', args: ['install', '-y', 'k6'], needsRoot: true, note: 'Requires the Grafana k6 rpm repository if not provided by distro repos.' },
      { manager: 'pacman', args: ['-S', '--noconfirm', 'k6'], needsRoot: true },
    ],
    win32: [
      { manager: 'winget', args: ['install', '--id', 'k6.k6', '-e', '--accept-package-agreements', '--accept-source-agreements'] },
      { manager: 'scoop', args: ['install', 'k6'] },
      { manager: 'choco', args: ['install', 'k6', '-y'] },
    ],
  },
  'ast-grep': {
    homepage: 'https://ast-grep.github.io/guide/quick-start.html',
    darwin: [
      { manager: 'brew', args: ['install', 'ast-grep'] },
      { manager: 'cargo', args: ['install', '--locked', 'ast-grep'] },
    ],
    linux: [
      { manager: 'brew', args: ['install', 'ast-grep'] },
      { manager: 'cargo', args: ['install', '--locked', 'ast-grep'] },
      { manager: 'pacman', args: ['-S', '--noconfirm', 'ast-grep'], needsRoot: true },
    ],
    win32: [
      { manager: 'winget', args: ['install', '--id', 'ast-grep.ast-grep', '-e', '--accept-package-agreements', '--accept-source-agreements'] },
      { manager: 'scoop', args: ['install', 'ast-grep'] },
      { manager: 'cargo', args: ['install', '--locked', 'ast-grep'] },
    ],
  },
  shellcheck: {
    homepage: 'https://www.shellcheck.net/',
    darwin: [
      { manager: 'brew', args: ['install', 'shellcheck'] },
    ],
    linux: [
      { manager: 'brew', args: ['install', 'shellcheck'] },
      { manager: 'apt', args: ['install', '-y', 'shellcheck'], needsRoot: true },
      { manager: 'dnf', args: ['install', '-y', 'ShellCheck'], needsRoot: true },
      { manager: 'pacman', args: ['-S', '--noconfirm', 'shellcheck'], needsRoot: true },
    ],
    win32: [
      { manager: 'winget', args: ['install', '--id', 'koalaman.shellcheck', '-e', '--accept-package-agreements', '--accept-source-agreements'] },
      { manager: 'scoop', args: ['install', 'shellcheck'] },
      { manager: 'choco', args: ['install', 'shellcheck', '-y'] },
    ],
  },
  biome: {
    homepage: 'https://biomejs.dev/guides/manual-installation/',
    darwin: [
      { manager: 'brew', args: ['install', 'biome'] },
    ],
    linux: [
      { manager: 'brew', args: ['install', 'biome'] },
      { manager: 'pacman', args: ['-S', '--noconfirm', 'biome'], needsRoot: true },
    ],
    win32: [
      { manager: 'winget', args: ['install', '--id', 'biomejs.biome', '-e', '--accept-package-agreements', '--accept-source-agreements'] },
      { manager: 'scoop', args: ['install', 'biome'] },
      { manager: 'choco', args: ['install', 'biome', '-y'] },
    ],
  },
  ruff: {
    homepage: 'https://docs.astral.sh/ruff/installation/',
    darwin: [
      { manager: 'brew', args: ['install', 'ruff'] },
      { manager: 'uv', args: ['tool', 'install', 'ruff'] },
      { manager: 'pipx', args: ['install', 'ruff'] },
      { manager: 'cargo', args: ['install', '--locked', 'ruff'] },
    ],
    linux: [
      { manager: 'uv', args: ['tool', 'install', 'ruff'] },
      { manager: 'pipx', args: ['install', 'ruff'] },
      { manager: 'brew', args: ['install', 'ruff'] },
      { manager: 'cargo', args: ['install', '--locked', 'ruff'] },
      { manager: 'pacman', args: ['-S', '--noconfirm', 'ruff'], needsRoot: true },
      { manager: 'dnf', args: ['install', '-y', 'ruff'], needsRoot: true },
      { manager: 'apt', args: ['install', '-y', 'ruff'], needsRoot: true },
    ],
    win32: [
      { manager: 'winget', args: ['install', '--id', 'astral-sh.ruff', '-e', '--accept-package-agreements', '--accept-source-agreements'] },
      { manager: 'scoop', args: ['install', 'ruff'] },
      { manager: 'uv', args: ['tool', 'install', 'ruff'] },
      { manager: 'pipx', args: ['install', 'ruff'] },
      { manager: 'cargo', args: ['install', '--locked', 'ruff'] },
    ],
  },
  'cargo-mutants': {
    homepage: 'https://mutants.rs/installation.html',
    manualNotes: {
      win32: 'Native Windows package managers lack cargo-mutants; install Rust/cargo and run `cargo install --locked cargo-mutants` or see https://mutants.rs/installation.html',
    },
    darwin: [
      { manager: 'cargo', args: ['install', '--locked', 'cargo-mutants'] },
      { manager: 'brew', args: ['install', 'cargo-mutants'] },
    ],
    linux: [
      { manager: 'cargo', args: ['install', '--locked', 'cargo-mutants'] },
      { manager: 'brew', args: ['install', 'cargo-mutants'] },
    ],
    win32: [
      { manager: 'cargo', args: ['install', '--locked', 'cargo-mutants'] },
    ],
  },
  'cargo-audit': {
    homepage: 'https://github.com/rustsec/rustsec/tree/main/cargo-audit',
    darwin: [
      { manager: 'cargo', args: ['install', '--locked', 'cargo-audit'] },
      { manager: 'brew', args: ['install', 'cargo-audit'] },
    ],
    linux: [
      { manager: 'cargo', args: ['install', '--locked', 'cargo-audit'] },
      { manager: 'brew', args: ['install', 'cargo-audit'] },
      { manager: 'pacman', args: ['-S', '--noconfirm', 'cargo-audit'], needsRoot: true },
    ],
    win32: [
      { manager: 'cargo', args: ['install', '--locked', 'cargo-audit'] },
      { manager: 'scoop', args: ['install', 'cargo-audit'] },
    ],
  },
  'cargo-deny': {
    homepage: 'https://embarkstudios.github.io/cargo-deny/cli/index.html',
    darwin: [
      { manager: 'cargo', args: ['install', '--locked', 'cargo-deny'] },
      { manager: 'brew', args: ['install', 'cargo-deny'] },
    ],
    linux: [
      { manager: 'cargo', args: ['install', '--locked', 'cargo-deny'] },
      { manager: 'brew', args: ['install', 'cargo-deny'] },
      { manager: 'pacman', args: ['-S', '--noconfirm', 'cargo-deny'], needsRoot: true },
    ],
    win32: [
      { manager: 'cargo', args: ['install', '--locked', 'cargo-deny'] },
      { manager: 'scoop', args: ['install', 'cargo-deny'] },
    ],
  },
  samply: {
    homepage: 'https://github.com/mstange/samply',
    manualNotes: {
      win32: 'Native Windows package managers (winget/scoop/choco) do not ship samply, and Windows profiling support is limited (requires ETW/elevated privileges or WSL2/Linux). Install via cargo (`cargo install --locked samply`) or download a release: https://github.com/mstange/samply',
    },
    darwin: [
      { manager: 'cargo', args: ['install', '--locked', 'samply'] },
      { manager: 'brew', args: ['install', 'samply'] },
    ],
    linux: [
      { manager: 'cargo', args: ['install', '--locked', 'samply'] },
      { manager: 'brew', args: ['install', 'samply'] },
    ],
    win32: [
      { manager: 'cargo', args: ['install', '--locked', 'samply'], note: 'samply on Windows requires ETW/elevated privileges; see https://github.com/mstange/samply for OS support notes.' },
    ],
  },
  inferno: {
    homepage: 'https://github.com/jonhoo/inferno',
    manualNotes: {
      win32: 'Native Windows package managers lack inferno; install Rust/cargo and run `cargo install --locked inferno` (installs inferno-collapse-perf and inferno-flamegraph) or see https://github.com/jonhoo/inferno',
    },
    darwin: [
      { manager: 'cargo', args: ['install', '--locked', 'inferno'] },
    ],
    linux: [
      { manager: 'cargo', args: ['install', '--locked', 'inferno'] },
      { manager: 'pacman', args: ['-S', '--noconfirm', 'inferno'], needsRoot: true },
    ],
    win32: [
      { manager: 'cargo', args: ['install', '--locked', 'inferno'], note: 'Installs inferno-collapse-perf and inferno-flamegraph into %USERPROFILE%\\.cargo\\bin.' },
    ],
  },
  'crew-graph': {
    homepage: CREW_GRAPH_REPO_URL,
    releaseBaseUrl: CREW_GRAPH_RELEASE_BASE_URL,
    releaseAssets: CREW_GRAPH_RELEASE_ASSETS,
    manualNotes: {
      darwin: `Download a SHA-256-verified binary + SHA256SUMS.txt from ${CREW_GRAPH_REPO_URL}/releases/latest or run \`cargo install --git ${CREW_GRAPH_REPO_URL}.git --locked crew-graph\`.`,
      linux: `Download a SHA-256-verified binary + SHA256SUMS.txt from ${CREW_GRAPH_REPO_URL}/releases/latest or run \`cargo install --git ${CREW_GRAPH_REPO_URL}.git --locked crew-graph\`.`,
      win32: `Download a SHA-256-verified binary + SHA256SUMS.txt from ${CREW_GRAPH_REPO_URL}/releases/latest or run \`cargo install --git ${CREW_GRAPH_REPO_URL}.git --locked crew-graph\`.`,
    },
    darwin: [
      {
        manager: 'cargo',
        args: ['install', '--git', `${CREW_GRAPH_REPO_URL}.git`, '--locked', 'crew-graph'],
        note: `Builds crew-graph (25 languages, zero C deps) into ~/.cargo/bin; prebuilt SHA-256-verified binaries are published at ${CREW_GRAPH_REPO_URL}/releases/latest.`,
      },
    ],
    linux: [
      {
        manager: 'cargo',
        args: ['install', '--git', `${CREW_GRAPH_REPO_URL}.git`, '--locked', 'crew-graph'],
        note: `Builds crew-graph (25 languages, zero C deps) into ~/.cargo/bin; prebuilt SHA-256-verified binaries are published at ${CREW_GRAPH_REPO_URL}/releases/latest.`,
      },
    ],
    win32: [
      {
        manager: 'cargo',
        args: ['install', '--git', `${CREW_GRAPH_REPO_URL}.git`, '--locked', 'crew-graph'],
        note: `Builds crew-graph (25 languages, zero C deps) into %USERPROFILE%\\.cargo\\bin; prebuilt SHA-256-verified binaries are published at ${CREW_GRAPH_REPO_URL}/releases/latest.`,
      },
    ],
  },
});

const PACKAGE_MANAGER_BINARIES = deepFreeze({
  brew: ['brew'],
  cargo: ['cargo'],
  uv: ['uv'],
  pipx: ['pipx'],
  apt: ['apt-get'],
  dnf: ['dnf'],
  pacman: ['pacman'],
  winget: ['winget'],
  scoop: ['scoop'],
  choco: ['choco'],
  sudo: ['sudo'],
});

function createCliError(message, exitCode = 2) {
  const err = new Error(message);
  err.exitCode = exitCode;
  return err;
}

function scrubChildEnv(env = process.env) {
  const clean = {};
  for (const [k, v] of Object.entries(env || {})) {
    if (typeof v !== 'string') continue;
    if (k.includes('\0') || v.includes('\0')) continue;
    const upper = k.toUpperCase();
    if (SCRUBBED_ENV_KEYS.has(upper)) continue;
    if (/^BASH_FUNC_/i.test(k)) continue;
    clean[k] = v;
  }
  return clean;
}

function normalizePlatform(rawPlatform) {
  const p = String(rawPlatform || process.platform).trim().toLowerCase();
  if (p === 'macos' || p === 'mac' || p === 'osx' || p === 'darwin') return 'darwin';
  if (p === 'linux') return 'linux';
  if (p === 'windows' || p === 'win' || p === 'win32') return 'win32';
  throw createCliError(`Unsupported platform "${rawPlatform}". Expected darwin, linux, or win32.`, 2);
}

function findExecutable(binName, env = process.env, options = {}) {
  if (typeof binName !== 'string' || !SAFE_BINARY_NAME_RE.test(binName)) return null;
  const platform = normalizePlatform(options.platform || process.platform);
  const isWin = platform === 'win32';
  const safeEnv = env || process.env;
  const home = getHomeDir(safeEnv);
  const pathSep = isWin ? ';' : ':';
  const rawDirs = String(safeEnv.PATH || '').split(pathSep).filter(Boolean);
  const cargoHome = typeof safeEnv.CARGO_HOME === 'string' && safeEnv.CARGO_HOME.trim()
    ? safeEnv.CARGO_HOME.trim()
    : path.join(home, '.cargo');
  const cargoBinDir = path.join(cargoHome, 'bin');

  const extraDirs = options.includeDefaultDirs === false
    ? []
    : (isWin
      ? [
        cargoBinDir,
        path.join(home, 'scoop', 'shims'),
        path.join(home, '.local', 'bin'),
      ]
      : [
        cargoBinDir,
        path.join(home, '.local', 'bin'),
        '/opt/homebrew/bin',
        '/usr/local/bin',
        path.posix.join('/', 'home', 'linuxbrew', '.linuxbrew', 'bin'),
      ]);

  const dirs = [...new Set([...rawDirs, ...extraDirs])].slice(0, MAX_PATH_ENTRIES);
  const exts = isWin ? filterWindowsPathext(safeEnv.PATHEXT) : [''];

  for (const dir of dirs) {
    if (CONTROL_CHAR_RE.test(dir)) continue;
    for (const ext of exts) {
      const candidate = path.join(dir, isWin ? `${binName}${ext}` : binName);
      try {
        const st = fs.statSync(candidate);
        if (!st.isFile()) continue;
        if (!isWin) {
          if ((st.mode & 0o111) === 0) continue;
          fs.accessSync(candidate, fs.constants.X_OK);
        }
        return candidate;
      } catch {
        // continue searching PATH
      }
    }
  }
  return null;
}

function isVerifiedAstGrepSgBinary(candidatePath, env = process.env, spawnImpl = spawnSync) {
  try {
    const res = spawnImpl(candidatePath, ['--version'], {
      env: scrubChildEnv(env),
      shell: false,
      timeout: SG_VERIFY_TIMEOUT_MS,
      maxBuffer: 64 * 1024,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });
    if (!res || res.error || res.status !== 0) return false;
    return /^ast-grep\b/i.test(String(res.stdout || '').trim());
  } catch {
    return false;
  }
}

function detectPackageManagers(env = process.env, options = {}) {
  const platform = normalizePlatform(options.platform || process.platform);
  const detected = {};
  for (const [mgr, bins] of Object.entries(PACKAGE_MANAGER_BINARIES)) {
    for (const bin of bins) {
      const found = findExecutable(bin, env, {
        platform,
        includeDefaultDirs: options.includeDefaultDirs,
      });
      if (found) {
        detected[mgr] = found;
        break;
      }
    }
  }
  return detected;
}

function detectToolBinary(toolId, env = process.env, options = {}) {
  const spec = TOOL_CATALOG[toolId];
  if (!spec) return null;
  const platform = normalizePlatform(options.platform || process.platform);
  for (const bin of spec.binaries) {
    const found = findExecutable(bin, env, {
      platform,
      includeDefaultDirs: options.includeDefaultDirs,
    });
    if (!found) continue;
    // On Linux, /usr/bin/sg is shadow-utils (setgroup), NOT ast-grep; verify identity on Linux hosts.
    if (
      toolId === 'ast-grep'
      && bin === 'sg'
      && process.platform === 'linux'
      && platform === 'linux'
      && options.verifySg !== false
      && !isVerifiedAstGrepSgBinary(found, env, options.spawnFn || spawnSync)
    ) {
      continue;
    }
    return found;
  }
  return null;
}

function selectTargetTools({ tools = [], categories = [] } = {}) {
  const allIds = Object.keys(TOOL_CATALOG);

  const normalizedCategories = Array.isArray(categories)
    ? categories.map((c) => String(c || '').trim().toLowerCase()).filter(Boolean)
    : [];
  const wantedCats = new Set();
  for (const cat of normalizedCategories) {
    if (!VALID_CATEGORIES.has(cat)) {
      throw createCliError(
        `Unknown category "${cat}". Valid categories: bench, lint, rust, profile, all`,
        2
      );
    }
    wantedCats.add(cat);
  }

  const normalizedTools = Array.isArray(tools)
    ? tools.map((t) => String(t || '').trim().toLowerCase()).filter(Boolean)
    : [];
  if (normalizedTools.length > 0) {
    const unknown = normalizedTools.filter((id) => !TOOL_CATALOG[id]);
    if (unknown.length > 0) {
      throw createCliError(
        `Unknown tool ID(s): ${unknown.join(', ')}. Valid IDs: ${allIds.join(', ')}`,
        2
      );
    }
    const deduped = [...new Set(normalizedTools)];
    if (wantedCats.size > 0 && !wantedCats.has('all')) {
      return deduped.filter((id) => wantedCats.has(TOOL_CATALOG[id].category));
    }
    return deduped;
  }

  if (wantedCats.size === 0 || wantedCats.has('all')) {
    return allIds;
  }
  return allIds.filter((id) => wantedCats.has(TOOL_CATALOG[id].category));
}

function resolveInstallCommand(toolId, {
  platform = process.platform,
  managers = {},
  noSudo = false,
  isRoot = (typeof process.getuid === 'function' ? process.getuid() === 0 : false),
} = {}) {
  const plat = normalizePlatform(platform);
  const recipe = TOOL_INSTALL_RECIPES[toolId];
  if (!recipe) return null;
  const strategies = recipe[plat] || [];
  let skippedRootOnly = false;

  for (const strat of strategies) {
    const mgrBin = managers[strat.manager];
    if (!mgrBin) continue;

    if (strat.needsRoot && plat === 'linux') {
      if (noSudo) {
        skippedRootOnly = true;
        continue;
      }
      if (!isRoot) {
        if (!managers.sudo) {
          skippedRootOnly = true;
          continue;
        }
        return {
          manager: strat.manager,
          binary: managers.sudo,
          args: [mgrBin, ...strat.args],
          display: `sudo ${path.basename(mgrBin)} ${strat.args.join(' ')}`,
          note: strat.note || null,
          homepage: recipe.homepage,
        };
      }
    }

    return {
      manager: strat.manager,
      binary: mgrBin,
      args: [...strat.args],
      display: `${path.basename(mgrBin)} ${strat.args.join(' ')}`,
      note: strat.note || null,
      homepage: recipe.homepage,
    };
  }

  const customManualNote = recipe.manualNotes && recipe.manualNotes[plat];
  const fallbackNote = customManualNote
    || (skippedRootOnly
      ? `Skipped Linux root package manager(s) (${noSudo ? '--no-sudo set' : 'sudo not found on PATH'}) and no user-space manager found for ${toolId}. Install manually: ${recipe.homepage}`
      : `No supported package manager found on PATH for ${toolId} on ${plat}. Install manually: ${recipe.homepage}`);

  return {
    manager: null,
    binary: null,
    args: [],
    display: null,
    note: fallbackNote,
    homepage: recipe.homepage,
    suggestedManagers: [...new Set(strategies.map((s) => s.manager))],
  };
}

function buildInstallPlan(options = {}) {
  const env = options.env || process.env;
  const platform = normalizePlatform(options.platform || process.platform);
  const managers = options.managers || detectPackageManagers(env, {
    platform,
    includeDefaultDirs: options.includeDefaultDirs,
  });
  const selectedIds = selectTargetTools({
    tools: options.tools || [],
    categories: options.categories || [],
  });
  const noSudo = Boolean(options.noSudo);
  const isRoot = typeof options.isRoot === 'boolean'
    ? options.isRoot
    : (typeof process.getuid === 'function' ? process.getuid() === 0 : false);
  const graphOwner = selectedIds.includes('crew-graph')
    ? readGraphOwner({ env, crewConfigDir: options.crewConfigDir })
    : { exists: false, owner: null, ownedByFlashmob: false };

  const items = selectedIds.map((id) => {
    const spec = TOOL_CATALOG[id];
    const installedPath = options.skipDetectInstalled
      ? null
      : detectToolBinary(id, env, {
        platform,
        includeDefaultDirs: options.includeDefaultDirs,
        verifySg: options.verifySg,
        spawnFn: options.spawnFn,
      });
    if (id === 'crew-graph' && graphOwner.ownedByFlashmob) {
      return {
        id,
        category: spec.category,
        binaries: [...spec.binaries],
        installed: Boolean(installedPath),
        installedPath: installedPath || null,
        managedBy: FLASHMOB_OWNER,
        action: 'managed-by-crew-flashmob',
        manager: null,
        binary: null,
        args: [],
        command: 'crew-flashmob graph refresh',
        note: 'Managed by crew-flashmob ($CREW_CONFIG_DIR/graph-owner.json); run `crew-flashmob graph refresh` or `crew-flashmob graph build`.',
        homepage: CREW_GRAPH_REPO_URL,
        suggestedManagers: [],
      };
    }
    const plan = resolveInstallCommand(id, { platform, managers, noSudo, isRoot });
    return {
      id,
      category: spec.category,
      binaries: [...spec.binaries],
      installed: Boolean(installedPath),
      installedPath: installedPath || null,
      action: installedPath
        ? 'already-installed'
        : (plan && plan.binary ? 'install' : 'manual-required'),
      manager: plan ? plan.manager : null,
      binary: plan ? plan.binary : null,
      args: plan ? plan.args : [],
      command: plan ? plan.display : null,
      note: plan ? plan.note : null,
      homepage: plan ? plan.homepage : null,
      suggestedManagers: (plan && plan.suggestedManagers) || [],
    };
  });

  return {
    platform,
    noSudo,
    managers: Object.keys(managers).sort(),
    graphOwner: graphOwner.owner || null,
    totalSelected: items.length,
    alreadyInstalled: items.filter((i) => i.action === 'already-installed').length,
    toInstall: items.filter((i) => i.action === 'install').length,
    deferredToOwner: items.filter((i) => i.action === 'managed-by-crew-flashmob').length,
    manualRequired: items.filter((i) => i.action === 'manual-required').length,
    items,
  };
}

function resolveWindowsSafeInvocation(binary, args = [], env = process.env, options = {}) {
  if (typeof binary !== 'string' || binary.trim().length === 0 || CONTROL_CHAR_RE.test(binary)) {
    throw new Error('Invalid command binary: expected non-empty string without control characters');
  }
  if (!Array.isArray(args)) {
    throw new Error('Invalid command arguments: expected array');
  }
  for (let i = 0; i < args.length; i += 1) {
    if (typeof args[i] !== 'string' || CONTROL_CHAR_RE.test(args[i])) {
      throw new Error(`Invalid command argument[${i}]: expected string without control characters`);
    }
  }

  const platform = normalizePlatform(options.platform || process.platform);
  if (platform !== 'win32') {
    return { binary, args: [...args], windowsVerbatimArguments: false };
  }

  const lower = binary.toLowerCase();
  if (!lower.endsWith('.cmd') && !lower.endsWith('.bat')) {
    return { binary, args: [...args], windowsVerbatimArguments: false };
  }

  // Validate binary path and every argument fail-closed before invoking a Windows batch shim.
  assertSafeWindowsCmdArg(binary, 'Windows command path');
  for (let i = 0; i < args.length; i += 1) {
    assertSafeWindowsCmdArg(args[i], `Windows command argument[${i}]`);
  }

  // Prefer a non-symlink sibling .ps1 executed directly by pwsh/powershell (shell: false).
  const siblingPs1 = binary.slice(0, -4) + '.ps1';
  let hasRegularPs1 = false;
  try {
    const st = fs.lstatSync(siblingPs1);
    hasRegularPs1 = !st.isSymbolicLink() && st.isFile();
  } catch {
    hasRegularPs1 = false;
  }
  if (hasRegularPs1) {
    const pwsh = findExecutable('pwsh', env, { platform })
      || findExecutable('powershell', env, { platform })
      || 'powershell.exe';
    return {
      binary: pwsh,
      args: ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', siblingPs1, ...args],
      windowsVerbatimArguments: false,
    };
  }

  // Fallback for .cmd/.bat shims without a sibling .ps1: validated argv passed via ComSpec with shell: false.
  const comspec = (env && (env.ComSpec || env.COMSPEC)) || 'cmd.exe';
  const commandLine = '"' + [binary, ...args].map((s) => '"' + s + '"').join(' ') + '"';
  return {
    binary: comspec,
    args: ['/d', '/s', '/c', commandLine],
    windowsVerbatimArguments: true,
  };
}

function executeInstallPlan(plan, options = {}) {
  const dryRun = Boolean(options.dryRun);
  const env = scrubChildEnv(options.env || process.env);
  const spawnFn = options.spawnFn || spawnSync;
  const failFast = Boolean(options.failFast);
  const timeoutMs = Math.max(10000, Number(options.timeoutMs) || 300000);
  const onProgress = typeof options.onProgress === 'function' ? options.onProgress : null;

  const results = [];
  for (const item of plan.items || []) {
    if (item.action === 'managed-by-crew-flashmob') {
      const rec = { ...item, status: 'deferred-to-crew-flashmob', ok: true };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }
    if (item.action === 'already-installed') {
      const rec = { ...item, status: 'skipped-installed', ok: true };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }
    if (item.action === 'manual-required' || !item.binary) {
      const rec = { ...item, status: 'manual-required', ok: false };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }
    if (dryRun) {
      const rec = { ...item, status: 'would-install', ok: true };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }

    let inv;
    try {
      inv = resolveWindowsSafeInvocation(item.binary, item.args, env, { platform: plan.platform });
    } catch (err) {
      const rec = {
        ...item,
        status: 'failed',
        ok: false,
        exitCode: -1,
        error: err && err.message ? err.message : String(err),
      };
      results.push(rec);
      if (onProgress) onProgress(rec);
      if (failFast) break;
      continue;
    }

    const spawnOpts = {
      env,
      encoding: 'utf8',
      timeout: timeoutMs,
      shell: false,
      stdio: options.inheritStdio ? 'inherit' : ['ignore', 'pipe', 'pipe'],
      ...(inv.windowsVerbatimArguments ? { windowsVerbatimArguments: true } : {}),
    };
    const res = spawnFn(inv.binary, inv.args, spawnOpts);
    const ok = Boolean(res && !res.error && res.status === 0);
    const rec = {
      ...item,
      status: ok ? 'installed' : 'failed',
      ok,
      exitCode: res && typeof res.status === 'number' ? res.status : -1,
      error: res && res.error
        ? res.error.message
        : (!ok ? String((res && (res.stderr || res.stdout)) || '').trim().slice(0, 400) : null),
    };
    results.push(rec);
    if (onProgress) onProgress(rec);
    if (!ok && failFast) break;
  }

  return {
    platform: plan.platform,
    dryRun,
    noSudo: Boolean(plan.noSudo),
    managers: plan.managers,
    summary: {
      total: plan.totalSelected,
      alreadyInstalled: plan.alreadyInstalled,
      installed: results.filter((r) => r.status === 'installed').length,
      wouldInstall: results.filter((r) => r.status === 'would-install').length,
      deferredToOwner: results.filter((r) => r.status === 'deferred-to-crew-flashmob').length,
      failed: results.filter((r) => r.status === 'failed').length,
      manualRequired: results.filter((r) => r.status === 'manual-required').length,
    },
    results,
  };
}

function formatJsonReport(report, options = {}) {
  const maxBytes = Math.max(512, Number(options.maxBytes) || MAX_JSON_REPORT_BYTES);
  const byteLen = (str) => Buffer.byteLength(str, 'utf8');

  const compactFull = `${JSON.stringify(report)}\n`;
  if (byteLen(compactFull) <= maxBytes) return compactFull;

  // Step 1: Slim verbose per-tool fields while keeping status, manager, and display command.
  const slim = {
    platform: report.platform,
    dryRun: Boolean(report.dryRun),
    noSudo: Boolean(report.noSudo),
    managers: report.managers,
    summary: report.summary,
    results: (report.results || []).map((r) => ({
      id: r.id,
      category: r.category,
      installed: Boolean(r.installed),
      action: r.action,
      status: r.status,
      ok: Boolean(r.ok),
      ...(r.manager ? { manager: r.manager } : {}),
      ...(r.managedBy ? { managedBy: r.managedBy } : {}),
      ...(r.command && !r.installed ? { command: r.command } : {}),
      ...(r.error ? { error: String(r.error).slice(0, 120) } : {}),
    })),
  };

  let out = `${JSON.stringify(slim)}\n`;
  if (byteLen(out) <= maxBytes) return out;

  // Step 2: Minimal per-tool summary.
  slim.results = (report.results || []).map((r) => ({
    id: r.id,
    category: r.category,
    installed: Boolean(r.installed),
    status: r.status,
    ok: Boolean(r.ok),
  }));
  out = `${JSON.stringify(slim)}\n`;
  if (byteLen(out) <= maxBytes) return out;

  // Step 3: Defensive hard-cap trim preserving summary via O(N log N) binary search.
  slim.truncated = true;
  const fullResults = slim.results;
  let lo = 0;
  let hi = fullResults.length;
  let bestOut = null;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    slim.results = fullResults.slice(0, mid);
    const candidate = `${JSON.stringify(slim)}\n`;
    if (byteLen(candidate) <= maxBytes) {
      bestOut = candidate;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  if (bestOut !== null) return bestOut;

  return `${JSON.stringify({
    platform: report.platform,
    dryRun: Boolean(report.dryRun),
    summary: report.summary,
    truncated: true,
  })}\n`;
}

function splitCsvOption(rawValue, flagName) {
  if (typeof rawValue !== 'string' || rawValue.trim().length === 0) {
    throw createCliError(`Missing value for ${flagName}`, 2);
  }
  const parts = rawValue
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  if (parts.length === 0) {
    throw createCliError(`Empty value for ${flagName}`, 2);
  }
  return parts;
}

function parseCliArgs(argv = []) {
  const opts = {
    dryRun: false,
    checkOnly: false,
    list: false,
    json: false,
    noSudo: false,
    failFast: false,
    help: false,
    platform: null,
    categories: [],
    tools: [],
  };

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--dry-run') {
      opts.dryRun = true;
    } else if (a === '--check') {
      opts.checkOnly = true;
      opts.dryRun = true;
    } else if (a === '--list') {
      opts.checkOnly = true;
      opts.list = true;
      opts.dryRun = true;
    } else if (a === '--json') {
      opts.json = true;
    } else if (a === '--no-sudo') {
      opts.noSudo = true;
    } else if (a === '--fail-fast') {
      opts.failFast = true;
    } else if (a === '-h' || a === '--help') {
      opts.help = true;
    } else if (a === '--platform') {
      const next = argv[i + 1];
      if (!next || next.startsWith('-')) {
        throw createCliError('Missing value for --platform (expected darwin, linux, or win32)', 2);
      }
      opts.platform = next;
      i += 1;
    } else if (a.startsWith('--platform=')) {
      const val = a.slice('--platform='.length).trim();
      if (!val) {
        throw createCliError('Missing value for --platform (expected darwin, linux, or win32)', 2);
      }
      opts.platform = val;
    } else if (a === '--category' || a === '--categories') {
      const next = argv[i + 1];
      if (!next || next.startsWith('-')) {
        throw createCliError(`Missing value for ${a}`, 2);
      }
      opts.categories.push(...splitCsvOption(next, a));
      i += 1;
    } else if (a.startsWith('--category=') || a.startsWith('--categories=')) {
      const flag = a.slice(0, a.indexOf('='));
      const val = a.slice(a.indexOf('=') + 1);
      opts.categories.push(...splitCsvOption(val, flag));
    } else if (a === '--tool' || a === '--tools') {
      const next = argv[i + 1];
      if (!next || next.startsWith('-')) {
        throw createCliError(`Missing value for ${a}`, 2);
      }
      opts.tools.push(...splitCsvOption(next, a));
      i += 1;
    } else if (a.startsWith('--tool=') || a.startsWith('--tools=')) {
      const flag = a.slice(0, a.indexOf('='));
      const val = a.slice(a.indexOf('=') + 1);
      opts.tools.push(...splitCsvOption(val, flag));
    } else {
      throw createCliError(`Unknown option: ${a}`, 2);
    }
  }
  return opts;
}

function printUsage() {
  console.log([
    'NeckBeard Cross-Platform Safe Local CLI Tool Installer (macOS / Linux / Windows)',
    '',
    'Usage: node scripts/install-tools.js [options]  (or: npm run install:tools -- [options])',
    '',
    'Options:',
    '  --check                         Check installed vs. missing status without mutating anything',
    '  --list                          List all 13 cataloged tools with status and planned commands',
    '  --dry-run                       Preview exact install plan without executing subprocesses',
    '  --category <csv>                Filter by category: bench,lint,rust,profile,graph,all',
    '  --tools <csv>                   Install/check specific tool IDs only (comma-separated)',
    '  --platform <darwin|linux|win32> Override OS target for --check/--dry-run inspection',
    '  --no-sudo                       Skip Linux root package managers (apt, dnf, pacman)',
    '  --fail-fast                     Stop on first install failure (default: continue remaining)',
    '  --json                          Output compact deterministic JSON summary (<= 8 KiB)',
    '  -h, --help                      Show this help text',
    '',
    'Supported tools (13):',
    '  bench:   hyperfine, oha, k6',
    '  lint:    ast-grep, shellcheck, biome, ruff',
    '  rust:    cargo-mutants, cargo-audit, cargo-deny',
    '  profile: samply, inferno',
    '  graph:   crew-graph (yields to crew-flashmob when $CREW_CONFIG_DIR/graph-owner.json claims ownership)',
    '',
    'Note: NeckBeard NEVER auto-installs tools from hooks, install-all.js, or engine checks.',
  ].join('\n'));
}

function main(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseCliArgs(argv);
  } catch (err) {
    console.error(`[neckbeard-install-tools] ${err.message}`);
    process.exit(err && typeof err.exitCode === 'number' ? err.exitCode : 2);
  }

  if (opts.help) {
    printUsage();
    process.exit(0);
  }

  let plan;
  try {
    plan = buildInstallPlan({
      platform: opts.platform || process.platform,
      categories: opts.categories,
      tools: opts.tools,
      noSudo: opts.noSudo,
    });
  } catch (err) {
    console.error(`[neckbeard-install-tools] ${err.message}`);
    process.exit(err && typeof err.exitCode === 'number' ? err.exitCode : 2);
  }

  if (!opts.json) {
    console.log(
      `NeckBeard Tool Installer (${plan.platform}${plan.noSudo ? ', no-sudo' : ''}) — detected package managers: ${plan.managers.join(', ') || 'none'}`
    );
  }

  const report = executeInstallPlan(plan, {
    dryRun: opts.dryRun,
    failFast: opts.failFast,
    inheritStdio: !opts.json && !opts.dryRun,
    onProgress: (rec) => {
      if (opts.json) return;
      if (rec.status === 'deferred-to-crew-flashmob') {
        console.log(`  [owner]   ${rec.id.padEnd(14)} (${rec.category.padEnd(7)}) managed by crew-flashmob ($CREW_CONFIG_DIR/graph-owner.json)`);
      } else if (rec.status === 'skipped-installed') {
        console.log(`  [ok]      ${rec.id.padEnd(14)} (${rec.category.padEnd(7)}) already installed at ${rec.installedPath}`);
      } else if (rec.status === 'would-install') {
        console.log(`  [plan]    ${rec.id.padEnd(14)} (${rec.category.padEnd(7)}) -> ${rec.command}`);
      } else if (rec.status === 'installed') {
        console.log(`  [added]   ${rec.id.padEnd(14)} (${rec.category.padEnd(7)}) installed via ${rec.manager}`);
      } else if (rec.status === 'manual-required') {
        console.log(`  [manual]  ${rec.id.padEnd(14)} (${rec.category.padEnd(7)}) ${rec.note}`);
      } else {
        console.log(`  [failed]  ${rec.id.padEnd(14)} (${rec.category.padEnd(7)}) ${rec.command} -> ${rec.error || `exit ${rec.exitCode}`}`);
      }
    },
  });

  if (opts.json) {
    process.stdout.write(formatJsonReport(report, { maxBytes: MAX_JSON_REPORT_BYTES }));
  } else {
    const s = report.summary;
    console.log('');
    console.log(
      `Summary: total=${s.total} installed=${s.alreadyInstalled + s.installed} `
      + (opts.dryRun ? `wouldInstall=${s.wouldInstall} ` : `newlyInstalled=${s.installed} failed=${s.failed} `)
      + `manualRequired=${s.manualRequired}`
    );
    if (!opts.dryRun && s.installed > 0) {
      const hint = plan.platform === 'win32'
        ? 'Ensure %USERPROFILE%\\.cargo\\bin, %USERPROFILE%\\.local\\bin, and %USERPROFILE%\\scoop\\shims are on PATH.'
        : 'Ensure ~/.cargo/bin and ~/.local/bin are on PATH, then run `node scripts/install-tools.js --check` to verify.';
      console.log(`Tip: ${hint}`);
    }
  }

  if (!opts.dryRun && report.summary.failed > 0) {
    process.exit(1);
  }
}

if (require.main === module) {
  main();
}

module.exports = {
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
  detectToolBinary,
  normalizePlatform,
  selectTargetTools,
  resolveInstallCommand,
  resolveWindowsSafeInvocation,
  buildInstallPlan,
  executeInstallPlan,
  formatJsonReport,
  parseCliArgs,
  printUsage,
};
