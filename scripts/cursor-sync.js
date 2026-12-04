'use strict';
// Cross-platform Cursor IDE / CLI sync helper (scripts/cursor-sync.js).
// Zero external dependencies, zero shell interpolation, fail-closed symlink checks,
// and idempotent multi-persona merging into ~/.cursor/hooks.json.

const fs = require('fs');
const os = require('os');
const path = require('path');
const {
  assertNotSymlinkIfExists,
  assertNoAncestorSymlinks,
  assertNoSymlinksInTree,
  readRegularFileBounded,
  readJsonObjectBounded,
  isPlainObject,
  writeAtomicNoFollow,
  copyTreeSafe,
  filterWindowsPathext,
} = require('../lib/fs-safe');

const MAX_PATH_ENTRIES = 128;
const MAX_SYNC_FILE_BYTES = 1024 * 1024;
const MAX_HOOKS_JSON_BYTES = 1024 * 1024;
const UNSAFE_ADAPTER_PATH_RE = /["$`\x00-\x1f\x7f;|&<>%^!]/;

const CURSOR_EVENTS = [
  { event: 'sessionStart' },
  { event: 'subagentStart' },
  { event: 'beforeSubmitPrompt' },
  { event: 'preToolUse', matcher: 'Write|Edit|MultiEdit|StrReplace|Shell|Bash' },
];

function assertSafeAdapterPath(adapterPath) {
  if (typeof adapterPath !== 'string' || !adapterPath.trim()) {
    throw new Error('Invalid Cursor hook adapter path: expected a non-empty path');
  }
  if (UNSAFE_ADAPTER_PATH_RE.test(adapterPath) || adapterPath.endsWith('\\')) {
    throw new Error('Unsafe Cursor hook adapter path: contains forbidden shell metacharacters or control characters');
  }
  return adapterPath;
}

function createPluginSyncFilter(rootDir) {
  const resolvedRoot = path.resolve(rootDir);
  return (srcPath) => {
    const base = path.basename(srcPath);
    if (base === '.DS_Store') return false;
    const rel = path.relative(resolvedRoot, path.resolve(srcPath)).split(path.sep).join('/');
    if (!rel || rel.startsWith('..')) return true;
    if (rel === '.crew/flashmob' || rel.startsWith('.crew/flashmob/')) return false;
    if (rel === '.github/workflows' || rel.startsWith('.github/workflows/')) return false;
    if (rel.startsWith('assets/') && rel.toLowerCase().endsWith('.png')) return false;
    return true;
  };
}

function resolveCursorRoot(home, env = process.env) {
  if (env && env.CURSOR_CONFIG_DIR && String(env.CURSOR_CONFIG_DIR).trim()) {
    return path.resolve(String(env.CURSOR_CONFIG_DIR).trim());
  }
  return path.join(home || os.homedir(), '.cursor');
}

function findCursorBinary(env = process.env) {
  const isWin = process.platform === 'win32';
  const home = (env && (env.HOME || env.USERPROFILE)) || os.homedir();
  const pathSep = isWin ? ';' : ':';
  const rawDirs = String((env && env.PATH) || '')
    .split(pathSep)
    .filter(Boolean)
    .slice(0, MAX_PATH_ENTRIES);
  const extraDirs = isWin
    ? [path.join(home, 'AppData', 'Local', 'Programs', 'cursor', 'resources', 'app', 'bin')]
    : ['/usr/local/bin', '/opt/homebrew/bin', path.join(home, '.local', 'bin')];
  const dirs = [...new Set([...rawDirs, ...extraDirs])];
  const winExts = isWin ? filterWindowsPathext(env && env.PATHEXT) : [''];
  const baseNames = ['cursor', 'cursor-agent'];
  const names = isWin
    ? baseNames.flatMap((base) => winExts.map((ext) => `${base}${ext}`))
    : baseNames;

  for (const dir of dirs) {
    for (const name of names) {
      const candidate = path.join(dir, name);
      try {
        if (!fs.statSync(candidate).isFile()) continue;
        if (!isWin) {
          fs.accessSync(candidate, fs.constants.X_OK);
        }
        return candidate;
      } catch {
        /* next */
      }
    }
  }
  return null;
}

function mergeCursorHooksJson(existing, pluginId, pluginDir) {
  if (existing !== undefined && existing !== null && !isPlainObject(existing)) {
    throw new Error('Invalid Cursor hooks.json: expected a JSON object');
  }
  const base = existing ? { ...existing } : {};
  if (base.hooks !== undefined && !isPlainObject(base.hooks)) {
    throw new Error('Invalid Cursor hooks.json: expected "hooks" to be a plain object');
  }
  base.version = 1;
  const hooks = base.hooks ? { ...base.hooks } : {};
  const adapterPath = assertSafeAdapterPath(path.join(pluginDir, 'hooks', 'cursor-adapter.js'));
  const marker = `/${pluginId}/hooks/cursor-adapter.js`;
  const winMarker = `\\${pluginId}\\hooks\\cursor-adapter.js`;

  for (const spec of CURSOR_EVENTS) {
    const prev = Array.isArray(hooks[spec.event]) ? hooks[spec.event] : [];
    const filtered = prev.filter((item) => {
      if (!item || typeof item !== 'object') return true;
      const cmd = String(item.command || '');
      return !cmd.includes(marker) && !cmd.includes(winMarker) && item._crewPersona !== pluginId;
    });
    const entry = {
      command: `node "${adapterPath}" ${spec.event}`,
      timeout: 10,
    };
    if (spec.matcher) entry.matcher = spec.matcher;
    filtered.push(entry);
    hooks[spec.event] = filtered;
  }

  base.hooks = hooks;
  return base;
}

function syncCursorHarness({ rootDir, pluginId, version, env = process.env, home, dryRun = false, syncItems = [] }) {
  const resolvedHome = home || (env && (env.HOME || env.USERPROFILE)) || os.homedir();
  const cursorRoot = resolveCursorRoot(resolvedHome, env);
  const binPath = findCursorBinary(env);

  // Fail closed on symlinked ancestors or cursorRoot itself (including dangling symlinks).
  assertNoAncestorSymlinks(cursorRoot, 'cursor config dir');
  const cursorRootStat = assertNotSymlinkIfExists(cursorRoot, 'cursor config dir');
  if (cursorRootStat && !cursorRootStat.isDirectory()) {
    throw new Error(`Expected directory at cursor config dir: ${cursorRoot}`);
  }
  const hasDir = Boolean(cursorRootStat);

  if (!binPath && !hasDir) {
    return {
      harness: 'Cursor',
      id: 'cursor',
      detected: false,
      status: 'skipped',
      pruned: [],
      targets: [],
      copiedCount: 0,
      action: 'skipped (not installed)',
    };
  }

  if (dryRun) {
    return {
      harness: 'Cursor',
      id: 'cursor',
      detected: true,
      binary: binPath || cursorRoot,
      status: 'would-sync',
      pruned: [],
      targets: [cursorRoot],
      copiedCount: 0,
      action: `would sync plugin, rules, skills, agents & hooks -> v${version}`,
    };
  }

  fs.mkdirSync(cursorRoot, { recursive: true });

  const pluginsDir = path.join(cursorRoot, 'plugins');
  const pluginDest = path.join(pluginsDir, pluginId);
  assertNoAncestorSymlinks(pluginDest, 'cursor plugin dir', cursorRoot);
  assertNoSymlinksInTree(pluginDest, 'cursor plugin dir');

  const items = syncItems.length > 0
    ? syncItems
    : ['AGENTS.md', 'README.md', 'package.json', 'crew-persona.json', 'lib', '.cursor-plugin', 'rules', 'skills', 'agents', 'hooks', 'assets'];
  copyTreeSafe(rootDir, pluginDest, {
    items,
    filter: createPluginSyncFilter(rootDir),
    label: 'cursor plugin dir',
    stopDir: cursorRoot,
  });

  // Sync skills into ~/.cursor/skills/<skill-name>
  const srcSkills = path.join(rootDir, 'skills');
  if (fs.existsSync(srcSkills)) {
    const destSkills = path.join(cursorRoot, 'skills');
    assertNoAncestorSymlinks(destSkills, 'cursor skills dir', cursorRoot);
    assertNotSymlinkIfExists(destSkills, 'cursor skills dir');
    fs.mkdirSync(destSkills, { recursive: true });
    for (const ent of fs.readdirSync(srcSkills, { withFileTypes: true })) {
      if (!ent.isDirectory()) continue;
      const skillSrc = path.join(srcSkills, ent.name);
      if (!fs.existsSync(path.join(skillSrc, 'SKILL.md'))) continue;
      const target = path.join(destSkills, ent.name);
      copyTreeSafe(skillSrc, target, {
        filter: (srcPath) => path.basename(srcPath) !== '.DS_Store',
        label: `cursor skill ${ent.name}`,
        stopDir: cursorRoot,
      });
    }
  }

  // Sync agents into ~/.cursor/agents/
  const srcAgents = path.join(rootDir, 'agents');
  if (fs.existsSync(srcAgents)) {
    const destAgents = path.join(cursorRoot, 'agents');
    assertNoAncestorSymlinks(destAgents, 'cursor agents dir', cursorRoot);
    assertNotSymlinkIfExists(destAgents, 'cursor agents dir');
    fs.mkdirSync(destAgents, { recursive: true });
    for (const ent of fs.readdirSync(srcAgents, { withFileTypes: true })) {
      if (!ent.isFile() || !ent.name.endsWith('.md')) continue;
      const srcFile = path.join(srcAgents, ent.name);
      const target = path.join(destAgents, ent.name);
      const content = readRegularFileBounded(srcFile, MAX_SYNC_FILE_BYTES, `source agent ${ent.name}`, rootDir);
      writeAtomicNoFollow(target, content, `cursor agent ${ent.name}`, 0o644, cursorRoot);
    }
  }

  // Sync Cursor MDC rule into ~/.cursor/rules/<pluginId>.mdc
  const srcRules = path.join(rootDir, 'rules');
  if (fs.existsSync(srcRules)) {
    const destRules = path.join(cursorRoot, 'rules');
    assertNoAncestorSymlinks(destRules, 'cursor rules dir', cursorRoot);
    assertNotSymlinkIfExists(destRules, 'cursor rules dir');
    fs.mkdirSync(destRules, { recursive: true });
    for (const ent of fs.readdirSync(srcRules, { withFileTypes: true })) {
      if (!ent.isFile() || !ent.name.endsWith('.mdc')) continue;
      const srcFile = path.join(srcRules, ent.name);
      const target = path.join(destRules, ent.name);
      const content = readRegularFileBounded(srcFile, MAX_SYNC_FILE_BYTES, `source rule ${ent.name}`, rootDir);
      writeAtomicNoFollow(target, content, `cursor rule ${ent.name}`, 0o644, cursorRoot);
    }
  }

  // Idempotently merge Cursor hooks into ~/.cursor/hooks.json (preserving sibling personas & user hooks).
  // Fail closed if existing hooks.json is corrupt or has an invalid schema so we never clobber user hooks.
  const hooksFile = path.join(cursorRoot, 'hooks.json');
  const hooksStat = assertNotSymlinkIfExists(hooksFile, 'Cursor hooks.json');
  let existingHooks = {};
  if (hooksStat !== null) {
    existingHooks = readJsonObjectBounded(hooksFile, MAX_HOOKS_JSON_BYTES, 'Cursor hooks.json', cursorRoot);
    if (existingHooks.hooks !== undefined && !isPlainObject(existingHooks.hooks)) {
      throw new Error('Invalid Cursor hooks.json: expected "hooks" to be a plain object');
    }
  }
  const mergedHooks = mergeCursorHooksJson(existingHooks, pluginId, pluginDest);
  writeAtomicNoFollow(
    hooksFile,
    JSON.stringify(mergedHooks, null, 2) + '\n',
    'Cursor hooks.json',
    0o600,
    cursorRoot
  );

  return {
    harness: 'Cursor',
    id: 'cursor',
    detected: true,
    binary: binPath || cursorRoot,
    status: 'synced',
    pruned: [],
    targets: [pluginDest],
    copiedCount: items.length,
    action: `synced plugin, rules, skills, agents & hooks -> v${version}`,
  };
}

module.exports = {
  CURSOR_EVENTS,
  assertSafeAdapterPath,
  resolveCursorRoot,
  findCursorBinary,
  mergeCursorHooksJson,
  syncCursorHarness,
};
