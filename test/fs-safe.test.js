'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const {
  DARWIN_SYSTEM_SYMLINKS,
  ALLOWED_WIN_PATHEXT,
  assertNonEmptyPath,
  assertNotSymlinkIfExists,
  assertNoAncestorSymlinks,
  assertNoSymlinksInTree,
  readRegularFileBounded,
  isPlainObject,
  readJsonObjectBounded,
  writeAtomicNoFollow,
  appendNoFollow,
  copyTreeSafe,
  filterWindowsPathext,
  assertSafeWindowsCmdArg,
  formatWindowsCmdShim,
  getHomeDir,
  resolveCrewConfigDir,
} = require('../lib/fs-safe');

function makeScratchDir(prefix = 'nb-fs-safe-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function cleanupDir(dir) {
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {
    // ignore cleanup failures in tests
  }
}

test('constants and basic validation helpers', () => {
  assert.ok(DARWIN_SYSTEM_SYMLINKS instanceof Set);
  assert.equal(DARWIN_SYSTEM_SYMLINKS.has('/var'), true);
  assert.equal(DARWIN_SYSTEM_SYMLINKS.has('/tmp'), true);
  assert.equal(DARWIN_SYSTEM_SYMLINKS.has('/etc'), true);

  assert.deepEqual([...ALLOWED_WIN_PATHEXT], ['.exe', '.cmd', '.bat', '.com']);
  assert.equal(ALLOWED_WIN_PATHEXT.includes('.ps1'), false);
  assert.equal(ALLOWED_WIN_PATHEXT.includes('.vbs'), false);
  assert.equal(ALLOWED_WIN_PATHEXT.includes('.js'), false);

  assert.equal(assertNonEmptyPath('/a/b'), '/a/b');
  for (const bad of ['', '   ', null, undefined, 123, {}, '/bad\0path']) {
    assert.throws(() => assertNonEmptyPath(bad, 'test path'), /Invalid test path/);
  }

  assert.equal(isPlainObject({}), true);
  assert.equal(isPlainObject({ a: 1 }), true);
  assert.equal(isPlainObject(null), false);
  assert.equal(isPlainObject([]), false);
  assert.equal(isPlainObject('str'), false);
  assert.equal(isPlainObject(42), false);
  assert.equal(isPlainObject(undefined), false);
});

test('symlink guards reject ancestor, leaf, dangling, and nested tree symlinks', () => {
  const tmp = makeScratchDir();
  try {
    const realDir = path.join(tmp, 'real');
    const otherDir = path.join(tmp, 'other');
    fs.mkdirSync(realDir, { recursive: true });
    fs.mkdirSync(otherDir, { recursive: true });

    const realFile = path.join(realDir, 'file.txt');
    fs.writeFileSync(realFile, 'ok', 'utf8');

    // Non-existent path returns null from assertNotSymlinkIfExists & assertNoSymlinksInTree
    assert.equal(assertNotSymlinkIfExists(path.join(tmp, 'missing.txt')), null);
    assert.equal(assertNoSymlinksInTree(path.join(tmp, 'missing-dir')), null);

    // Clean paths pass
    assert.ok(assertNotSymlinkIfExists(realFile).isFile());
    assert.equal(assertNoAncestorSymlinks(realFile, 'real file', tmp), path.resolve(realFile));
    assert.ok(assertNoSymlinksInTree(realDir, 'real dir').isDirectory());

    // Leaf symlink
    const leafLink = path.join(tmp, 'leaf-link.txt');
    fs.symlinkSync(realFile, leafLink);
    assert.throws(() => assertNotSymlinkIfExists(leafLink, 'leaf'), /Refusing symlink at leaf/);
    assert.throws(() => assertNoAncestorSymlinks(leafLink, 'leaf', tmp), /Refusing symlink at leaf/);

    // Dangling symlink (both leaf and ancestor)
    const danglingLink = path.join(tmp, 'dangling-link');
    fs.symlinkSync(path.join(tmp, 'does-not-exist-target'), danglingLink);
    assert.throws(() => assertNotSymlinkIfExists(danglingLink, 'dangling'), /Refusing symlink at dangling/);
    assert.throws(() => assertNoAncestorSymlinks(danglingLink, 'dangling', tmp), /Refusing symlink at dangling/);
    assert.throws(
      () => assertNoAncestorSymlinks(path.join(danglingLink, 'child.txt'), 'under dangling', tmp),
      /Refusing symlink at under dangling ancestor/
    );

    // Ancestor symlink
    const dirLink = path.join(tmp, 'dir-link');
    fs.symlinkSync(otherDir, dirLink);
    assert.throws(
      () => assertNoAncestorSymlinks(path.join(dirLink, 'nested', 'file.txt'), 'nested file', tmp),
      /Refusing symlink at nested file ancestor/
    );

    // Nested symlink inside a directory tree
    const treeRoot = path.join(tmp, 'tree');
    const nestedDir = path.join(treeRoot, 'a', 'b');
    fs.mkdirSync(nestedDir, { recursive: true });
    fs.writeFileSync(path.join(nestedDir, 'ok.txt'), 'clean', 'utf8');
    fs.symlinkSync(realFile, path.join(nestedDir, 'sneaky-link.txt'));
    assert.throws(() => assertNoSymlinksInTree(treeRoot, 'dest tree'), /Refusing symlink at dest tree/);

    // Darwin system symlinks: skipped as intermediate ancestors, rejected as leaf
    if (process.platform === 'darwin') {
      assert.throws(() => assertNoAncestorSymlinks('/tmp', 'tmp leaf'), /Refusing symlink at tmp leaf/);
      assert.doesNotThrow(() =>
        assertNoAncestorSymlinks(path.join('/tmp', 'nb-fs-safe-nonexistent-leaf-check'), 'under tmp')
      );
    }
  } finally {
    cleanupDir(tmp);
  }
});

test('readRegularFileBounded enforces size limits, zero-byte mode, and rejects symlinks/directories', () => {
  const tmp = makeScratchDir();
  try {
    const file = path.join(tmp, 'hello.txt');
    fs.writeFileSync(file, 'hello world', 'utf8');

    // Normal read & exact byte limit
    assert.equal(readRegularFileBounded(file, 11, 'greeting', tmp), 'hello world');
    assert.equal(readRegularFileBounded(file, 1024, 'greeting', tmp), 'hello world');

    // Multi-chunk read (> 64KB)
    const bigFile = path.join(tmp, 'big.txt');
    const bigText = 'a'.repeat(140000);
    fs.writeFileSync(bigFile, bigText, 'utf8');
    assert.equal(readRegularFileBounded(bigFile, 140000, 'big', tmp), bigText);
    assert.throws(() => readRegularFileBounded(bigFile, 139999, 'big', tmp), /exceeds max size/);

    // Oversize rejection
    assert.throws(() => readRegularFileBounded(file, 10, 'greeting', tmp), /exceeds max size/);

    // maxBytes === 0
    const emptyFile = path.join(tmp, 'empty.txt');
    fs.writeFileSync(emptyFile, '', 'utf8');
    assert.equal(readRegularFileBounded(emptyFile, 0, 'empty', tmp), '');
    assert.throws(() => readRegularFileBounded(file, 0, 'non-empty', tmp), /exceeds max size/);

    // Invalid maxBytes
    for (const badMax of [-1, 1.5, NaN, Infinity, '10', null]) {
      assert.throws(() => readRegularFileBounded(file, badMax, 'bad max', tmp), /Invalid maxBytes/);
    }

    // Symlink rejection
    const sym = path.join(tmp, 'link.txt');
    fs.symlinkSync(file, sym);
    assert.throws(() => readRegularFileBounded(sym, 1024, 'sym', tmp), /Refusing symlink/);

    // Directory rejection
    const subDir = path.join(tmp, 'subdir');
    fs.mkdirSync(subDir);
    assert.throws(() => readRegularFileBounded(subDir, 1024, 'subdir', tmp), /Refusing non-regular file/);
  } finally {
    cleanupDir(tmp);
  }
});

test('readJsonObjectBounded validates JSON object shape and rejects arrays, null, primitives, malformed JSON', () => {
  const tmp = makeScratchDir();
  try {
    const validPath = path.join(tmp, 'valid.json');
    fs.writeFileSync(validPath, JSON.stringify({ ok: true, nested: { n: 2 } }), 'utf8');
    assert.deepEqual(readJsonObjectBounded(validPath, 4096, 'valid json', tmp), { ok: true, nested: { n: 2 } });

    const cases = [
      { name: 'array.json', raw: '[]', err: /Expected JSON object.*array/ },
      { name: 'null.json', raw: 'null', err: /Expected JSON object.*null/ },
      { name: 'string.json', raw: '"hi"', err: /Expected JSON object.*string/ },
      { name: 'number.json', raw: '42', err: /Expected JSON object.*number/ },
      { name: 'bool.json', raw: 'true', err: /Expected JSON object.*boolean/ },
      { name: 'malformed.json', raw: '{not-json', err: /Invalid JSON/ },
    ];

    for (const c of cases) {
      const p = path.join(tmp, c.name);
      fs.writeFileSync(p, c.raw, 'utf8');
      assert.throws(() => readJsonObjectBounded(p, 4096, c.name, tmp), c.err);
    }

    // Oversize & symlink checks still enforced
    assert.throws(() => readJsonObjectBounded(validPath, 4, 'tiny', tmp), /exceeds max size/);
    const sym = path.join(tmp, 'sym.json');
    fs.symlinkSync(validPath, sym);
    assert.throws(() => readJsonObjectBounded(sym, 4096, 'sym json', tmp), /Refusing symlink/);
  } finally {
    cleanupDir(tmp);
  }
});

test('writeAtomicNoFollow writes atomically with mode, rejects symlinks, and cleans up .tmp on failure', () => {
  const tmp = makeScratchDir();
  try {
    const target = path.join(tmp, 'nested', 'config.json');
    writeAtomicNoFollow(target, '{"v":1}\n', 'config', 0o600, tmp);
    assert.equal(fs.readFileSync(target, 'utf8'), '{"v":1}\n');
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(target).mode & 0o777, 0o600);
      assert.equal(fs.statSync(path.dirname(target)).mode & 0o777, 0o700);
    }

    // Buffer content & custom mode
    writeAtomicNoFollow(target, Buffer.from('{"v":2}\n', 'utf8'), 'config', 0o644, tmp);
    assert.equal(fs.readFileSync(target, 'utf8'), '{"v":2}\n');
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(target).mode & 0o777, 0o644);
    }

    // Rejects symlink target without modifying target file
    const victim = path.join(tmp, 'victim.txt');
    fs.writeFileSync(victim, 'UNTOUCHED', 'utf8');
    const link = path.join(tmp, 'link.txt');
    fs.symlinkSync(victim, link);
    assert.throws(() => writeAtomicNoFollow(link, 'OVERWRITTEN', 'link target', 0o600, tmp), /Refusing symlink/);
    assert.equal(fs.readFileSync(victim, 'utf8'), 'UNTOUCHED');

    // Cleans up .tmp file on rename failure (target is an existing directory)
    const dirTargetParent = path.join(tmp, 'fail-case');
    const dirTarget = path.join(dirTargetParent, 'occupied');
    fs.mkdirSync(dirTarget, { recursive: true });
    assert.throws(() => writeAtomicNoFollow(dirTarget, 'data', 'dir target', 0o600, tmp));
    const remaining = fs.readdirSync(dirTargetParent);
    assert.deepEqual(
      remaining.filter((name) => name.endsWith('.tmp')),
      [],
      'no orphan .tmp files may remain after rename failure'
    );
  } finally {
    cleanupDir(tmp);
  }
});

test('appendNoFollow appends cleanly and rejects symlinks', () => {
  const tmp = makeScratchDir();
  try {
    const logPath = path.join(tmp, 'logs', 'events.jsonl');
    appendNoFollow(logPath, '{"seq":1}\n', 'events log', 0o600, tmp);
    appendNoFollow(logPath, '{"seq":2}\n', 'events log', 0o600, tmp);
    assert.equal(fs.readFileSync(logPath, 'utf8'), '{"seq":1}\n{"seq":2}\n');
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(logPath).mode & 0o777, 0o600);
      assert.equal(fs.statSync(path.dirname(logPath)).mode & 0o777, 0o700);
    }

    // Rejects symlink target without touching victim
    const victim = path.join(tmp, 'victim.log');
    fs.writeFileSync(victim, 'ORIGINAL\n', 'utf8');
    const sym = path.join(tmp, 'sym.log');
    fs.symlinkSync(victim, sym);
    assert.throws(() => appendNoFollow(sym, 'INJECTED\n', 'sym log', 0o600, tmp), /Refusing symlink/);
    assert.equal(fs.readFileSync(victim, 'utf8'), 'ORIGINAL\n');

    // Rejects dangling symlink
    const dangling = path.join(tmp, 'dangling.log');
    fs.symlinkSync(path.join(tmp, 'nowhere.log'), dangling);
    assert.throws(() => appendNoFollow(dangling, 'INJECTED\n', 'dangling log', 0o600, tmp), /Refusing symlink/);
    assert.equal(fs.existsSync(path.join(tmp, 'nowhere.log')), false);
  } finally {
    cleanupDir(tmp);
  }
});

test('copyTreeSafe performs fresh copy, replaces stale files, rejects dest symlinks, and rolls back cleanly', () => {
  const tmp = makeScratchDir();
  try {
    const src = path.join(tmp, 'src');
    fs.mkdirSync(path.join(src, 'sub'), { recursive: true });
    fs.writeFileSync(path.join(src, 'a.txt'), 'alpha', 'utf8');
    fs.writeFileSync(path.join(src, 'sub', 'b.txt'), 'beta', 'utf8');
    fs.writeFileSync(path.join(src, 'ignored.txt'), 'skip', 'utf8');

    // 1. Fresh copy with items
    const dest = path.join(tmp, 'out', 'dest');
    copyTreeSafe(src, dest, { items: ['a.txt', 'sub', 'nonexistent-optional'], stopDir: tmp });
    assert.equal(fs.readFileSync(path.join(dest, 'a.txt'), 'utf8'), 'alpha');
    assert.equal(fs.readFileSync(path.join(dest, 'sub', 'b.txt'), 'utf8'), 'beta');
    assert.equal(fs.existsSync(path.join(dest, 'ignored.txt')), false);

    // 2. Replaces stale files in existing dest
    fs.writeFileSync(path.join(dest, 'stale.txt'), 'old-garbage', 'utf8');
    fs.writeFileSync(path.join(src, 'a.txt'), 'alpha-v2', 'utf8');
    copyTreeSafe(src, dest, { items: ['a.txt', 'sub'], stopDir: tmp });
    assert.equal(fs.readFileSync(path.join(dest, 'a.txt'), 'utf8'), 'alpha-v2');
    assert.equal(fs.existsSync(path.join(dest, 'stale.txt')), false);

    // Verify no leftover .stage or .bak dirs
    const outEntries = fs.readdirSync(path.join(tmp, 'out'));
    assert.deepEqual(outEntries, ['dest']);

    // 3. Rejects pre-existing nested symlink in destination without touching symlink target
    const outsideVictim = path.join(tmp, 'outside-victim.txt');
    fs.writeFileSync(outsideVictim, 'SECRET', 'utf8');
    const evilDest = path.join(tmp, 'evil-dest');
    fs.mkdirSync(path.join(evilDest, 'nested'), { recursive: true });
    fs.symlinkSync(outsideVictim, path.join(evilDest, 'nested', 'a.txt'));
    assert.throws(
      () => copyTreeSafe(src, evilDest, { stopDir: tmp }),
      /Refusing symlink/
    );
    assert.equal(fs.readFileSync(outsideVictim, 'utf8'), 'SECRET');
    assert.equal(
      fs.readdirSync(tmp).filter((n) => n.endsWith('.stage') || n.endsWith('.bak')).length,
      0
    );

    // 4. Rollback on copy error leaves existing dest intact and removes .stage dir
    const rollDest = path.join(tmp, 'roll-parent', 'dest');
    fs.mkdirSync(rollDest, { recursive: true });
    fs.writeFileSync(path.join(rollDest, 'keep.txt'), 'KEEP', 'utf8');
    assert.throws(
      () =>
        copyTreeSafe(src, rollDest, {
          stopDir: tmp,
          filter: (s) => {
            if (s.endsWith('b.txt')) throw new Error('boom during copy');
            return true;
          },
        }),
      /boom during copy/
    );
    assert.equal(fs.readFileSync(path.join(rollDest, 'keep.txt'), 'utf8'), 'KEEP');
    assert.deepEqual(fs.readdirSync(path.join(tmp, 'roll-parent')), ['dest']);

    // 5. Rollback on swap rename failure restores backup dir and cleans up .stage dir
    const origRenameSync = fs.renameSync;
    let renameCount = 0;
    fs.renameSync = function patchedRename(oldPath, newPath) {
      renameCount += 1;
      if (renameCount === 2) {
        throw new Error('simulated swap failure');
      }
      return origRenameSync.call(fs, oldPath, newPath);
    };
    try {
      assert.throws(
        () => copyTreeSafe(src, rollDest, { items: ['a.txt'], stopDir: tmp }),
        /simulated swap failure/
      );
    } finally {
      fs.renameSync = origRenameSync;
    }
    assert.equal(fs.readFileSync(path.join(rollDest, 'keep.txt'), 'utf8'), 'KEEP');
    assert.deepEqual(fs.readdirSync(path.join(tmp, 'roll-parent')), ['dest']);

    // 6. Rejects intermediate symlink inside srcRoot for nested item paths (e.g. 'a/b')
    const outsideDir = path.join(tmp, 'outside-src');
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.writeFileSync(path.join(outsideDir, 'b.txt'), 'ESCAPED', 'utf8');
    const nestedSrc = path.join(tmp, 'nested-src');
    fs.mkdirSync(nestedSrc, { recursive: true });
    fs.symlinkSync(outsideDir, path.join(nestedSrc, 'a'));
    const nestedDest = path.join(tmp, 'nested-dest');
    assert.throws(
      () => copyTreeSafe(nestedSrc, nestedDest, { items: ['a/b.txt'], stopDir: tmp }),
      /Refusing symlink at source item a\/b\.txt ancestor/
    );
    assert.equal(fs.existsSync(nestedDest), false);
  } finally {
    cleanupDir(tmp);
  }
});

test('filterWindowsPathext drops .ps1, .vbs, .js from both default and custom PATHEXT', () => {
  const defaults = filterWindowsPathext(undefined);
  assert.deepEqual(defaults, ['.exe', '.cmd', '.bat', '.com']);
  assert.equal(defaults.includes('.ps1'), false);
  assert.equal(defaults.includes('.vbs'), false);
  assert.equal(defaults.includes('.js'), false);

  assert.deepEqual(filterWindowsPathext(''), ['.exe', '.cmd', '.bat', '.com']);

  const custom = filterWindowsPathext('.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC;.PS1;.EXE');
  assert.deepEqual(custom, ['.com', '.exe', '.bat', '.cmd']);

  const hostileOnly = filterWindowsPathext('.PS1;.VBS;.JS;.WSF');
  assert.deepEqual(hostileOnly, ['.exe', '.cmd', '.bat', '.com']);
});

test('assertSafeWindowsCmdArg and formatWindowsCmdShim accept clean paths and reject hostile inputs', () => {
  const cleanPaths = [
    'C:\\Users\\alice\\NeckBeard\\scripts\\install-all.js',
    'C:\\Program Files (x86)\\NeckBeard\\cli.js',
    '/Users/alice/NeckBeard/scripts/install-all.js',
    '--flag=value',
  ];
  for (const ok of cleanPaths) {
    assert.equal(assertSafeWindowsCmdArg(ok, 'arg'), ok);
  }

  assert.equal(
    formatWindowsCmdShim('C:\\Users\\alice\\NeckBeard\\scripts\\install-all.js'),
    '@echo off\r\nnode "C:\\Users\\alice\\NeckBeard\\scripts\\install-all.js" %*\r\n'
  );
  assert.equal(
    formatWindowsCmdShim('/Users/alice/NeckBeard/scripts/install-all.js'),
    '@echo off\r\nnode "/Users/alice/NeckBeard/scripts/install-all.js" %*\r\n'
  );

  const hostile = [
    'C:\\Users\\alice\\bad"quote.js',
    'C:\\Users\\alice\\%TEMP%\\cli.js',
    'C:\\Users\\alice\\cli.js\rcalc',
    'C:\\Users\\alice\\cli.js\ncalc',
    'C:\\Users\\alice\\cli.js\0null',
    'C:\\Users\\alice\\trailing\\',
    '/Users/alice/mixed-trailing\\',
    'C:\\Users\\alice\\foo & calc.js',
    'C:\\Users\\alice\\foo | calc.js',
    'C:\\Users\\alice\\foo ^ calc.js',
    'C:\\Users\\alice\\foo < in.js',
    'C:\\Users\\alice\\foo > out.js',
    'C:\\Users\\alice\\!VAR!\\cli.js',
    'C:\\Users\\alice\\bell\x07cli.js',
    'C:\\Users\\alice\\esc\x1bcli.js',
    'C:\\Users\\alice\\del\x7fcli.js',
  ];

  for (const bad of hostile) {
    assert.throws(() => assertSafeWindowsCmdArg(bad, 'arg'), /Unsafe Windows cmd\.exe/);
    assert.throws(() => formatWindowsCmdShim(bad));
  }

  assert.throws(() => assertSafeWindowsCmdArg(123, 'arg'), /Invalid arg/);
  assert.throws(() => assertSafeWindowsCmdArg(null, 'arg'), /Invalid arg/);
  assert.throws(() => formatWindowsCmdShim(''), /Invalid Windows cmd shim target/);
  assert.throws(() => formatWindowsCmdShim('   '), /Invalid Windows cmd shim target/);
  assert.throws(() => formatWindowsCmdShim(' C:\\leading-space\\cli.js'), /leading or trailing whitespace/);
});

test('getHomeDir and resolveCrewConfigDir resolve env overrides safely', () => {
  assert.equal(getHomeDir({ HOME: '/home/alice' }), '/home/alice');
  assert.equal(getHomeDir({ HOME: '', USERPROFILE: 'C:\\Users\\alice' }), 'C:\\Users\\alice');
  assert.equal(getHomeDir({}), os.homedir());
  assert.throws(() => getHomeDir({ HOME: '/bad\0home' }), /Invalid home directory/);

  assert.equal(
    resolveCrewConfigDir({ CREW_CONFIG_DIR: '/custom/crew', HOME: '/home/alice' }),
    path.resolve('/custom/crew')
  );
  assert.equal(
    resolveCrewConfigDir({ HOME: '/home/alice' }),
    path.join('/home/alice', '.config', 'crew')
  );
  assert.throws(() => resolveCrewConfigDir({ CREW_CONFIG_DIR: '/bad\0crew' }), /Invalid CREW_CONFIG_DIR/);
});

test('darwin direct children of /tmp succeed for write/append/copy while /tmp leaf remains rejected', {
  skip: process.platform !== 'darwin',
}, () => {
  const token = `${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
  const tmpWriteFile = path.join('/tmp', `nb-fs-safe-write-${token}.txt`);
  const tmpAppendFile = path.join('/tmp', `nb-fs-safe-append-${token}.log`);
  const tmpCopyDest = path.join('/tmp', `nb-fs-safe-copy-dest-${token}`);
  const srcScratch = makeScratchDir('nb-fs-safe-darwin-src-');

  try {
    // /tmp itself as a leaf must still be rejected
    assert.throws(() => assertNoAncestorSymlinks('/tmp', 'tmp leaf'), /Refusing symlink at tmp leaf/);

    // writeAtomicNoFollow on direct child of /tmp
    writeAtomicNoFollow(tmpWriteFile, 'hello-tmp\n', 'tmp write', 0o600);
    assert.equal(fs.readFileSync(tmpWriteFile, 'utf8'), 'hello-tmp\n');

    // appendNoFollow on direct child of /tmp
    appendNoFollow(tmpAppendFile, 'line1\n', 'tmp append', 0o600);
    appendNoFollow(tmpAppendFile, 'line2\n', 'tmp append', 0o600);
    assert.equal(fs.readFileSync(tmpAppendFile, 'utf8'), 'line1\nline2\n');

    // copyTreeSafe on direct child of /tmp
    fs.writeFileSync(path.join(srcScratch, 'hello.txt'), 'copied-to-tmp', 'utf8');
    copyTreeSafe(srcScratch, tmpCopyDest, { label: 'tmp copy dest' });
    assert.equal(fs.readFileSync(path.join(tmpCopyDest, 'hello.txt'), 'utf8'), 'copied-to-tmp');
  } finally {
    cleanupDir(tmpWriteFile);
    cleanupDir(tmpAppendFile);
    cleanupDir(tmpCopyDest);
    cleanupDir(srcScratch);
  }
});
