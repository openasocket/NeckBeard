'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync, spawnSync } = require('child_process');

const {
  acceptRepoPath,
  parseAuditReport,
  buildRerun,
  formatRerunText,
  renderReceipt,
} = require('../hooks/rerun-plan');

const BIN = path.join(__dirname, '..', 'hooks', 'rerun-plan.js');

function tmpDir(prefix = 'nb-rerun-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function initGitRepo(dir) {
  execFileSync('git', ['init', '-q'], { cwd: dir });
  execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  execFileSync('git', ['config', 'user.name', 'Test'], { cwd: dir });
  execFileSync('git', ['config', 'commit.gpgsign', 'false'], { cwd: dir });
  execFileSync('git', ['config', 'tag.gpgSign', 'false'], { cwd: dir });
}

function writeFileRel(root, rel, content) {
  const full = path.join(root, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content);
  return full;
}

function commitAll(repo, message) {
  execFileSync('git', ['add', '-A'], { cwd: repo });
  execFileSync('git', ['-c', 'commit.gpgsign=false', 'commit', '-q', '-m', message], { cwd: repo });
  return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: repo, encoding: 'utf8' }).trim();
}

function runCli(args) {
  return spawnSync(process.execPath, [BIN, ...args], {
    encoding: 'utf8',
    timeout: 20000,
    maxBuffer: 8 * 1024 * 1024,
  });
}

function mustReport(title, loc) {
  return [
    'Audit mode: complete (2 files audited, 1 total findings)',
    '',
    '## Must fix',
    '',
    `1. ${title}`,
    '',
    `\`${loc}\``,
    '',
    '**Fix:** check the token before the handler runs',
    '',
  ].join('\n');
}

function seed(extra) {
  const repo = tmpDir();
  initGitRepo(repo);
  writeFileRel(repo, 'src/auth.js', 'line one\ntoken check missing\nline three\n');
  writeFileRel(repo, 'src/other.js', 'other line\n');
  writeFileRel(repo, 'README.md', '# Demo\n');
  if (extra) extra(repo);
  const base = commitAll(repo, 'audit baseline');
  return { repo, base };
}

test('parser drops hostile paths, ignores fenced samples, and reads findings JSON', () => {
  assert.strictEqual(acceptRepoPath('../etc/passwd'), '');
  assert.strictEqual(acceptRepoPath('/etc/passwd'), '');
  assert.strictEqual(acceptRepoPath('src/auth.js'), 'src/auth.js');

  const md = [
    '## Must fix',
    '',
    '1. Real hole',
    '',
    '`src/auth.js:2`',
    '',
    '```',
    '1. Not a finding',
    '`src/fake.js:9`',
    '```',
    '',
    'Also ignore `../../etc/passwd:1` and `/etc/passwd:4`.',
  ].join('\n');
  const parsed = parseAuditReport(md, 'markdown');
  assert.strictEqual(parsed.findings.length, 1);
  assert.deepStrictEqual(parsed.findings[0].locations, [{ path: 'src/auth.js', line: 2 }]);

  const json = parseAuditReport(JSON.stringify({
    findings: [{ id: '9', severity: 'should', title: 'Other', locations: [{ path: 'src/other.js', line: 1 }] }],
  }), 'json');
  assert.strictEqual(json.findings[0].severity, 'should');
  assert.deepStrictEqual(json.findings[0].locations, [{ path: 'src/other.js', line: 1 }]);
});

test('cited-line edit is coverage only; compliance stays unproven and stdout names no complete audit', () => {
  const { repo, base } = seed((dir) => {
    writeFileRel(dir, 'REPORT.md', mustReport('Missing token check', 'src/auth.js:2'));
  });
  try {
    writeFileRel(repo, 'src/auth.js', 'line one\ntoken check present\nline three\n');
    writeFileRel(repo, 'src/extra.js', 'unrelated\n');
    commitAll(repo, 'mitigate');

    const result = buildRerun(repo, { report: 'REPORT.md', since: base, worktree: false });
    assert.strictEqual(result.exitCode, 0);
    assert.strictEqual(result.coveragePass, true);
    assert.strictEqual(result.compliance, 'unproven');
    assert.strictEqual(result.notACompleteAudit, true);
    assert.strictEqual(result.findings[0].coverage, 'diff-touched');
    assert.strictEqual(result.findings[0].locations[0].disposition, 'hit');
    assert.ok(result.unclaimedFiles.includes('src/extra.js'));
    assert.strictEqual(result.root, '.');

    const text = formatRerunText(result);
    assert.match(text, /not a complete audit/);
    assert.match(text, /Compliance: unproven/);
    assert.ok(!/Compliance: proven/.test(text));
    assert.ok(!text.includes(repo));

    const again = buildRerun(repo, { report: 'REPORT.md', since: base, worktree: false });
    assert.strictEqual(JSON.stringify(result), JSON.stringify(again));

    const cli = runCli([repo, '--report', 'REPORT.md', '--since', base, '--no-worktree']);
    assert.strictEqual(cli.status, 0);
    assert.match(cli.stdout, /Compliance: unproven/);
    assert.match(cli.stdout, /Not resolved: 0/);
    assert.match(cli.stdout, /Receipt: REPORT\.receipt\.md/);
    const receipt = fs.readFileSync(path.join(repo, 'REPORT.receipt.md'), 'utf8');
    assert.match(receipt, /## Not resolved/);
    assert.match(receipt, /## Possible new issues/);
    assert.match(receipt, /src\/extra\.js/);
    assert.match(receipt, /Compliance: unproven/);
    assert.ok(!receipt.includes(repo));
    const porcelain = execFileSync('git', ['status', '--porcelain'], { cwd: repo, encoding: 'utf8' });
    assert.match(porcelain, /REPORT\.receipt\.md/);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test('an edit that misses the cited line, an untouched variant, and a doc-only paper all fail coverage', () => {
  const { repo, base } = seed((dir) => {
    writeFileRel(dir, 'REPORT.md', [
      'Audit mode: complete (3 files audited, 3 total findings)',
      '',
      '## Must fix',
      '',
      '1. Cited line untouched',
      '',
      '`src/auth.js:2`',
      '',
      '2. Variant left behind',
      '',
      '`src/auth.js:2`',
      'variants: `src/other.js:1`',
      '',
      '3. Doc papered over code',
      '',
      '`src/auth.js:2`',
      '`README.md:1`',
      '',
    ].join('\n'));
  });
  try {
    writeFileRel(repo, 'src/auth.js', 'line one\ntoken check missing\nline three changed\n');
    commitAll(repo, 'wrong line');
    const missed = buildRerun(repo, { report: 'REPORT.md', since: base, worktree: false });
    assert.strictEqual(missed.findings[0].coverage, 'line-miss');
    assert.strictEqual(missed.exitCode, 1);

    execFileSync('git', ['reset', '--hard', '-q', base], { cwd: repo });
    writeFileRel(repo, 'src/auth.js', 'line one\ntoken check present\nline three\n');
    commitAll(repo, 'one variant');
    const partial = buildRerun(repo, { report: 'REPORT.md', since: base, worktree: false });
    assert.strictEqual(partial.findings[1].coverage, 'partial');

    execFileSync('git', ['reset', '--hard', '-q', base], { cwd: repo });
    writeFileRel(repo, 'README.md', '# Documented the bug\n');
    commitAll(repo, 'docs only');
    const paper = buildRerun(repo, { report: 'REPORT.md', since: base, worktree: false });
    assert.strictEqual(paper.findings[2].coverage, 'doc-papered');
    assert.strictEqual(paper.exitCode, 1);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test('nice-to-have gaps do not fail coverage; a deleted cited file does', () => {
  const { repo, base } = seed((dir) => {
    writeFileRel(dir, 'REPORT.md', [
      'Audit mode: lite (2 files audited, 2 total findings)',
      '',
      '## Must fix',
      '',
      '1. Missing token check',
      '',
      '`src/auth.js:2`',
      '',
      '## Nice to have',
      '',
      '2. Unused helper',
      '',
      '`src/other.js:1`',
      '',
    ].join('\n'));
  });
  try {
    writeFileRel(repo, 'src/auth.js', 'line one\ntoken check present\nline three\n');
    commitAll(repo, 'fix must');
    const passed = buildRerun(repo, { report: 'REPORT.md', since: base, worktree: false });
    assert.strictEqual(passed.exitCode, 0);
    assert.strictEqual(passed.findings[1].coverage, 'untouched');

    execFileSync('git', ['reset', '--hard', '-q', base], { cwd: repo });
    execFileSync('git', ['rm', '-q', 'src/auth.js'], { cwd: repo });
    commitAll(repo, 'delete handler');
    const gone = buildRerun(repo, { report: 'REPORT.md', since: base, worktree: false });
    assert.strictEqual(gone.findings[0].coverage, 'diff-touched');
    assert.strictEqual(gone.findings[0].locations[0].disposition, 'hit');
    assert.strictEqual(gone.exitCode, 0);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test('a pure rename is relocated, not covered', () => {
  const { repo, base } = seed((dir) => {
    writeFileRel(dir, 'REPORT.md', mustReport('Missing token check', 'src/auth.js:2'));
  });
  try {
    execFileSync('git', ['mv', 'src/auth.js', 'src/session.js'], { cwd: repo });
    commitAll(repo, 'rename');
    const result = buildRerun(repo, { report: 'REPORT.md', since: base, worktree: false });
    assert.strictEqual(result.findings[0].coverage, 'relocated');
    assert.strictEqual(result.findings[0].locations[0].disposition, 'moved');
    assert.strictEqual(result.exitCode, 1);
    assert.ok(!result.unclaimedFiles.includes('src/session.js'));
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test('worktree edits count, --no-worktree ignores them, and the report commit hides same-commit fixes', () => {
  const repo = tmpDir();
  try {
    initGitRepo(repo);
    writeFileRel(repo, 'src/auth.js', 'line one\ntoken check missing\nline three\n');
    const base = commitAll(repo, 'base');
    writeFileRel(repo, 'REPORT.md', mustReport('Missing token check', 'src/auth.js:2'));
    const reportCommit = commitAll(repo, 'report');

    writeFileRel(repo, 'src/auth.js', 'line one\ntoken check present\nline three\n');
    const work = buildRerun(repo, { report: 'REPORT.md', since: reportCommit, worktree: true });
    assert.strictEqual(work.exitCode, 0, formatRerunText(work));
    const committedOnly = buildRerun(repo, { report: 'REPORT.md', since: reportCommit, worktree: false });
    assert.strictEqual(committedOnly.exitCode, 1);
    assert.strictEqual(committedOnly.findings[0].coverage, 'untouched');

    execFileSync('git', ['checkout', '--', 'src/auth.js'], { cwd: repo });
    writeFileRel(repo, 'src/auth.js', 'line one\ntoken check present\nline three\n');
    writeFileRel(repo, 'REPORT.md', mustReport('Missing token check, same commit', 'src/auth.js:2'));
    commitAll(repo, 'report and fix together');
    const blind = buildRerun(repo, { report: 'REPORT.md' });
    assert.strictEqual(blind.sinceSource, 'report-commit');
    assert.strictEqual(blind.findings[0].coverage, 'untouched');
    assert.match(formatRerunText(blind), /outside this diff/);
    assert.ok(base);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test('JSON findings, zero findings, unparsed reports, bad refs, and a symlinked default report fail closed', () => {
  const { repo } = seed();
  try {
    writeFileRel(repo, 'findings.json', JSON.stringify({
      findings: [{ id: '1', severity: 'must', title: 'Auth', locations: [{ path: 'src/auth.js', line: 2 }] }],
    }));
    writeFileRel(repo, 'src/auth.js', 'line one\ntoken check present\nline three\n');
    const base = commitAll(repo, 'json and fix');
    // The fix is inside base, so score from the parent.
    const parent = execFileSync('git', ['rev-parse', 'HEAD~1'], { cwd: repo, encoding: 'utf8' }).trim();
    const json = buildRerun(repo, { report: 'findings.json', since: parent, worktree: false });
    assert.strictEqual(json.findings[0].coverage, 'diff-touched');
    assert.strictEqual(json.exitCode, 0);

    writeFileRel(repo, 'empty.md', 'Audit mode: lite (1 files audited, 0 total findings)\n\nNo findings.\n');
    const empty = buildRerun(repo, { report: 'empty.md', since: base, worktree: false });
    assert.strictEqual(empty.exitCode, 0);
    assert.strictEqual(empty.coveragePass, true);

    writeFileRel(repo, 'bad.md', 'Audit mode: lite (1 files audited, 2 total findings)\n\nNothing numbered.\n');
    const bad = buildRerun(repo, { report: 'bad.md', since: base, worktree: false });
    assert.strictEqual(bad.exitCode, 2);
    assert.strictEqual(bad.coveragePass, false);

    const badRef = runCli([repo, '--report', 'empty.md', '--since', 'not a ref']);
    assert.strictEqual(badRef.status, 2);
    assert.match(badRef.stderr, /rerun-plan error/);

    const outside = tmpDir();
    writeFileRel(repo, '.maestro/playbooks/neckbeard-audit/REPORT.md', '');
    fs.rmSync(path.join(repo, '.maestro/playbooks/neckbeard-audit/REPORT.md'));
    fs.symlinkSync(path.join(outside, 'nope.md'), path.join(repo, '.maestro/playbooks/neckbeard-audit/REPORT.md'));
    const linked = runCli([repo]);
    assert.strictEqual(linked.status, 2);
    assert.match(linked.stderr, /not a real file|No prior audit report/);

    const help = runCli(['--help']);
    assert.strictEqual(help.status, 0);
    assert.match(help.stdout, /Not a complete audit/);
    assert.ok(parent);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test('a stamped findings file calls out open findings, accepts a straight mitigation, and notices sneak-ins and bad history', () => {
  const repo = tmpDir();
  try {
    initGitRepo(repo);
    writeFileRel(repo, 'src/auth.js', 'line one\ntoken check missing\nline three\n');
    const audit = commitAll(repo, 'audit');
    const tree = execFileSync('git', ['rev-parse', `${audit}^{tree}`], { cwd: repo, encoding: 'utf8' }).trim();
    const stamped = [
      'Audit mode: complete (1 files audited, 1 total findings)',
      `Audit commit: ${audit}`,
      `Audit tree: ${tree}`,
      'Audit dirty: no',
      '',
      '## Must fix',
      '',
      '1. Missing token check',
      '',
      '`src/auth.js:2`',
      '',
    ].join('\n');
    writeFileRel(repo, 'original_findings.md', stamped);
    commitAll(repo, 'record findings');

    const open = buildRerun(repo, { report: 'original_findings.md', worktree: false });
    assert.strictEqual(open.sinceSource, 'audit-commit');
    assert.strictEqual(open.since, audit);
    assert.strictEqual(open.findings[0].resolution, 'not-resolved');
    assert.strictEqual(open.exitCode, 1);
    assert.match(formatRerunText(open), /Not resolved:/);
    assert.match(renderReceipt(open), /Missing token check/);

    writeFileRel(repo, 'src/auth.js', 'line one\ntoken check present\nline three\n');
    writeFileRel(repo, 'src/extra.js', 'sneak in\n');
    commitAll(repo, 'mitigate and sneak');
    const mixed = buildRerun(repo, { report: 'original_findings.md', worktree: false });
    assert.strictEqual(mixed.findings[0].resolution, 'unvalidated');
    assert.strictEqual(mixed.exitCode, 0);
    assert.ok(mixed.unclaimedFiles.includes('src/extra.js'));
    assert.ok(!mixed.unclaimedFiles.includes('original_findings.md'));
    assert.match(formatRerunText(mixed), /Review them for new bugs/);
    assert.ok(mixed.history.commits.some((row) => row.subject === 'mitigate and sneak'));
    assert.strictEqual(mixed.history.ancestor, true);
    assert.strictEqual(mixed.history.stampMatch, true);

    const fromCwd = spawnSync(process.execPath, [BIN, 'original_findings.md', '--no-write', '--no-worktree'], {
      cwd: repo,
      encoding: 'utf8',
      timeout: 20000,
    });
    assert.strictEqual(fromCwd.status, 0, fromCwd.stderr);
    assert.match(fromCwd.stdout, /Changed, not yet validated: 1/);

    writeFileRel(repo, 'original_findings.md', stamped.replace(tree, '0'.repeat(40)));
    const mismatch = buildRerun(repo, { report: 'original_findings.md', worktree: false });
    assert.strictEqual(mismatch.history.stampMatch, false);
    assert.strictEqual(mismatch.exitCode, 1);
    assert.match(formatRerunText(mismatch), /does not match that commit/);

    writeFileRel(repo, 'original_findings.md', stamped.replace('Audit dirty: no', 'Audit dirty: yes'));
    const dirty = buildRerun(repo, { report: 'original_findings.md', worktree: false });
    assert.strictEqual(dirty.exitCode, 1);
    assert.match(formatRerunText(dirty), /stamped dirty/);

    const orphan = execFileSync('git', ['commit-tree', tree, '-m', 'orphan'], { cwd: repo, encoding: 'utf8' }).trim();
    writeFileRel(repo, 'original_findings.md', stamped.replace(audit, orphan));
    const diverged = buildRerun(repo, { report: 'original_findings.md', worktree: false });
    assert.strictEqual(diverged.history.ancestor, false);
    assert.strictEqual(diverged.exitCode, 1);
    assert.match(formatRerunText(diverged), /not an ancestor of HEAD/);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test('/neckbeard rerun scores the session repo instead of becoming a one-shot code task', () => {
  const { handleSubcommand } = require('../hooks/prompt');
  const { repo, base } = seed((dir) => {
    writeFileRel(dir, 'REPORT.md', mustReport('Missing token check', 'src/auth.js:2'));
  });
  try {
    const text = handleSubcommand({ action: 'rerun', args: `--report REPORT.md --since ${base} --no-worktree` }, repo);
    assert.match(text, /not \/neckbeard-audit complete/);
    assert.match(text, /Compliance: unproven/);
    assert.match(text, /Exit code: 1/);
    const missing = handleSubcommand({ action: 'rerun', args: '' }, repo);
    assert.match(missing, /NECKBEARD rerun error/);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});
