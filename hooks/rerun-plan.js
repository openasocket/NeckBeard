#!/usr/bin/env node
'use strict';
// Remediation scorer for /neckbeard-rerun.
// Compares a prior NeckBeard audit report to the mitigation diff.
// Calls out original findings that are not resolved, writes a draft receipt,
// and notices commits or files that landed after the audit stamp.
// A cited line that changed is not yet validated. This is not a complete audit.

const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const MAX_REPORT_BYTES = 8 * 1024 * 1024;
const MAX_FINDINGS = 5000;
const MAX_HUNK_BYTES = 2 * 1024 * 1024;
const MAX_UNTRACKED_BYTES = 256 * 1024;
const MAX_UNCLAIMED_LIST = 2000;
const DEFAULT_REPORT_REL = '.maestro/playbooks/neckbeard-audit/REPORT.md';
const DOC_EXTS = new Set(['.md', '.mdx', '.txt', '.rst', '.adoc', '.markdown']);
const REQUIRED_SEVERITIES = new Set(['must', 'should', 'unscoped']);

const CONTROL_OR_BIDI_RE = /[\x00-\x1f\x7f\u00AD\u034F\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/;
const UNSAFE_PATH_CHAR_RE = /[<>$`\\]/;
const REF_RE = /^[A-Za-z0-9][A-Za-z0-9._/@^{}~^-]{0,200}$/;

function cmpAscii(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function canonicalizeExistingDir(targetPath, label) {
  let real;
  try {
    real = fs.realpathSync(path.resolve(String(targetPath || '')));
  } catch {
    throw new Error(`${label} does not exist or cannot be resolved`);
  }
  let st;
  try {
    st = fs.statSync(real);
  } catch {
    throw new Error(`${label} cannot be inspected`);
  }
  if (!st.isDirectory()) throw new Error(`${label} is not a directory`);
  return real;
}

function acceptRepoPath(raw) {
  let s = String(raw || '').trim().replace(/^\.\//, '');
  if (!s || s.length > 240) return '';
  if (CONTROL_OR_BIDI_RE.test(s) || UNSAFE_PATH_CHAR_RE.test(s)) return '';
  if (s.startsWith('/') || /^[A-Za-z]:/.test(s) || s.includes('://') || s.includes('..')) return '';
  const parts = s.split('/');
  if (parts.some((p) => !p || p === '.' || p === '..')) return '';
  return parts.join('/');
}

function safeInside(rootReal, rel) {
  const clean = acceptRepoPath(rel);
  if (!clean) return '';
  const full = path.resolve(rootReal, clean);
  if (full !== rootReal && !full.startsWith(rootReal + path.sep)) return '';
  return full;
}

function safeErr(rootReal, err) {
  return String((err && err.message) || err || 'git failed')
    .split(rootReal).join('.')
    .replace(/\/(?:Users|home)\/\S+/g, '[path]')
    .replace(CONTROL_OR_BIDI_RE, ' ')
    .slice(0, 200);
}

function git(rootReal, args, encoding) {
  return execFileSync('git', ['-C', rootReal, ...args], {
    encoding,
    timeout: 20000,
    maxBuffer: 32 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

function assertGitRepo(rootReal) {
  let top = '';
  try {
    top = git(rootReal, ['rev-parse', '--show-toplevel'], 'utf8').trim();
  } catch (err) {
    throw new Error(`Not a git repository (${safeErr(rootReal, err)})`);
  }
  let topReal = top;
  try { topReal = fs.realpathSync(top); } catch { /* keep */ }
  if (topReal !== rootReal) {
    throw new Error('Repository root is not the git toplevel');
  }
}

function assertRef(ref) {
  const s = String(ref || '').trim();
  if (!REF_RE.test(s) || s.includes('..')) throw new Error('Invalid --since ref');
  return s;
}

function resolveCommit(rootReal, ref) {
  const safe = assertRef(ref);
  let hash = '';
  try {
    hash = git(rootReal, ['rev-parse', '--verify', '--end-of-options', `${safe}^{commit}`], 'utf8').trim();
  } catch {
    throw new Error(`Unknown --since ref: ${safe}`);
  }
  if (!/^[0-9a-f]{40}$/i.test(hash)) throw new Error('git rev-parse returned an unexpected commit id');
  return hash;
}

function splitNul(buf) {
  const parts = Buffer.from(buf).toString('utf8').split('\0');
  if (parts.length && parts[parts.length - 1] === '') parts.pop();
  return parts;
}

function parseNameStatusZ(buf) {
  const parts = splitNul(buf);
  const changes = [];
  let i = 0;
  while (i < parts.length) {
    const status = parts[i++];
    if (!status) break;
    const code = status[0];
    if (code === 'R' || code === 'C') {
      const from = parts[i++];
      const to = parts[i++];
      const fromOk = acceptRepoPath(from);
      const toOk = acceptRepoPath(to);
      if (fromOk && toOk) changes.push({ status: code, path: toOk, from: fromOk });
      continue;
    }
    const filePath = parts[i++];
    const ok = acceptRepoPath(filePath);
    if (!ok) continue;
    let norm = 'M';
    if (code === 'A' || code === 'D') norm = code;
    else if (code === 'T' || code === 'M' || code === 'U') norm = 'M';
    else continue;
    changes.push({ status: norm, path: ok, from: null });
  }
  return changes;
}

function parseUntrackedZ(buf) {
  const parts = splitNul(buf);
  const out = [];
  let i = 0;
  while (i < parts.length) {
    const rec = parts[i++];
    if (!rec || rec.length < 4) continue;
    const xy = rec.slice(0, 2);
    const first = acceptRepoPath(rec.slice(3));
    if (xy[0] === 'R' || xy[0] === 'C' || xy[1] === 'R' || xy[1] === 'C') {
      i += 1; // destination consumed; name-status already recorded the rename
      continue;
    }
    if (xy === '??' && first) out.push({ status: '?', path: first, from: null });
  }
  return out;
}

function parseHunks(text) {
  if (!text) return { binary: false, hunks: [] };
  if (/^Binary files /m.test(text) || text.includes('GIT binary patch')) {
    return { binary: true, hunks: [] };
  }
  const hunks = [];
  const re = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/gm;
  let m;
  while ((m = re.exec(text))) {
    hunks.push({
      oldStart: Number(m[1]),
      oldLen: m[2] === undefined ? 1 : Number(m[2]),
      newStart: Number(m[3]),
      newLen: m[4] === undefined ? 1 : Number(m[4]),
    });
  }
  return { binary: false, hunks };
}

function lineHit(info, line) {
  if (!info || info.binary || !Number.isInteger(line) || line < 1) return false;
  return info.hunks.some((h) => {
    if (h.oldLen > 0 && line >= h.oldStart && line < h.oldStart + h.oldLen) return true;
    if (h.oldLen === 0 && h.newLen > 0 && line >= h.newStart && line < h.newStart + h.newLen) return true;
    return false;
  });
}

function countLines(rootReal, rel) {
  const full = safeInside(rootReal, rel);
  if (!full) return -1;
  let st;
  try { st = fs.lstatSync(full); } catch { return -1; }
  if (!st.isFile() || st.isSymbolicLink() || st.size > MAX_UNTRACKED_BYTES) return -1;
  let buf;
  try { buf = fs.readFileSync(full); } catch { return -1; }
  if (buf.includes(0)) return -1;
  if (buf.length === 0) return 0;
  let n = 0;
  for (let i = 0; i < buf.length; i++) if (buf[i] === 10) n += 1;
  if (buf[buf.length - 1] !== 10) n += 1;
  return n;
}

function fileExists(rootReal, rel) {
  const full = safeInside(rootReal, rel);
  if (!full) return false;
  try {
    const st = fs.lstatSync(full);
    return st.isFile() || st.isSymbolicLink();
  } catch {
    return false;
  }
}

function isDoc(rel) {
  return DOC_EXTS.has(path.posix.extname(rel).toLowerCase());
}

function severityOfLine(line) {
  let trimmed = String(line || '').trim();
  if (trimmed.endsWith(':')) trimmed = trimmed.slice(0, -1).trimEnd();
  const m = /^(?:#{1,6}[ \t]+|\*\*|-[ \t]+)?(Must fix|Should fix|Nice to have)\**$/i.exec(trimmed);
  if (!m) return '';
  const s = m[1].toLowerCase();
  if (s.startsWith('must')) return 'must';
  if (s.startsWith('should')) return 'should';
  return 'nice';
}

function findingOfLine(line) {
  const m = /^ {0,3}(?:#{1,6}\s+)?(\d{1,4})[.)]\s+(\S.*)$/.exec(line);
  if (!m) return null;
  let title = m[2].replace(/\*\*/g, '').trim();
  const sepMatch = /(?<=\S)[ \t]+[—–-][ \t]+`/.exec(title);
  if (sepMatch) title = title.slice(0, sepMatch.index).trim();
  return { id: m[1], title: title.slice(0, 200) };
}

function extractLocations(text) {
  const found = [];
  const seen = new Set();
  const add = (rawPath, rawLine) => {
    const rel = acceptRepoPath(rawPath);
    const line = Number(rawLine);
    if (!rel || !Number.isInteger(line) || line < 1 || line > 1000000) return;
    const key = `${rel}:${line}`;
    if (seen.has(key)) return;
    seen.add(key);
    found.push({ path: rel, line });
  };
  for (const m of String(text || '').matchAll(/`([^`\r\n]{1,300}):(\d{1,7})`/g)) add(m[1], m[2]);
  const bare = String(text || '').replace(/`[^`\r\n]*`/g, ' ');
  // Linear O(N) scan: match contiguous path tokens followed by :line, then validate extension/segments in JS.
  const locRe = /(?<![A-Za-z0-9_@.+\/-])([A-Za-z0-9_@.+\/-][A-Za-z0-9_@.+()\/-]{0,299}):(\d{1,7})(?!\w)/g;
  const validPathRe = /^(?:[A-Za-z0-9_@.+()-]+\/)*[A-Za-z0-9_@.+()-]+\.[A-Za-z0-9]{1,8}$/;
  for (const m of bare.matchAll(locRe)) {
    const candidate = m[1];
    if (validPathRe.test(candidate)) add(candidate, m[2]);
  }
  return found;
}

function normalizeSeverity(raw) {
  const s = String(raw || '').toLowerCase().replace(/[_-]+/g, ' ').trim();
  if (s === 'must' || s === 'must fix') return 'must';
  if (s === 'should' || s === 'should fix') return 'should';
  if (s === 'nice' || s === 'nice to have') return 'nice';
  return 'unscoped';
}

function locationsFromJson(entry) {
  const bag = [];
  const push = (value) => {
    if (!value) return;
    if (typeof value === 'string') {
      bag.push(value);
      return;
    }
    if (typeof value === 'object' && typeof value.path === 'string') {
      const line = Number(value.line || value.lineStart || 0);
      bag.push(line ? `${value.path}:${line}` : value.path);
    }
  };
  for (const key of ['locations', 'files', 'variants', 'variantLocations']) {
    const v = entry[key];
    if (Array.isArray(v)) v.forEach(push);
    else push(v);
  }
  return extractLocations(bag.join('\n'));
}

function parseJsonFindings(obj) {
  const list = Array.isArray(obj) ? obj : (obj && Array.isArray(obj.findings) ? obj.findings : null);
  if (!list) return null;
  const findings = [];
  list.forEach((entry, idx) => {
    if (!entry || typeof entry !== 'object') return;
    findings.push({
      id: String(entry.id || idx + 1),
      severity: normalizeSeverity(entry.severity || entry.group),
      title: String(entry.title || entry.summary || `Finding ${idx + 1}`).slice(0, 200),
      locations: locationsFromJson(entry),
    });
  });
  const declared = obj && typeof obj.declaredCount === 'number' ? obj.declaredCount : null;
  return {
    findings,
    declaredCount: declared,
    declaredNone: findings.length === 0 && declared === 0,
    priorMode: '',
    stamp: parseStamp(obj),
  };
}

function parseMarkdownFindings(text) {
  const findings = [];
  let severity = '';
  let inFence = false;
  let cur = null;
  const flush = () => {
    if (!cur) return;
    cur.locations = extractLocations(cur.body);
    delete cur.body;
    findings.push(cur);
    cur = null;
  };
  for (const line of String(text || '').split('\n')) {
    if (/^ {0,3}```/.test(line)) {
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;
    const sev = severityOfLine(line);
    if (sev) {
      flush();
      severity = sev;
      continue;
    }
    const head = findingOfLine(line);
    if (head) {
      flush();
      cur = { id: head.id, severity: severity || 'unscoped', title: head.title, body: line };
      continue;
    }
    if (cur) cur.body += `\n${line}`;
  }
  flush();
  const declaredMatch = String(text || '').match(/\b(\d+)\s+total findings\b/i);
  const declaredCount = declaredMatch ? Number(declaredMatch[1]) : null;
  const modeMatch = String(text || '').match(/Audit mode:\s*(lite|complete)\b/i);
  return {
    findings,
    declaredCount,
    declaredNone: declaredCount === 0 || (declaredCount === null && /\bNo findings\b/i.test(text)),
    priorMode: modeMatch ? modeMatch[1].toLowerCase() : '',
    stamp: parseStamp(text),
  };
}

function parseStamp(source) {
  const empty = { commit: '', tree: '', dirty: null, commitLine: false, treeLine: false, invalid: false };
  if (source && typeof source === 'object') {
    const commit = String(source.auditCommit || '').trim().toLowerCase();
    const tree = String(source.auditTree || '').trim().toLowerCase();
    const dirtyRaw = source.auditDirty;
    const commitLine = Object.prototype.hasOwnProperty.call(source, 'auditCommit');
    const treeLine = Object.prototype.hasOwnProperty.call(source, 'auditTree');
    const commitOk = /^[0-9a-f]{40}$/.test(commit);
    const treeOk = /^[0-9a-f]{40}$/.test(tree);
    return {
      commit: commitOk ? commit : '',
      tree: treeOk ? tree : '',
      dirty: dirtyRaw === true || dirtyRaw === 'yes' ? true : dirtyRaw === false || dirtyRaw === 'no' ? false : null,
      commitLine,
      treeLine,
      invalid: (commitLine && !commitOk) || (treeLine && !treeOk),
    };
  }
  const text = String(source || '');
  const commitMatch = text.match(/^Audit commit:\s*(\S+)\s*$/im);
  const treeMatch = text.match(/^Audit tree:\s*(\S+)\s*$/im);
  const dirtyMatch = text.match(/^Audit dirty:\s*(yes|no)\s*$/im);
  const commit = commitMatch ? commitMatch[1].toLowerCase() : '';
  const tree = treeMatch ? treeMatch[1].toLowerCase() : '';
  const commitOk = /^[0-9a-f]{40}$/.test(commit);
  const treeOk = /^[0-9a-f]{40}$/.test(tree);
  return {
    commit: commitOk ? commit : '',
    tree: treeOk ? tree : '',
    dirty: dirtyMatch ? dirtyMatch[1] === 'yes' : null,
    commitLine: Boolean(commitMatch),
    treeLine: Boolean(treeMatch),
    invalid: Boolean(commitMatch && !commitOk) || Boolean(treeMatch && !treeOk),
  };
}

function resolutionOf(finding) {
  if (!REQUIRED_SEVERITIES.has(finding.severity)) return 'not-required';
  return finding.coverage === 'diff-touched' ? 'unvalidated' : 'not-resolved';
}

function treeOf(rootReal, commit) {
  if (!/^[0-9a-f]{40}$/i.test(commit)) return '';
  try {
    const tree = git(rootReal, ['rev-parse', '--verify', '--end-of-options', `${commit}^{tree}`], 'utf8').trim();
    return /^[0-9a-f]{40}$/i.test(tree) ? tree.toLowerCase() : '';
  } catch {
    return '';
  }
}

function isAncestor(rootReal, ancestor, head) {
  try {
    git(rootReal, ['merge-base', '--is-ancestor', ancestor, head], 'utf8');
    return true;
  } catch (err) {
    if (err && err.status === 1) return false;
    throw new Error(`git merge-base failed (${safeErr(rootReal, err)})`);
  }
}

function worktreeDirty(rootReal) {
  try {
    const out = git(rootReal, ['status', '--porcelain', '-z'], 'buffer');
    return Buffer.from(out).length > 0;
  } catch {
    return false;
  }
}

function commitsBetween(rootReal, since, head) {
  if (since === head) return [];
  let out = '';
  try {
    out = git(rootReal, ['log', '--format=%H%x09%s', '--max-count=40', `${since}..${head}`], 'utf8');
  } catch {
    return [];
  }
  const rows = [];
  for (const line of out.split('\n')) {
    if (!line) continue;
    const tab = line.indexOf('\t');
    if (tab < 0) continue;
    const hash = line.slice(0, tab).trim().toLowerCase();
    if (!/^[0-9a-f]{40}$/.test(hash)) continue;
    const subject = line.slice(tab + 1).replace(CONTROL_OR_BIDI_RE, ' ').slice(0, 120);
    rows.push({ hash, subject });
  }
  return rows;
}

function receiptRelFor(reportRel) {
  const rel = String(reportRel || '').split(path.sep).join('/');
  const dir = path.posix.dirname(rel);
  const base = path.posix.basename(rel).replace(/\.[^.]+$/, '') || 'findings';
  const name = `${base}.receipt.md`;
  return !dir || dir === '.' ? name : `${dir}/${name}`;
}

function parseAuditReport(text, kind) {
  if (kind === 'json') {
    let obj;
    try { obj = JSON.parse(text); } catch {
      throw new Error('Findings JSON could not be parsed');
    }
    const parsed = parseJsonFindings(obj);
    if (!parsed) throw new Error('Findings JSON needs a findings array');
    return parsed;
  }
  return parseMarkdownFindings(text);
}

function dispositionOf(loc, change, hunkInfo) {
  if (!change) return 'missing-file';
  if (change.status === 'D') return 'hit';
  if (hunkInfo && hunkInfo.binary) return 'binary';
  if (hunkInfo && hunkInfo.error) return 'unreadable';
  if (lineHit(hunkInfo, loc.line)) return 'hit';
  if (!hunkInfo) return 'unreadable';
  if (change.status === 'R' || change.status === 'C') return 'moved';
  return 'off-hunk';
}

function rollup(dispositions) {
  if (dispositions.length === 0) return 'unlocated';
  const all = (pred) => dispositions.every(pred);
  const some = (pred) => dispositions.some(pred);
  if (all((d) => d === 'hit')) return 'diff-touched';
  if (all((d) => d === 'moved')) return 'relocated';
  if (all((d) => d === 'unchanged')) return 'untouched';
  if (all((d) => d === 'missing-file')) return 'missing';
  if (
    some((d) => d === 'off-hunk' || d === 'binary' || d === 'unreadable') &&
    all((d) => d === 'hit' || d === 'off-hunk' || d === 'binary' || d === 'unreadable' || d === 'moved')
  ) {
    return 'line-miss';
  }
  return 'partial';
}

function applyDocPaper(finding, locations) {
  const code = locations.filter((loc) => !isDoc(loc.path));
  const docs = locations.filter((loc) => isDoc(loc.path));
  if (code.length === 0 || docs.length === 0) return '';
  const codeUntouched = code.every((loc) => loc.disposition === 'unchanged' || loc.disposition === 'missing-file');
  const docHit = docs.some((loc) => loc.disposition === 'hit');
  return codeUntouched && docHit ? 'doc-papered' : '';
}

function scoreFindings(findings, changes, hunksByPath, existsSet) {
  const byPath = new Map();
  for (const change of changes) {
    if (!byPath.has(change.path)) byPath.set(change.path, change);
    if (change.from && !byPath.has(change.from)) byPath.set(change.from, change);
  }
  const cited = new Set();
  const scored = findings.map((finding) => {
    const locations = finding.locations.map((loc) => {
      cited.add(loc.path);
      const change = byPath.get(loc.path) || null;
      if (change && change.from) cited.add(change.from);
      if (change && change.path) cited.add(change.path);
      let hunkInfo = change ? (hunksByPath.get(loc.path) || hunksByPath.get(change.path) || null) : null;
      let disposition;
      if (!change) {
        disposition = existsSet.has(loc.path) ? 'unchanged' : 'missing-file';
        hunkInfo = null;
      } else {
        disposition = dispositionOf(loc, change, hunkInfo);
      }
      return { path: loc.path, line: loc.line, disposition };
    });
    const paper = applyDocPaper(finding, locations);
    return {
      id: finding.id,
      severity: finding.severity,
      title: finding.title,
      coverage: paper || rollup(locations.map((loc) => loc.disposition)),
      compliance: 'unproven',
      locations,
    };
  });

  const changedPaths = [];
  const seenChange = new Set();
  for (const change of changes) {
    if (seenChange.has(change.path)) continue;
    seenChange.add(change.path);
    changedPaths.push(change.path);
    if (change.from) changedPaths.push(change.from);
  }
  const unclaimedAll = [...new Set(changedPaths)].filter((p) => !cited.has(p)).sort(cmpAscii);
  return { findings: scored, unclaimedAll };
}

function coveragePassOf(findings) {
  const required = findings.filter((f) => REQUIRED_SEVERITIES.has(f.severity));
  return required.every((f) => f.coverage === 'diff-touched');
}

function countBy(findings, key, value) {
  return findings.filter((f) => f[key] === value).length;
}

function readDefaultOrThrow(rootReal, reportArg) {
  if (reportArg) return reportArg;
  const abs = path.join(rootReal, DEFAULT_REPORT_REL);
  let st;
  try { st = fs.lstatSync(abs); } catch {
    throw new Error(`No prior audit report. Pass --report <path> or add ${DEFAULT_REPORT_REL}`);
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`Default report is not a real file (${DEFAULT_REPORT_REL})`);
  }
  return DEFAULT_REPORT_REL;
}

function loadReportText(rootReal, reportArg) {
  const requested = readDefaultOrThrow(rootReal, reportArg);
  const abs = path.resolve(rootReal, requested);
  let lst;
  try { lst = fs.lstatSync(abs); } catch {
    throw new Error(`Report not found: ${path.basename(abs)}`);
  }
  if (!lst.isSymbolicLink() && !lst.isFile()) throw new Error('Report is not a file');
  let real;
  try { real = fs.realpathSync(abs); } catch {
    throw new Error('Report cannot be resolved');
  }
  const st = fs.statSync(real);
  if (!st.isFile()) throw new Error('Report is not a file');
  if (st.size > MAX_REPORT_BYTES) throw new Error('Report exceeds 8 MB');
  const text = fs.readFileSync(real, 'utf8');
  let rel = path.basename(real);
  if (real === rootReal || real.startsWith(rootReal + path.sep)) {
    rel = path.relative(rootReal, real).split(path.sep).join('/');
  }
  const ext = path.extname(real).toLowerCase();
  const inside = real === rootReal || real.startsWith(rootReal + path.sep);
  return { text, rel, kind: ext === '.json' ? 'json' : 'markdown', inside };
}

function reportCommit(rootReal, rel) {
  if (!rel || rel.includes('..') || path.isAbsolute(rel)) return '';
  try {
    const hash = git(rootReal, ['log', '-1', '--format=%H', '--', rel], 'utf8').trim();
    return /^[0-9a-f]{40}$/i.test(hash) ? hash : '';
  } catch {
    return '';
  }
}

function pairIdenticalRenames(rootReal, since, changes, worktree) {
  const deleted = changes.filter((c) => c.status === 'D');
  const added = changes.filter((c) => c.status === 'A' || c.status === '?');
  if (deleted.length === 0 || added.length === 0) return changes;
  let head = '';
  if (!worktree) {
    try { head = resolveCommit(rootReal, 'HEAD'); } catch { return changes; }
  }
  const used = new Set();
  const paired = [];
  for (const del of deleted) {
    const oldHash = blobAt(rootReal, since, del.path);
    if (!oldHash) continue;
    const match = added.find((add) => {
      if (used.has(add.path)) return false;
      const newHash = worktree ? worktreeBlob(rootReal, add.path) : blobAt(rootReal, head, add.path);
      return Boolean(newHash) && newHash === oldHash;
    });
    if (!match) continue;
    used.add(match.path);
    paired.push({ status: 'R', path: match.path, from: del.path });
  }
  if (paired.length === 0) return changes;
  const drop = new Set();
  for (const row of paired) {
    drop.add(row.from);
    drop.add(row.path);
  }
  return changes.filter((c) => !drop.has(c.path)).concat(paired);
}

function collectChanges(rootReal, since, worktree) {
  const diffArgs = ['diff', '--name-status', '--find-renames=40%', '-z', '--no-ext-diff', since];
  if (!worktree) diffArgs.push('HEAD');
  let nameBuf;
  try {
    nameBuf = git(rootReal, diffArgs, 'buffer');
  } catch (err) {
    throw new Error(`git diff failed (${safeErr(rootReal, err)})`);
  }
  const changes = parseNameStatusZ(nameBuf);
  if (worktree) {
    try {
      const untracked = parseUntrackedZ(git(rootReal, ['status', '--porcelain=v1', '-z', '--untracked-files=all'], 'buffer'));
      const known = new Set(changes.map((c) => c.path));
      for (const row of untracked) {
        if (!known.has(row.path)) changes.push(row);
      }
    } catch (err) {
      throw new Error(`git status failed (${safeErr(rootReal, err)})`);
    }
  }
  return changes;
}

function blobAt(rootReal, rev, rel) {
  const ok = acceptRepoPath(rel);
  if (!ok || ok.includes(':') || !/^[0-9a-f]{40}$/i.test(rev)) return '';
  try {
    const hash = git(rootReal, ['rev-parse', '--verify', '--end-of-options', `${rev}:${ok}`], 'utf8').trim();
    return /^[0-9a-f]{40}$/i.test(hash) ? hash : '';
  } catch {
    return '';
  }
}

function worktreeBlob(rootReal, rel) {
  const ok = acceptRepoPath(rel);
  const full = safeInside(rootReal, ok);
  if (!full) return '';
  try {
    const st = fs.lstatSync(full);
    if (!st.isFile() || st.isSymbolicLink()) return '';
    const hash = git(rootReal, ['hash-object', '--', ok], 'utf8').trim();
    return /^[0-9a-f]{40}$/i.test(hash) ? hash : '';
  } catch {
    return '';
  }
}

function hunksForChange(rootReal, since, change, worktree) {
  if (change.status === 'D') return { binary: false, hunks: [{ oldStart: 1, oldLen: 1000001, newStart: 0, newLen: 0 }] };
  if (change.status === '?') {
    const n = countLines(rootReal, change.path);
    if (n < 0) return { binary: true, hunks: [] };
    return { binary: false, hunks: [{ oldStart: 0, oldLen: 0, newStart: 1, newLen: n }] };
  }
  if ((change.status === 'R' || change.status === 'C') && change.from) {
    const oldHash = blobAt(rootReal, since, change.from);
    const newHash = worktree ? worktreeBlob(rootReal, change.path) : blobAt(rootReal, resolveCommit(rootReal, 'HEAD'), change.path);
    if (oldHash && newHash && oldHash === newHash) return { binary: false, hunks: [] };
  }
  const args = ['diff', '-U0', '--find-renames=40%', '--no-color', '--no-ext-diff', since];
  if (!worktree) args.push('HEAD');
  args.push('--');
  if (change.from) args.push(change.from);
  args.push(change.path);
  try {
    const out = git(rootReal, args, 'utf8');
    if (Buffer.byteLength(out) > MAX_HUNK_BYTES) return { binary: false, hunks: [], error: true };
    const parsed = parseHunks(out);
    if ((change.status === 'R' || change.status === 'C') && !parsed.binary && !parsed.hunks.some((h) => h.oldLen > 0)) {
      return { binary: false, hunks: [], error: true };
    }
    return parsed;
  } catch {
    return { binary: false, hunks: [], error: true };
  }
}

function buildRerun(root, opts = {}) {
  const rootReal = canonicalizeExistingDir(opts.root || root || process.cwd(), 'Repository root');
  assertGitRepo(rootReal);
  const worktree = opts.worktree !== false;
  const loaded = loadReportText(rootReal, opts.report || '');
  const parsed = parseAuditReport(loaded.text, loaded.kind);
  if (parsed.findings.length > MAX_FINDINGS) {
    throw new Error(`Report has ${parsed.findings.length} findings, above the ${MAX_FINDINGS} fail-closed cap`);
  }

  const stamp = parsed.stamp || parseStamp('');
  let since = '';
  let sinceSource = 'flag';
  const warnings = [];
  if (stamp.invalid) warnings.push('Audit commit or Audit tree stamp is not a 40-character hex hash.');
  if (opts.since) {
    since = resolveCommit(rootReal, opts.since);
  } else if (stamp.commit) {
    try {
      since = resolveCommit(rootReal, stamp.commit);
      sinceSource = 'audit-commit';
    } catch {
      // Resolved below as a history issue when the stamp does not match a commit.
    }
  }
  if (!since && loaded.inside && !loaded.rel.startsWith('..')) {
    const committed = reportCommit(rootReal, loaded.rel);
    if (committed) {
      since = committed;
      sinceSource = 'report-commit';
    }
  }
  if (!since) {
    since = resolveCommit(rootReal, 'HEAD');
    sinceSource = 'head';
  }

  const changes = pairIdenticalRenames(rootReal, since, collectChanges(rootReal, since, worktree), worktree);
  const hunksByPath = new Map();
  const citedPaths = new Set();
  for (const finding of parsed.findings) {
    for (const loc of finding.locations) citedPaths.add(loc.path);
  }
  const byPath = new Map();
  for (const change of changes) {
    if (!byPath.has(change.path)) byPath.set(change.path, change);
    if (change.from && !byPath.has(change.from)) byPath.set(change.from, change);
  }
  for (const cited of citedPaths) {
    const change = byPath.get(cited);
    if (!change || hunksByPath.has(cited)) continue;
    const info = hunksForChange(rootReal, since, change, worktree);
    hunksByPath.set(change.path, info);
    if (change.from) hunksByPath.set(change.from, info);
    hunksByPath.set(cited, info);
  }

  const existsSet = new Set();
  for (const cited of citedPaths) {
    if (!byPath.has(cited) && fileExists(rootReal, cited)) existsSet.add(cited);
  }

  const scored = scoreFindings(parsed.findings, changes, hunksByPath, existsSet);
  const receiptRel = loaded.inside ? receiptRelFor(loaded.rel) : '';
  const ignoreUnclaimed = new Set();
  if (loaded.inside) ignoreUnclaimed.add(loaded.rel);
  if (receiptRel) ignoreUnclaimed.add(receiptRel);
  scored.unclaimedAll = scored.unclaimedAll.filter((p) => !ignoreUnclaimed.has(p));
  for (const finding of scored.findings) finding.resolution = resolutionOf(finding);

  const head = resolveCommit(rootReal, 'HEAD');
  const history = {
    auditCommit: sinceSource === 'audit-commit' ? since : (stamp.commit || ''),
    auditTree: '',
    stampedTree: stamp.tree,
    stampedDirty: stamp.dirty,
    head,
    ancestor: null,
    stampMatch: null,
    dirty: worktree ? worktreeDirty(rootReal) : false,
    commits: [],
    issue: Boolean(stamp.invalid),
  };
  if (sinceSource === 'audit-commit') {
    history.auditTree = treeOf(rootReal, since);
    if (stamp.tree) {
      history.stampMatch = stamp.tree === history.auditTree;
      if (!history.stampMatch) {
        history.issue = true;
        warnings.push('Audit tree stamp does not match that commit. The findings file was edited or stamped from a different tree.');
      }
    }
    history.ancestor = isAncestor(rootReal, since, head);
    if (!history.ancestor) {
      history.issue = true;
      warnings.push('Audit commit is not an ancestor of HEAD. Other history landed between the audit and these mitigations.');
    } else {
      history.commits = commitsBetween(rootReal, since, head);
    }
    if (stamp.dirty === true) {
      history.issue = true;
      warnings.push('The audit was stamped dirty, so it included uncommitted work and this diff is not a clean before/after.');
    }
  } else if (stamp.commitLine && !stamp.commit) {
    history.issue = true;
  } else if (stamp.commit && sinceSource !== 'audit-commit') {
    history.issue = true;
    warnings.push('Audit commit stamp does not resolve in this repository.');
  }
  if (history.dirty) warnings.push('The worktree has uncommitted changes. They are included in this diff.');

  const required = scored.findings.filter((f) => REQUIRED_SEVERITIES.has(f.severity));
  const unparsed = parsed.findings.length === 0 && parsed.declaredCount > 0;
  const emptyUnknown = parsed.findings.length === 0 && parsed.declaredCount === null && !parsed.declaredNone;
  const linesCovered = coveragePassOf(scored.findings);
  const coveragePass = linesCovered && !unparsed && !emptyUnknown;
  const exitCode = unparsed || emptyUnknown ? 2 : (coveragePass && !history.issue ? 0 : 1);
  if (unparsed) warnings.push(`Report declares ${parsed.declaredCount} findings but none could be parsed`);
  if (emptyUnknown) warnings.push('No findings parsed and the report does not declare zero findings');
  if (parsed.declaredCount !== null && parsed.findings.length > 0 && parsed.declaredCount !== parsed.findings.length) {
    warnings.push(`Parsed ${parsed.findings.length} findings; report declares ${parsed.declaredCount}`);
  }
  if (sinceSource === 'report-commit') {
    warnings.push('Findings file has no Audit commit stamp. Changes inside the findings commit are outside this diff.');
  }
  if (scored.unclaimedAll.length > 0) {
    warnings.push('Files changed since the baseline that no finding cited. Review them for new bugs before calling the mitigations clean.');
  } else if (sinceSource === 'audit-commit' && history.ancestor) {
    warnings.push('No unexplained files changed since the audit commit.');
  }

  return {
    mode: 'rerun',
    notACompleteAudit: true,
    root: '.',
    report: loaded.rel,
    priorMode: parsed.priorMode || '',
    since,
    sinceSource,
    worktree,
    declaredCount: parsed.declaredCount,
    findings: scored.findings,
    totals: {
      findings: scored.findings.length,
      required: required.length,
      must: countBy(scored.findings, 'severity', 'must'),
      should: countBy(scored.findings, 'severity', 'should'),
      nice: countBy(scored.findings, 'severity', 'nice'),
      unscoped: countBy(scored.findings, 'severity', 'unscoped'),
      diffTouched: countBy(scored.findings, 'coverage', 'diff-touched'),
      partial: countBy(scored.findings, 'coverage', 'partial'),
      untouched: countBy(scored.findings, 'coverage', 'untouched'),
      lineMiss: countBy(scored.findings, 'coverage', 'line-miss'),
      relocated: countBy(scored.findings, 'coverage', 'relocated'),
      missing: countBy(scored.findings, 'coverage', 'missing'),
      unlocated: countBy(scored.findings, 'coverage', 'unlocated'),
      docPapered: countBy(scored.findings, 'coverage', 'doc-papered'),
      notResolved: scored.findings.filter((f) => f.resolution === 'not-resolved').length,
      unvalidated: scored.findings.filter((f) => f.resolution === 'unvalidated').length,
    },
    coveragePass,
    compliance: 'unproven',
    receiptRel,
    history,
    unclaimedCount: scored.unclaimedAll.length,
    unclaimedTruncated: scored.unclaimedAll.length > MAX_UNCLAIMED_LIST,
    unclaimedFiles: scored.unclaimedAll.slice(0, MAX_UNCLAIMED_LIST),
    warnings,
    exitCode,
  };
}

function findingLines(findings) {
  const lines = [];
  for (const finding of findings) {
    lines.push(`- #${finding.id} [${finding.severity}] ${finding.resolution} (${finding.coverage}) — ${finding.title}`);
    for (const loc of finding.locations) lines.push(`  - \`${loc.path}:${loc.line}\` ${loc.disposition}`);
    if (finding.locations.length === 0) lines.push('  - (no file:line citation)');
  }
  return lines;
}

function renderReceipt(result) {
  const t = result.totals;
  const history = result.history || {};
  const notResolved = result.findings.filter((f) => f.resolution === 'not-resolved');
  const unvalidated = result.findings.filter((f) => f.resolution === 'unvalidated');
  const rest = result.findings.filter((f) => f.resolution !== 'not-resolved' && f.resolution !== 'unvalidated');
  const stamp = history.stampMatch === true ? 'matches commit' : history.stampMatch === false ? 'MISMATCH' : 'not checked';
  const ancestor = history.ancestor === true ? 'ancestor of HEAD' : history.ancestor === false ? 'NOT an ancestor of HEAD' : 'not stamped';
  const lines = [
    '# NeckBeard rerun receipt',
    '',
    'Not a complete audit. A changed line is not a resolved finding. Compliance: unproven until each unvalidated row is marked resolved or not resolved.',
    '',
    `- Findings: \`${result.report}\``,
    `- Baseline: \`${(result.since || '').slice(0, 12)}\` (${result.sinceSource})`,
    `- Audit commit: \`${history.auditCommit || '(none)'}\``,
    `- Audit tree: \`${history.stampedTree || history.auditTree || '(none)'}\` (${stamp})`,
    `- Head: \`${(history.head || '').slice(0, 12)}\` (${ancestor})`,
    `- Worktree: ${history.dirty ? 'dirty' : 'clean'}`,
    `- Not resolved: ${t.notResolved}`,
    `- Changed, not yet validated: ${t.unvalidated}`,
    '',
    '## Not resolved',
    '',
    'These original findings are still open.',
    '',
  ];
  lines.push(...(notResolved.length ? findingLines(notResolved) : ['- (none)']));
  lines.push('', '## Changed, not yet validated', '', 'The cited line changed. Mark each row `resolved` or `not resolved` with one sentence of proof. A changed line is not proof the bug is gone.', '');
  lines.push(...(unvalidated.length ? findingLines(unvalidated) : ['- (none)']));
  lines.push('', '## Not required', '');
  lines.push(...(rest.length ? findingLines(rest) : ['- (none)']));
  lines.push('', '## Possible new issues', '', 'Files changed since the baseline that no finding cited:', '');
  if (result.unclaimedFiles.length === 0) lines.push('- (none)');
  for (const file of result.unclaimedFiles.slice(0, 40)) lines.push(`- \`${file}\``);
  if (result.unclaimedCount > 40) lines.push(`- … ${result.unclaimedCount - 40} more`);
  lines.push('', 'Commits since the audit commit:', '');
  if (!history.commits || history.commits.length === 0) lines.push('- (none)');
  for (const row of history.commits || []) lines.push(`- \`${row.hash.slice(0, 12)}\` ${row.subject}`);
  lines.push('', '## New findings', '', 'Not yet reviewed.', '');
  for (const warning of result.warnings || []) lines.push(`Notice: ${warning}`, '');
  lines.push('## Verdict', '', `Not resolved: ${t.notResolved}. Unvalidated: ${t.unvalidated}. New findings: not yet reviewed.`, '', 'Not checked: every file the original findings did not cite and this diff did not change. This is not /neckbeard-audit complete.', '');
  return lines.join('\n');
}

function writeReceiptFile(rootReal, rel, text) {
  const clean = acceptRepoPath(rel);
  if (!clean) throw new Error('Refusing receipt path');
  if (clean.split('/').some((part) => part === '.git' || part === '.ai-audit')) {
    throw new Error('Refusing receipt inside .git or .ai-audit');
  }
  const full = safeInside(rootReal, clean);
  if (!full) throw new Error('Receipt path escapes the repository');
  const dir = path.dirname(full);
  let cur = dir;
  while (cur && cur !== path.dirname(cur)) {
    try {
      const st = fs.lstatSync(cur);
      if (st.isSymbolicLink()) throw new Error('Refusing symlink in receipt path');
      break;
    } catch (err) {
      if (err && /Refusing symlink/.test(err.message)) throw err;
      cur = path.dirname(cur);
    }
  }
  fs.mkdirSync(dir, { recursive: true });
  try {
    const st = fs.lstatSync(full);
    if (st.isSymbolicLink()) throw new Error('Refusing to overwrite a symlink receipt');
  } catch (err) {
    if (err && /Refusing/.test(err.message)) throw err;
  }
  const body = text.endsWith('\n') ? text : `${text}\n`;
  fs.writeFileSync(full, body);
  return clean;
}

function formatRerunText(result) {
  const t = result.totals;
  const history = result.history || {};
  const lines = [
    'NeckBeard Rerun (remediation, not a complete audit)',
    `Report: ${result.report}${result.priorMode ? ` (prior mode: ${result.priorMode})` : ''}`,
    `Since: ${(result.since || '').slice(0, 12)} (${result.sinceSource}, ${result.worktree ? 'worktree included' : 'commits only'})`,
    `Not resolved: ${t.notResolved == null ? '?' : t.notResolved}`,
    `Changed, not yet validated: ${t.unvalidated == null ? '?' : t.unvalidated}`,
    `Coverage: ${result.coveragePass ? 'PASS' : 'FAIL'} (cited line only; not proof of a fix)`,
    'Compliance: unproven',
    `Unclaimed diff: ${result.unclaimedCount} file(s) changed that no finding cited`,
    `History: ${history.ancestor === false ? 'diverged' : history.ancestor === true ? 'straight from the audit commit' : 'no audit stamp'}`,
  ];
  if (result.receiptRel) lines.push(`Receipt: ${result.receiptWritten ? result.receiptRel : `${result.receiptRel} (not written)`}`);
  for (const warning of result.warnings || []) lines.push(`WARNING: ${warning}`);
  const notResolved = result.findings.filter((f) => f.resolution === 'not-resolved');
  lines.push('Not resolved:');
  if (notResolved.length === 0) lines.push('  - (none)');
  for (const finding of notResolved) {
    lines.push(`  - #${finding.id} [${finding.severity}] ${finding.coverage} — ${finding.title}`);
  }
  const shown = result.unclaimedFiles.slice(0, 30);
  if (shown.length) lines.push('Possible new issues:');
  for (const file of shown) lines.push(`  - ${file}`);
  if (result.unclaimedCount > shown.length) lines.push(`  - … ${result.unclaimedCount - shown.length} more`);
  lines.push('Not checked: every file the original findings did not cite and this diff did not change. This is not /neckbeard-audit complete.');
  return lines.join('\n');
}

function positionalKind(token) {
  let st;
  try { st = fs.statSync(path.resolve(token)); } catch { return 'missing'; }
  if (st.isDirectory()) return 'dir';
  if (st.isFile()) return 'file';
  return 'other';
}

function parseCliArgs(argv) {
  const opts = {
    root: process.cwd(),
    rootSet: false,
    report: '',
    since: '',
    out: '',
    json: false,
    worktree: true,
    write: true,
    help: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') { opts.help = true; continue; }
    if (a === '--json') { opts.json = true; continue; }
    if (a === '--no-worktree') { opts.worktree = false; continue; }
    if (a === '--no-write') { opts.write = false; continue; }
    if (a === '--report') {
      const next = argv[++i];
      if (!next || next.startsWith('-')) throw new Error('Missing value for --report');
      opts.report = next;
      continue;
    }
    if (a === '--since') {
      const next = argv[++i];
      if (!next || next.startsWith('-')) throw new Error('Missing value for --since');
      opts.since = next;
      continue;
    }
    if (a === '--out') {
      const next = argv[++i];
      if (!next || next.startsWith('-')) throw new Error('Missing value for --out');
      opts.out = next;
      continue;
    }
    if (a.startsWith('-')) throw new Error(`Unknown option: ${a}`);
    const kind = positionalKind(a);
    if (kind === 'file' && !opts.report) {
      opts.report = a;
      continue;
    }
    if (kind === 'dir' && !opts.rootSet) {
      opts.root = a;
      opts.rootSet = true;
      continue;
    }
    throw new Error(`Unexpected extra positional argument: ${a}`);
  }
  return opts;
}

module.exports = {
  acceptRepoPath,
  parseAuditReport,
  parseNameStatusZ,
  parseHunks,
  lineHit,
  scoreFindings,
  buildRerun,
  formatRerunText,
  parseCliArgs,
  renderReceipt,
  writeReceiptFile,
  DEFAULT_REPORT_REL,
};

if (require.main === module) {
  try {
    const cli = parseCliArgs(process.argv.slice(2));
    if (cli.help) {
      process.stdout.write(
        'Usage: node hooks/rerun-plan.js [repo-root] <original-findings.md> [--since <git-ref>] [--out <receipt>] [--no-worktree] [--no-write] [--json]\n' +
        'Writes a receipt of which original findings are not resolved. Not a complete audit. Compliance stays unproven until the receipt is finished.\n'
      );
      process.exit(0);
    }
    const result = buildRerun(cli.root, cli);
    if (cli.write && result.exitCode !== 2 && result.receiptRel) {
      const rootReal = canonicalizeExistingDir(cli.root, 'Repository root');
      const rel = cli.out ? cli.out : result.receiptRel;
      try {
        result.receiptRel = writeReceiptFile(rootReal, rel, renderReceipt(result));
        result.receiptWritten = true;
      } catch (err) {
        result.warnings.push(`Receipt was not written (${err && err.message ? err.message : 'failed'})`);
        result.receiptWritten = false;
      }
    }
    process.stdout.write((cli.json ? JSON.stringify(result, null, 2) : formatRerunText(result)) + '\n');
    process.exit(result.receiptWritten === false ? 2 : result.exitCode);
  } catch (err) {
    process.stderr.write(`rerun-plan error: ${err && err.message ? err.message : 'failed'}\n`);
    process.exit(2);
  }
}
