#!/usr/bin/env node
'use strict';
// NeckBeard Verifiable Wins Emitter (`crew.verifiable-wins.v1`).
// Appends zero-token, symlink-safe, sanitized, SHA-256-proof-backed win records for
// CrewFlashMob's Crew HQ dashboard ($CREW_CONFIG_DIR/telemetry/wins.jsonl, default
// ~/.config/crew/telemetry/wins.jsonl) or repo-local .crew/wins.jsonl.
//
// Invariants:
// - Fail-closed symlink rejection on every ancestor and leaf target (lib/fs-safe.js).
// - Zero raw home/host path leaks and zero secret values in any emitted field.
// - Strict verification: verified === true ONLY when backed by a valid 64-hex SHA-256
//   artifact/evidence digest and required proof metadata; whenever verified === false,
//   vvu is unconditionally forced to 0 (zero unverified/estimated VVU inflation).

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const {
  assertNonEmptyPath,
  assertNoAncestorSymlinks,
  assertNotSymlinkIfExists,
  readRegularFileBounded,
  appendNoFollow,
  isPlainObject,
  getHomeDir,
  resolveCrewConfigDir,
} = require('../lib/fs-safe');

const SCHEMA_VERSION = 'crew.verifiable-wins.v1';
const PERSONA_ID = 'neckbeard';
const DISPLAY_NAME = 'NeckBeard';
const BUCKET = 'scalability';

const ALLOWED_CATEGORIES = Object.freeze([
  'guard_block',
  'perf_scalability',
  'security_finding',
  'boundary_drift',
]);
const ALLOWED_CATEGORY_SET = new Set(ALLOWED_CATEGORIES);

const ALLOWED_SEVERITIES = Object.freeze(['critical', 'high', 'medium', 'low', 'info']);
const ALLOWED_SEVERITY_SET = new Set(ALLOWED_SEVERITIES);

const ALLOWED_PROOF_TYPES = Object.freeze([
  'guard_deny',
  'boundary_diff',
  'gate_scan',
  'sarif_finding',
  'perf_bench',
  'test_pass',
  'review_finding',
  'audit_rerun',
  'vibes_attestation',
]);
const ALLOWED_PROOF_TYPE_SET = new Set(ALLOWED_PROOF_TYPES);

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const MAX_WIN_LINE_BYTES = 4096;
const MAX_ARTIFACT_HASH_BYTES = 2 * 1024 * 1024; // 2 MiB
const MAX_WINS_READ_BYTES = 8 * 1024 * 1024; // 8 MiB
const MAX_VVU = 25;

// Conservative deterministic VVU weights (awarded ONLY when verified === true).
const DEFAULT_VVU_TABLE = Object.freeze({
  guard_block: Object.freeze({ critical: 3, high: 2, medium: 1, low: 0.5, info: 0.5 }),
  security_finding: Object.freeze({ critical: 3, high: 2, medium: 1, low: 0.5, info: 0 }),
  boundary_drift: Object.freeze({ critical: 2, high: 1.5, medium: 1, low: 0.5, info: 0 }),
  perf_scalability: Object.freeze({ critical: 3, high: 2, medium: 1.5, low: 1, info: 0.5 }),
});

// Host-path and secret redaction patterns (linear-time, non-backtracking).
const HOST_PATH_PATTERNS = [
  /\/Users\/[^\s"'`,;)}\]]+/g,
  /\/home\/[^\s"'`,;)}\]]+/g,
  /\/root\/[^\s"'`,;)}\]]+/g,
  /\/private\/var\/[^\s"'`,;)}\]]+/g,
  /\/var\/folders\/[^\s"'`,;)}\]]+/g,
  /\/Volumes\/[^\s"'`,;)}\]]+/g,
  /[A-Za-z]:\\Users\\[^\s"'`,;)}\]]+/g,
  /[A-Za-z]:\/Users\/[^\s"'`,;)}\]]+/g,
];

const SECRET_REDACT_PATTERNS = [
  /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g,
  /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g,
  /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b/g,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}/g,
  /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}/g,
  /\bAIza[0-9A-Za-z_-]{35}\b/g,
  /\bsk-ant-[A-Za-z0-9_-]{20,}/g,
  /\bsk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9_-]{0,64}T3BlbkFJ[A-Za-z0-9_-]+)/g,
  /\bnpm_[A-Za-z0-9]{36}\b/g,
];

function sha256Hex(value) {
  const h = crypto.createHash('sha256');
  if (Buffer.isBuffer(value)) h.update(value);
  else h.update(String(value ?? ''), 'utf8');
  return h.digest('hex');
}

function hashArtifactFile(filePath, stopDir = null) {
  const content = readRegularFileBounded(filePath, MAX_ARTIFACT_HASH_BYTES, 'win proof artifact', stopDir);
  return sha256Hex(content);
}

function resolveCrewWinsPath(env = process.env) {
  return path.join(resolveCrewConfigDir(env), 'telemetry', 'wins.jsonl');
}

function resolveRepoWinsPath(cwd = process.cwd()) {
  assertNonEmptyPath(cwd, 'repository directory');
  return path.join(path.resolve(cwd), '.crew', 'wins.jsonl');
}

function stripTrailingSlashes(s) {
  let end = s.length;
  while (end > 0 && (s[end - 1] === '/' || s[end - 1] === '\\')) end -= 1;
  return end === s.length ? s : s.slice(0, end);
}

function extractSafeBasename(rawPath) {
  const normalized = stripTrailingSlashes(String(rawPath || '').replace(/\\/g, '/').trim());
  if (!normalized) return '';
  const idx = normalized.lastIndexOf('/');
  const base = idx >= 0 ? normalized.slice(idx + 1) : normalized;
  if (!base || base === '.' || base === '..') return '';
  return base.replace(/[\x00-\x1f\x7f]/g, '').slice(0, 64);
}

function sanitizeProjectName(projectOrCwd, fallbackCwd = process.cwd()) {
  const raw = typeof projectOrCwd === 'string' && projectOrCwd.trim()
    ? projectOrCwd.trim()
    : String(fallbackCwd || '');
  const base = extractSafeBasename(raw) || extractSafeBasename(path.resolve(fallbackCwd || process.cwd())) || 'workspace';
  const clean = base.replace(/[^A-Za-z0-9._-]/g, '-').replace(/^-+|-+$/g, '').slice(0, 64);
  return clean || 'workspace';
}

function redactHostPathsAndSecrets(text, cwd = null, env = process.env) {
  let s = String(text ?? '')
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, ' ')
    .replace(/[\r\n\t]+/g, ' ')
    .trim();

  if (!s) return '';

  // Replace explicit cwd prefix with repo-relative form first so project paths stay useful.
  if (cwd && typeof cwd === 'string' && cwd.trim()) {
    const resolvedCwd = path.resolve(cwd);
    const posixCwd = resolvedCwd.replace(/\\/g, '/');
    for (const prefix of [...new Set([resolvedCwd, posixCwd])]) {
      if (prefix && prefix.length > 1) {
        const withSlash = prefix.endsWith('/') || prefix.endsWith('\\') ? prefix : `${prefix}/`;
        const withBackslash = prefix.endsWith('\\') ? prefix : `${prefix}\\`;
        if (s.includes(withSlash)) s = s.split(withSlash).join('');
        if (s.includes(withBackslash)) s = s.split(withBackslash).join('');
        if (s.includes(prefix)) s = s.split(prefix).join(sanitizeProjectName(prefix));
      }
    }
  }

  // Replace explicit HOME / USERPROFILE prefix if custom (e.g., temp HOME in CI/tests).
  try {
    const home = getHomeDir(env);
    if (home && home.length > 1) {
      const posixHome = home.replace(/\\/g, '/');
      for (const h of [...new Set([home, posixHome])]) {
        if (s.includes(h)) {
          s = s.split(h).join('[home]');
        }
      }
    }
  } catch { /* ignore */ }

  for (const re of HOST_PATH_PATTERNS) {
    re.lastIndex = 0;
    s = s.replace(re, (match) => {
      const base = extractSafeBasename(match);
      return base ? `[path]/${base}` : '[path]';
    });
  }

  for (const re of SECRET_REDACT_PATTERNS) {
    re.lastIndex = 0;
    s = s.replace(re, '[REDACTED]');
  }

  return s.replace(/\s{2,}/g, ' ').trim();
}

function sanitizeLocation(rawLocation, cwd = null, env = process.env) {
  const raw = String(rawLocation || '').trim();
  if (!raw) return 'workspace';

  // Preserve line suffix (e.g. "src/app.js:42" or "a.js:10:4") cleanly.
  let filePart = raw;
  let lineSuffix = '';
  const lineMatch = raw.match(/^(.+?)(:\d+(?::\d+)?)$/);
  if (lineMatch && !/^[A-Za-z]:$/.test(lineMatch[1])) {
    filePart = lineMatch[1];
    lineSuffix = lineMatch[2];
  }

  // Convert in-repo absolute paths to repo-relative POSIX paths.
  const normFile = filePart.replace(/\\/g, '/');
  if (cwd && (path.isAbsolute(filePart) || normFile.startsWith('/'))) {
    const resolvedRoot = path.resolve(cwd);
    const resolvedTarget = path.resolve(filePart);
    const rel = path.relative(resolvedRoot, resolvedTarget);
    if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
      const relPosix = rel.split(path.sep).join('/');
      return `${redactHostPathsAndSecrets(relPosix, cwd, env)}${lineSuffix}`.slice(0, 180);
    }
    // Outside workspace: never leak absolute host path; reduce to basename.
    const base = extractSafeBasename(filePart) || 'external-file';
    return `${base}${lineSuffix}`.slice(0, 180);
  }

  if (normFile.startsWith('/') || /^[A-Za-z]:\//.test(normFile)) {
    const base = extractSafeBasename(filePart) || 'external-file';
    return `${base}${lineSuffix}`.slice(0, 180);
  }

  const cleaned = redactHostPathsAndSecrets(raw.replace(/\\/g, '/'), cwd, env);
  return (cleaned || 'workspace').slice(0, 180);
}

function containsRawHostPath(serialized, env = process.env) {
  const text = String(serialized || '');
  for (const re of HOST_PATH_PATTERNS) {
    re.lastIndex = 0;
    if (re.test(text)) return true;
  }
  try {
    const home = getHomeDir(env);
    if (home && home.length > 3) {
      const posixHome = home.replace(/\\/g, '/');
      if (text.includes(home) || text.includes(posixHome)) return true;
    }
  } catch { /* ignore */ }
  return false;
}

function normalizeCategory(raw) {
  const val = String(raw || '').trim().toLowerCase();
  if (!ALLOWED_CATEGORY_SET.has(val)) {
    throw new Error(
      `Invalid verifiable win category "${val}": allowed categories are ${ALLOWED_CATEGORIES.join(', ')}`
    );
  }
  return val;
}

function normalizeSeverity(raw) {
  const val = String(raw || 'medium').trim().toLowerCase();
  if (!ALLOWED_SEVERITY_SET.has(val)) {
    throw new Error(
      `Invalid verifiable win severity "${val}": allowed severities are ${ALLOWED_SEVERITIES.join(', ')}`
    );
  }
  return val;
}

function computeDefaultVvu(category, severity) {
  const row = DEFAULT_VVU_TABLE[category];
  if (!row) return 0;
  return typeof row[severity] === 'number' ? row[severity] : 0;
}

function computeDeterministicWinId({ project, category, severity, location, proofType, contentSha256, title }) {
  const basis = [
    PERSONA_ID,
    project,
    category,
    severity,
    location,
    proofType || 'unverified',
    contentSha256 || sha256Hex(title || ''),
  ].join('|');
  return `nb-win-${sha256Hex(basis).slice(0, 16)}`;
}

function normalizeProof(rawProof, cwd, env) {
  if (!isPlainObject(rawProof)) {
    return {
      valid: false,
      proof: {
        proofType: 'unverified',
        proofRef: 'none',
        contentSha256: '',
        verifiedBy: 'unverified',
      },
    };
  }

  const rawType = String(rawProof.proofType || '').trim().toLowerCase();
  const typeValid = ALLOWED_PROOF_TYPE_SET.has(rawType);
  const proofType = typeValid ? rawType : (rawType ? rawType.slice(0, 48) : 'unverified');

  const proofRef = redactHostPathsAndSecrets(rawProof.proofRef || '', cwd, env).slice(0, 180);
  const verifiedBy = redactHostPathsAndSecrets(rawProof.verifiedBy || '', cwd, env).slice(0, 80);

  let digest = String(rawProof.contentSha256 || '').trim().toLowerCase();
  if (!digest && typeof rawProof.artifactPath === 'string' && rawProof.artifactPath.trim()) {
    digest = hashArtifactFile(rawProof.artifactPath.trim(), cwd ? path.resolve(cwd) : null);
  } else if (!digest && (typeof rawProof.artifactContent === 'string' || Buffer.isBuffer(rawProof.artifactContent))) {
    if (Buffer.byteLength(rawProof.artifactContent) > 0) {
      digest = sha256Hex(rawProof.artifactContent);
    }
  }

  const digestValid = SHA256_HEX_RE.test(digest);
  const valid = Boolean(typeValid && proofRef && digestValid && verifiedBy && verifiedBy !== 'unverified');

  return {
    valid,
    proof: {
      proofType: valid ? proofType : (typeValid ? proofType : 'unverified'),
      proofRef: proofRef || 'none',
      contentSha256: digestValid ? digest : '',
      verifiedBy: valid ? verifiedBy : 'unverified',
    },
  };
}

function buildVerifiableWin(input, options = {}) {
  if (!isPlainObject(input)) {
    throw new Error('Verifiable win input must be a plain object');
  }
  const env = options.env || process.env;
  const cwd = options.cwd || process.cwd();

  const category = normalizeCategory(input.category);
  const severity = normalizeSeverity(input.severity);
  const project = sanitizeProjectName(input.project || cwd, cwd);
  const location = sanitizeLocation(input.location, cwd, env);
  const title = redactHostPathsAndSecrets(input.title || `${category} (${severity})`, cwd, env).slice(0, 140)
    || `${category} (${severity})`;
  const evidence = redactHostPathsAndSecrets(input.evidence || '', cwd, env).slice(0, 320);

  const normalizedProof = normalizeProof(input.proof, cwd, env);

  // Strict verification contract:
  // verified is strictly true ONLY when caller explicitly sets verified === true AND
  // backing proof has a valid proofType, non-empty proofRef, verifiedBy, and 64-hex contentSha256.
  // Whenever verified === false, vvu is unconditionally forced to 0.
  const verified = input.verified === true && normalizedProof.valid;

  let vvu = 0;
  if (verified) {
    if (input.vvu !== undefined && input.vvu !== null) {
      const n = Number(input.vvu);
      if (Number.isFinite(n) && n >= 0) {
        vvu = Math.min(MAX_VVU, Math.round(n * 100) / 100);
      } else {
        vvu = computeDefaultVvu(category, severity);
      }
    } else {
      vvu = computeDefaultVvu(category, severity);
    }
  } else {
    vvu = 0;
  }

  let timestampUtc;
  if (typeof input.timestampUtc === 'string' && !Number.isNaN(Date.parse(input.timestampUtc))) {
    timestampUtc = new Date(input.timestampUtc).toISOString();
  } else if (options.now !== undefined) {
    timestampUtc = new Date(options.now).toISOString();
  } else {
    timestampUtc = new Date().toISOString();
  }

  const winId =
    typeof input.winId === 'string' && /^nb-win-[0-9a-f]{16}$/.test(input.winId)
      ? input.winId
      : computeDeterministicWinId({
          project,
          category,
          severity,
          location,
          proofType: normalizedProof.proof.proofType,
          contentSha256: normalizedProof.proof.contentSha256,
          title,
        });

  return {
    schema: SCHEMA_VERSION,
    winId,
    timestampUtc,
    project,
    personaId: PERSONA_ID,
    displayName: DISPLAY_NAME,
    bucket: BUCKET,
    category,
    severity,
    title,
    location,
    evidence,
    verified,
    vvu,
    proof: normalizedProof.proof,
  };
}

function serializeWinLine(record, env = process.env) {
  const clone = { ...record };
  let line = JSON.stringify(clone).replace(/\r/g, '') + '\n';
  if (Buffer.byteLength(line, 'utf8') >= MAX_WIN_LINE_BYTES) {
    clone.evidence = String(clone.evidence || '').slice(0, 120);
    clone.title = String(clone.title || '').slice(0, 80);
    line = JSON.stringify(clone).replace(/\r/g, '') + '\n';
  }
  if (Buffer.byteLength(line, 'utf8') >= MAX_WIN_LINE_BYTES) {
    throw new Error(`Verifiable win record exceeds < ${MAX_WIN_LINE_BYTES} UTF-8 bytes`);
  }
  if (containsRawHostPath(line, env)) {
    throw new Error('Refusing to emit verifiable win containing raw host or home directory path');
  }
  return line;
}

function emitVerifiableWin(input, options = {}) {
  const env = options.env || process.env;
  const cwd = options.cwd || process.cwd();
  const scope = options.scope || 'crew';

  const record = buildVerifiableWin(input, { env, cwd, now: options.now });
  const line = serializeWinLine(record, env);

  const targets = [];
  if (options.targetPath) {
    targets.push({ file: path.resolve(options.targetPath), stopDir: options.stopDir || null });
  } else {
    if (scope === 'crew' || scope === 'both') {
      targets.push({ file: resolveCrewWinsPath(env), stopDir: null });
    }
    if (scope === 'repo' || scope === 'both') {
      const repoRoot = path.resolve(cwd);
      targets.push({ file: resolveRepoWinsPath(repoRoot), stopDir: repoRoot });
    }
  }

  if (targets.length === 0) {
    throw new Error(`Invalid scope "${scope}": expected "crew", "repo", or "both"`);
  }

  const writtenPaths = [];
  for (const target of targets) {
    assertNoAncestorSymlinks(target.file, 'Crew verifiable wins log', target.stopDir);
    assertNotSymlinkIfExists(target.file, 'Crew verifiable wins log');
    appendNoFollow(target.file, line, 'Crew verifiable wins log', 0o600, target.stopDir);
    writtenPaths.push(target.file);
  }

  return {
    record,
    paths: writtenPaths,
    bytes: Buffer.byteLength(line, 'utf8'),
  };
}

function emitGuardBlockWin({ tool, kind, location, reason, cwd = process.cwd(), env = process.env, scope = 'crew' } = {}) {
  const safeKind = String(kind || 'guard-block').trim().toLowerCase().replace(/[^a-z0-9_-]/g, '-');
  const safeTool = String(tool || 'tool').trim().slice(0, 32);
  const safeLocation = sanitizeLocation(location || 'workspace', cwd, env);
  const safeReason = redactHostPathsAndSecrets(reason || `Blocked ${safeKind}`, cwd, env);
  const severity = ['secret', 'vibes-tamper', 'crew-policy-tamper', 'memory-poisoning', 'source-dlp'].includes(safeKind)
    ? 'critical'
    : 'high';

  const proofBasis = JSON.stringify({
    kind: safeKind,
    tool: safeTool,
    location: safeLocation,
    reason: safeReason,
  });

  return emitVerifiableWin(
    {
      category: 'guard_block',
      severity,
      title: `PreToolUse guard blocked ${safeKind} on ${safeTool}`,
      location: safeLocation,
      evidence: safeReason,
      verified: true,
      proof: {
        proofType: 'guard_deny',
        proofRef: `guard:${safeKind}:${safeTool}`,
        contentSha256: sha256Hex(proofBasis),
        verifiedBy: 'hooks/guard.js',
      },
    },
    { cwd, env, scope }
  );
}

function emitBoundaryDriftWin({ added = [], cwd = process.cwd(), env = process.env, artifactPath = null, diffPayload = null, scope = 'crew' } = {}) {
  const safeAdded = Array.isArray(added) ? added.map((s) => String(s || '').trim()).filter(Boolean) : [];
  if (safeAdded.length === 0) return null;

  let digest = '';
  let proofRef = `boundary-diff:${safeAdded.length}-added`;
  if (artifactPath && fs.existsSync(artifactPath)) {
    digest = hashArtifactFile(artifactPath, path.resolve(cwd));
    proofRef = sanitizeLocation(artifactPath, cwd, env);
  } else {
    digest = sha256Hex(JSON.stringify(diffPayload || { added: safeAdded }));
  }

  const sample = safeAdded.slice(0, 4).join(', ') + (safeAdded.length > 4 ? ` (+${safeAdded.length - 4} more)` : '');
  return emitVerifiableWin(
    {
      category: 'boundary_drift',
      severity: safeAdded.length >= 3 ? 'high' : 'medium',
      title: `Caught ${safeAdded.length} unreviewed trust-boundary expansion(s)`,
      location: safeAdded[0],
      evidence: `Added boundary sinks not in .neckbeard.json baseline: ${sample}`,
      verified: true,
      proof: {
        proofType: 'boundary_diff',
        proofRef,
        contentSha256: digest,
        verifiedBy: 'engine/risk-diff.js',
      },
    },
    { cwd, env, scope }
  );
}

function emitGateScanWins({ findings = [], cwd = process.cwd(), env = process.env, artifactPath = null, scope = 'crew' } = {}) {
  if (!Array.isArray(findings) || findings.length === 0) return [];

  const actionableFindings = findings.filter((f) => {
    const sev = String(f && f.severity ? f.severity : '').toLowerCase();
    return sev === 'critical' || sev === 'high' || sev === 'must-fix' || sev === 'should-fix';
  });
  if (actionableFindings.length === 0) return [];

  let artifactDigest = '';
  let artifactRef = 'gate-scan:findings';
  if (artifactPath && fs.existsSync(artifactPath)) {
    artifactDigest = hashArtifactFile(artifactPath, path.resolve(cwd));
    artifactRef = sanitizeLocation(artifactPath, cwd, env);
  }

  const safeGroup = actionableFindings.filter((f) => f.gate === 'Safe');
  const fastGroup = actionableFindings.filter((f) => f.gate === 'Fast@Load');
  const emitted = [];

  for (const [category, group, label] of [
    ['security_finding', safeGroup, 'Safe gate structural security finding(s)'],
    ['perf_scalability', fastGroup, 'Fast@Load scalability finding(s)'],
  ]) {
    if (group.length === 0) continue;
    const hasCritical = group.some((f) => String(f.severity || '').toLowerCase() === 'critical');
    const hasHigh = group.some((f) => {
      const s = String(f.severity || '').toLowerCase();
      return s === 'high' || s === 'must-fix';
    });
    const severity = hasCritical ? 'critical' : (hasHigh ? 'high' : 'medium');
    const top = group[0];
    const loc = top && top.file ? `${top.file}${top.line ? `:${top.line}` : ''}` : 'workspace';
    const rules = [...new Set(group.map((f) => f.ruleId).filter(Boolean))].slice(0, 5).join(', ');
    const digest = artifactDigest || sha256Hex(JSON.stringify(group));

    emitted.push(
      emitVerifiableWin(
        {
          category,
          severity,
          title: `gate-scan flagged ${group.length} ${label}`,
          location: loc,
          evidence: `Rules triggered: ${rules || category} (${group.length} finding(s))`,
          verified: true,
          proof: {
            proofType: 'gate_scan',
            proofRef: artifactRef,
            contentSha256: digest,
            verifiedBy: 'engine/gate-scan.js',
          },
        },
        { cwd, env, scope }
      )
    );
  }

  return emitted;
}

function emitTestBackedWin({
  category = 'perf_scalability',
  severity = 'medium',
  title,
  location,
  evidence,
  testExitCode,
  testCommand = 'npm test',
  artifactPath = null,
  artifactContent = null,
  vvu,
  cwd = process.cwd(),
  env = process.env,
  scope = 'crew',
} = {}) {
  const passed = testExitCode === 0;
  let contentSha256 = '';
  let proofRef = redactHostPathsAndSecrets(testCommand || 'test-run', cwd, env);

  if (artifactPath && fs.existsSync(artifactPath)) {
    contentSha256 = hashArtifactFile(artifactPath, path.resolve(cwd));
    proofRef = sanitizeLocation(artifactPath, cwd, env);
  } else if (typeof artifactContent === 'string' && artifactContent.length > 0) {
    contentSha256 = sha256Hex(artifactContent);
  }

  return emitVerifiableWin(
    {
      category,
      severity,
      title,
      location,
      evidence,
      verified: passed && SHA256_HEX_RE.test(contentSha256),
      vvu,
      proof: {
        proofType: 'test_pass',
        proofRef,
        contentSha256,
        verifiedBy: passed ? `exit-code:0 (${redactHostPathsAndSecrets(testCommand, cwd, env).slice(0, 48)})` : 'unverified',
      },
    },
    { cwd, env, scope }
  );
}

function readVerifiableWins(options = {}) {
  const env = options.env || process.env;
  const filePath = options.targetPath ? path.resolve(options.targetPath) : resolveCrewWinsPath(env);
  const stopDir = options.stopDir || null;
  const projectFilter = options.project ? sanitizeProjectName(options.project) : null;

  let raw;
  try {
    raw = readRegularFileBounded(filePath, MAX_WINS_READ_BYTES, 'Crew verifiable wins log', stopDir);
  } catch (err) {
    if (err && err.code === 'ENOENT') return [];
    throw err;
  }

  const out = [];
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed.startsWith('{')) continue;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      continue;
    }
    if (!isPlainObject(parsed) || parsed.schema !== SCHEMA_VERSION) continue;
    if (options.personaId && parsed.personaId !== options.personaId) continue;
    if (projectFilter && parsed.project !== projectFilter) continue;
    out.push(parsed);
  }
  return out;
}

function summarizeVerifiableWins(options = {}) {
  const env = options.env || process.env;
  const filePath = options.targetPath ? path.resolve(options.targetPath) : resolveCrewWinsPath(env);
  const wins = readVerifiableWins({ ...options, targetPath: filePath, personaId: PERSONA_ID });
  const byCategory = {};
  const seenIds = new Set();
  let verifiedCount = 0;
  let unverifiedCount = 0;
  let totalVvu = 0;

  for (const w of wins) {
    if (w.winId && seenIds.has(w.winId)) continue;
    if (w.winId) seenIds.add(w.winId);
    const hasValidDigest = isPlainObject(w.proof) && SHA256_HEX_RE.test(String(w.proof.contentSha256 || ''));
    const isVerified = w.verified === true && hasValidDigest;
    if (isVerified) {
      verifiedCount += 1;
      const v = Number(w.vvu);
      if (Number.isFinite(v) && v > 0) totalVvu += v;
    } else {
      unverifiedCount += 1;
    }
    const cat = String(w.category || 'unknown');
    byCategory[cat] = (byCategory[cat] || 0) + 1;
  }

  return {
    path: filePath,
    totalUnique: seenIds.size,
    verifiedCount,
    unverifiedCount,
    totalVvu: Math.round(totalVvu * 100) / 100,
    byCategory,
  };
}

function parseCliArgs(argv = []) {
  const opts = {
    mode: 'summary',
    scope: 'crew',
    verified: false,
    json: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = String(argv[i]);
    if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--summary') opts.mode = 'summary';
    else if (arg === '--emit') opts.mode = 'emit';
    else if (arg === '--json') opts.json = true;
    else if (arg === '--verified') opts.verified = true;
    else if (arg === '--unverified') opts.verified = false;
    else if (arg === '--scope') opts.scope = String(argv[++i] || '').trim();
    else if (arg === '--project') opts.project = String(argv[++i] || '');
    else if (arg === '--category') opts.category = String(argv[++i] || '');
    else if (arg === '--severity') opts.severity = String(argv[++i] || '');
    else if (arg === '--title') opts.title = String(argv[++i] || '');
    else if (arg === '--location') opts.location = String(argv[++i] || '');
    else if (arg === '--evidence') opts.evidence = String(argv[++i] || '');
    else if (arg === '--proof-type') opts.proofType = String(argv[++i] || '');
    else if (arg === '--proof-ref') opts.proofRef = String(argv[++i] || '');
    else if (arg === '--verified-by') opts.verifiedBy = String(argv[++i] || '');
    else if (arg === '--artifact') opts.artifactPath = String(argv[++i] || '');
    else if (arg === '--proof-content') opts.artifactContent = String(argv[++i] || '');
    else if (arg === '--sha256') opts.contentSha256 = String(argv[++i] || '');
    else if (arg === '--exit-code') opts.exitCode = Number(argv[++i]);
    else if (arg === '--vvu') opts.vvu = Number(argv[++i]);
    else throw new Error(`Unknown option: ${arg.slice(0, 80)}`);
  }
  return opts;
}

if (require.main === module) {
  let cli;
  try {
    cli = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exit(1);
  }

  if (cli.help) {
    process.stdout.write([
      'Usage: node hooks/wins.js [--summary | --emit [options]] [--json]',
      '',
      'Emit a verifiable crew.verifiable-wins.v1 record for CrewFlashMob Crew HQ (~/.config/crew/telemetry/wins.jsonl):',
      '  --emit --category <guard_block|perf_scalability|security_finding|boundary_drift>',
      '         --severity <critical|high|medium|low|info> --title <text> --location <relpath>',
      '         --evidence <text> --proof-type <type> --proof-ref <ref> --verified-by <verifier>',
      '         [--artifact <file> | --proof-content <text> | --sha256 <64-hex>]',
      '         [--exit-code 0] [--verified] [--vvu <num>] [--scope crew|repo|both]',
    ].join('\n') + '\n');
    process.exit(0);
  }

  try {
    if (cli.mode === 'emit') {
      const exitVerified = cli.exitCode !== undefined ? cli.exitCode === 0 : true;
      const result = emitVerifiableWin(
        {
          project: cli.project,
          category: cli.category,
          severity: cli.severity,
          title: cli.title,
          location: cli.location,
          evidence: cli.evidence,
          verified: cli.verified && exitVerified,
          vvu: cli.vvu,
          proof: {
            proofType: cli.proofType,
            proofRef: cli.proofRef,
            contentSha256: cli.contentSha256,
            artifactPath: cli.artifactPath,
            artifactContent: cli.artifactContent,
            verifiedBy: cli.verifiedBy,
          },
        },
        { cwd: process.cwd(), env: process.env, scope: cli.scope }
      );
      process.stdout.write(JSON.stringify(result.record) + '\n');
    } else {
      const summary = summarizeVerifiableWins({
        env: process.env,
        project: cli.project,
      });
      if (cli.json) {
        process.stdout.write(JSON.stringify(summary) + '\n');
      } else {
        process.stdout.write(
          `NeckBeard Verifiable Wins (Crew HQ): ${summary.verifiedCount} verified (${summary.totalVvu} VVU)` +
          `${summary.unverifiedCount ? ` · ${summary.unverifiedCount} unverified (0 VVU)` : ''}\n`
        );
      }
    }
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exit(1);
  }
}

module.exports = {
  SCHEMA_VERSION,
  PERSONA_ID,
  DISPLAY_NAME,
  BUCKET,
  ALLOWED_CATEGORIES,
  ALLOWED_SEVERITIES,
  ALLOWED_PROOF_TYPES,
  SHA256_HEX_RE,
  MAX_WIN_LINE_BYTES,
  DEFAULT_VVU_TABLE,
  sha256Hex,
  hashArtifactFile,
  resolveCrewWinsPath,
  resolveRepoWinsPath,
  sanitizeProjectName,
  sanitizeLocation,
  redactHostPathsAndSecrets,
  containsRawHostPath,
  computeDefaultVvu,
  computeDeterministicWinId,
  buildVerifiableWin,
  serializeWinLine,
  emitVerifiableWin,
  emitGuardBlockWin,
  emitBoundaryDriftWin,
  emitGateScanWins,
  emitTestBackedWin,
  readVerifiableWins,
  summarizeVerifiableWins,
  parseCliArgs,
};
