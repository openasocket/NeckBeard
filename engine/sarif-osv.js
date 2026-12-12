#!/usr/bin/env node
'use strict';
// Enclave-safe TinFoil SARIF v2.1.0 remediation bridge and offline OSV/RustSec/GHSA + CISA KEV/EPSS checker.
// Zero third-party dependencies, zero outbound network I/O.
// - `--sarif <path>`: ingests bounded SARIF v2.1.0 JSON (<= 8 MiB, O_NOFOLLOW, no ancestor symlinks),
//   normalizes findings, deduplicates variants, cross-ranks findings on .neckbeard.json [ext]->[int]
//   boundary bridges and optional local CISA KEV/EPSS records, and emits compact <= 8 KiB JSON.
// - `--cve [repo-root]`: validates $CREW_CONFIG_DIR/datasets/osv-rustsec/ (current.json + pinned SHA-256
//   when present, O_NOFOLLOW, fail-closed on tampering/symlinks), parses bounded lockfiles
//   (package-lock.json, Cargo.lock, requirements.txt <= 4 MiB each), matches advisories offline,
//   cross-ranks with $CREW_CONFIG_DIR/datasets/cisa-kev-epss/ + .neckbeard.json bridges, and returns
//   graceful exit 0 `{ status: "dataset-not-synced", ... }` when osv-rustsec is unsynced.

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const {
  assertNonEmptyPath,
  assertNotSymlinkIfExists,
  assertNoAncestorSymlinks,
  isPlainObject,
  readRegularFileBounded,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');
const { getCrewConfigDir } = require('../hooks/ensemble');
const {
  findSensitiveMatch,
  parseIndirectBridgeEntry,
  readProjectConfig,
  sanitizeLoad,
} = require('../hooks/surface');

const MAX_STDOUT_BYTES = 8192;
const MAX_SARIF_BYTES = 8 * 1024 * 1024;
const MAX_LOCKFILE_BYTES = 4 * 1024 * 1024;
const MAX_MANIFEST_BYTES = 2 * 1024 * 1024;
const MAX_DATASET_FILE_BYTES = 32 * 1024 * 1024;
const MAX_DATASET_TOTAL_BYTES = 64 * 1024 * 1024;
const MAX_DATASET_FILES = 256;
const MAX_SARIF_RESULTS = 50000;
const MAX_SARIF_CODEFLOWS = 4;
const MAX_SARIF_THREADFLOWS = 4;
const MAX_SARIF_FLOW_LOCATIONS = 32;
const MAX_SEMGREP_TRACE_DEPTH = 8;
const MAX_ADVISORY_RECORDS = 200000;
const MAX_PACKAGES_PER_MANIFEST = 20000;
const MAX_BRIDGE_SOURCE_FILES = 64;
const MAX_BRIDGE_SOURCE_BYTES = 200 * 1024;
const READ_CHUNK_MAX_BYTES = 65536;
const HIGH_EPSS_THRESHOLD = 0.70;

const DATASET_OSV_RUSTSEC = 'osv-rustsec';
const DATASET_CISA_KEV_EPSS = 'cisa-kev-epss';
const DATASET_HINTS = Object.freeze({
  [DATASET_OSV_RUSTSEC]: 'crew datasets sync --dataset osv-rustsec',
  [DATASET_CISA_KEV_EPSS]: 'crew datasets sync --dataset cisa-kev-epss',
});

const EXTERNAL_CATEGORIES = Object.freeze(['ingress', 'egress', 'supply']);
const INTERNAL_CATEGORIES = Object.freeze(['auth', 'data', 'exec', 'ai']);

const SEVERITY_RANK = Object.freeze({
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
});

const SEVERITY_BASE_SCORE = Object.freeze({
  critical: 400,
  high: 300,
  medium: 200,
  low: 100,
  info: 50,
});

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const ANSI_ESCAPE_RE = /\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])/g;
const BIDI_CONTROL_RE = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/g;
const SHA256_RE = /^(?:sha256:)?([0-9a-f]{64})$/i;
const CWE_RE = /\bCWE-0*(\d{1,5})\b/gi;
const CVE_RE = /\bCVE-\d{4}-\d{4,7}\b/gi;
const SAFE_REL_PATH_RE = /^[\w.@+\/-]+$/;
const DATASET_DATA_EXT_RE = /\.(?:json|jsonl|ndjson|csv)$/i;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function truncateUtf8(str, maxBytes) {
  const s = String(str || '');
  if (maxBytes <= 0) return '';
  if (Buffer.byteLength(s, 'utf8') <= maxBytes) return s;
  let out = '';
  let used = 0;
  for (const ch of s) {
    const len = Buffer.byteLength(ch, 'utf8');
    if (used + len > maxBytes) break;
    out += ch;
    used += len;
  }
  return out;
}

function sanitizeText(raw, maxChars = 240) {
  const cleaned = String(raw || '')
    .replace(ANSI_ESCAPE_RE, '')
    .replace(BIDI_CONTROL_RE, '')
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, ' ')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\[((?:CREW|NECKBEARD)-[A-Z0-9_-]+)\]/gi, '($1)')
    .replace(/\s{2,}/g, ' ')
    .trim();
  if (!cleaned) return '';
  const clipped = cleaned.length > maxChars ? cleaned.slice(0, maxChars) : cleaned;
  if (findSensitiveMatch(clipped)) {
    const safe = sanitizeLoad(clipped);
    return safe.length > maxChars ? safe.slice(0, maxChars) : safe;
  }
  return clipped;
}

function isEnclaveEnabled(opts = {}, env = process.env) {
  if (opts && opts.enclave === true) return true;
  const safeEnv = env && typeof env === 'object' ? env : {};
  const raw = String(safeEnv.CREW_ENCLAVE || '').trim().toLowerCase();
  return raw === '1' || raw === 'true' || raw === 'yes';
}

function formatTimestamp(nowDate = new Date()) {
  const iso = (nowDate instanceof Date ? nowDate : new Date(nowDate)).toISOString();
  return iso.replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
}

function isPathInsideBase(targetPath, baseDir) {
  const rel = path.relative(path.resolve(baseDir), path.resolve(targetPath));
  return Boolean(rel && rel !== '.' && rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
}

function resolveContainedPath(baseDir, relPath, label = 'path') {
  assertNonEmptyPath(relPath, label);
  if (CONTROL_CHAR_RE.test(relPath)) {
    throw new Error(`Invalid ${label}: contains control characters`);
  }
  if (path.isAbsolute(relPath) || /^[A-Za-z]:[\\/]/.test(relPath)) {
    throw new Error(`Refusing absolute ${label} outside base directory: ${relPath}`);
  }
  const normalizedPosix = relPath.replace(/\\/g, '/');
  const segments = normalizedPosix.split('/');
  for (const seg of segments) {
    if (seg === '..') {
      throw new Error(`Refusing path traversal in ${label}: ${relPath}`);
    }
  }
  const resolvedBase = path.resolve(baseDir);
  const resolved = path.resolve(resolvedBase, relPath);
  if (resolved !== resolvedBase && !isPathInsideBase(resolved, resolvedBase)) {
    throw new Error(`Refusing ${label} escaping base directory: ${relPath}`);
  }
  return resolved;
}

function readRegularBufferBounded(filePath, maxBytes, label = 'file', stopDir = null) {
  assertNonEmptyPath(filePath, label);
  if (CONTROL_CHAR_RE.test(filePath)) {
    throw new Error(`Invalid ${label}: contains control characters`);
  }
  if (typeof maxBytes !== 'number' || !Number.isInteger(maxBytes) || maxBytes < 0) {
    throw new Error(`Invalid maxBytes for ${label}: expected non-negative integer`);
  }

  const resolved = assertNoAncestorSymlinks(filePath, label, stopDir);
  const lst = fs.lstatSync(resolved);
  if (lst.isSymbolicLink()) {
    throw new Error(`Refusing symlink at ${label}: ${resolved}`);
  }
  if (!lst.isFile()) {
    throw new Error(`Refusing non-regular file at ${label}: ${resolved}`);
  }
  if (lst.size > maxBytes) {
    throw new Error(`${label} exceeds max size of ${maxBytes} bytes (${lst.size} bytes): ${resolved}`);
  }

  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0);
  let fd;
  try {
    fd = fs.openSync(resolved, flags);
  } catch (err) {
    if (err && err.code === 'ELOOP') {
      throw new Error(`Refusing symlink at ${label}: ${resolved}`);
    }
    throw err;
  }

  try {
    const fst = fs.fstatSync(fd);
    if (!fst.isFile()) {
      throw new Error(`Refusing non-regular file at ${label}: ${resolved}`);
    }
    if (fst.size > maxBytes) {
      throw new Error(`${label} exceeds max size of ${maxBytes} bytes (${fst.size} bytes): ${resolved}`);
    }

    const chunkSize = Math.min(Math.max(maxBytes + 1, 1), READ_CHUNK_MAX_BYTES);
    const buf = Buffer.allocUnsafe(chunkSize);
    const chunks = [];
    let total = 0;

    while (true) {
      const toRead = Math.min(buf.length, (maxBytes - total) + 1);
      const bytesRead = fs.readSync(fd, buf, 0, toRead, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) {
        throw new Error(`${label} exceeds max size of ${maxBytes} bytes: ${resolved}`);
      }
      chunks.push(Buffer.from(buf.subarray(0, bytesRead)));
    }

    return Buffer.concat(chunks, total);
  } finally {
    fs.closeSync(fd);
  }
}

function parseSha256Digest(rawDigest, label = 'sha256') {
  if (typeof rawDigest !== 'string') {
    throw new Error(`Invalid ${label}: expected 64-character hex SHA-256 digest`);
  }
  const m = SHA256_RE.exec(rawDigest.trim());
  if (!m) {
    throw new Error(`Invalid ${label}: expected 64-character hex SHA-256 digest`);
  }
  return m[1].toLowerCase();
}

function verifyBufferSha256(buf, expectedHex, label) {
  const expected = parseSha256Digest(expectedHex, `expected SHA-256 for ${label}`);
  const actual = crypto.createHash('sha256').update(buf).digest('hex');
  const aBuf = Buffer.from(actual, 'hex');
  const eBuf = Buffer.from(expected, 'hex');
  if (aBuf.length !== eBuf.length || !crypto.timingSafeEqual(aBuf, eBuf)) {
    throw new Error(`SHA-256 mismatch for ${label}: expected ${expected}, got ${actual}`);
  }
  return actual;
}

function validateRepoRoot(repoRootInput) {
  assertNonEmptyPath(repoRootInput, 'repo root');
  if (CONTROL_CHAR_RE.test(repoRootInput)) {
    throw new Error('Invalid repo root: contains control characters');
  }
  const resolved = assertNoAncestorSymlinks(repoRootInput, 'repo root');
  const st = assertNotSymlinkIfExists(resolved, 'repo root');
  if (!st || !st.isDirectory()) {
    throw new Error(`Repo root does not exist or is not a directory: ${repoRootInput}`);
  }
  return resolved;
}

function getAllowedTempRoots(env = process.env) {
  const roots = new Set();
  const addRoot = (candidate) => {
    if (typeof candidate !== 'string' || !candidate.trim()) return;
    roots.add(path.resolve(candidate));
    try {
      roots.add(fs.realpathSync(candidate));
    } catch {
      // ignore if temp root does not yet exist
    }
  };
  addRoot(os.tmpdir());
  if (env && typeof env === 'object' && env.CREW_TMP_DIR) {
    addRoot(env.CREW_TMP_DIR);
  }
  return [...roots];
}

function validateOutPath(repoRoot, mode, explicitOut, nowDate = new Date(), env = process.env) {
  const resolvedRoot = path.resolve(repoRoot);
  if (explicitOut) {
    assertNonEmptyPath(explicitOut, '--out');
    if (CONTROL_CHAR_RE.test(explicitOut)) {
      throw new Error('Invalid --out path: contains control characters');
    }
    const isAbs = path.isAbsolute(explicitOut) || /^[A-Za-z]:[\\/]/.test(explicitOut);
    const resolvedOut = isAbs
      ? path.resolve(explicitOut)
      : path.resolve(resolvedRoot, explicitOut);
    const rel = path.relative(resolvedRoot, resolvedOut);
    const insideRepo = Boolean(rel && rel !== '.' && rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
    if (!isAbs && !insideRepo) {
      throw new Error(`Refusing relative --out outside repo root: ${explicitOut}`);
    }
    if (isAbs && !insideRepo) {
      const allowedTemps = getAllowedTempRoots(env);
      const insideTemp = allowedTemps.some((tmpRoot) => isPathInsideBase(resolvedOut, tmpRoot));
      if (!insideTemp) {
        throw new Error(`Refusing --out outside repo root or temp directory: ${explicitOut}`);
      }
    }
    assertNoAncestorSymlinks(resolvedOut, '--out', insideRepo ? resolvedRoot : null);
    const st = assertNotSymlinkIfExists(resolvedOut, '--out');
    if (st && !st.isFile()) {
      throw new Error(`Refusing non-regular file path for --out: ${explicitOut}`);
    }
    const display = insideRepo ? rel.split(path.sep).join('/') : resolvedOut;
    return { resolved: resolvedOut, display, insideRepo, explicit: true };
  }

  const ts = formatTimestamp(nowDate);
  const safeMode = mode === 'cve' || mode === 'sarif-cve' ? mode : 'sarif';
  const dir = path.join(resolvedRoot, '.local', 'neckbeard-sarif');
  const fileName = `${safeMode}-${ts}.json`;
  const resolvedArtifact = path.join(dir, fileName);
  assertNoAncestorSymlinks(resolvedArtifact, 'sarif-osv artifact', resolvedRoot);
  const st = assertNotSymlinkIfExists(resolvedArtifact, 'sarif-osv artifact');
  if (st && !st.isFile()) {
    throw new Error(`Refusing non-regular file at sarif-osv artifact path: ${fileName}`);
  }
  return {
    resolved: resolvedArtifact,
    display: `.local/neckbeard-sarif/${fileName}`,
    insideRepo: true,
    explicit: false,
  };
}

// --- Offline Dataset Loader ($CREW_CONFIG_DIR/datasets/<datasetName>/) ---

function collectManifestFileSpecs(obj, baseDir, datasetDir, out) {
  if (!isPlainObject(obj)) return;

  const byResolved = new Map();
  for (const existing of out) {
    byResolved.set(existing.resolved, existing);
  }

  const pushSpec = (rawRel, rawSha) => {
    if (typeof rawRel !== 'string' || !rawRel.trim()) {
      throw new Error('Dataset manifest contains an invalid empty file path');
    }
    const trimmedRel = rawRel.trim();
    const resolved = resolveContainedPath(baseDir, trimmedRel, `dataset file "${trimmedRel}"`);
    if (!isPathInsideBase(resolved, datasetDir)) {
      throw new Error(`Dataset manifest file escapes dataset directory: ${trimmedRel}`);
    }
    const sha256 = rawSha !== undefined && rawSha !== null && rawSha !== ''
      ? parseSha256Digest(String(rawSha), `SHA-256 for ${trimmedRel}`)
      : null;
    const relFromDataset = path.relative(datasetDir, resolved).split(path.sep).join('/');
    const existing = byResolved.get(resolved);
    if (!existing) {
      if (out.length >= MAX_DATASET_FILES) {
        throw new Error(`Dataset manifest exceeds maximum file count of ${MAX_DATASET_FILES}`);
      }
      const entry = { resolved, relPath: relFromDataset, sha256 };
      out.push(entry);
      byResolved.set(resolved, entry);
    } else if (sha256) {
      if (existing.sha256 && existing.sha256 !== sha256) {
        throw new Error(`Conflicting SHA-256 entries for dataset file "${relFromDataset}"`);
      }
      existing.sha256 = sha256;
    }
  };

  if (Array.isArray(obj.files)) {
    for (const item of obj.files) {
      if (typeof item === 'string') {
        pushSpec(item, null);
      } else if (isPlainObject(item)) {
        const rel = item.path || item.file || item.name;
        const sha = item.sha256 || item.digest || item.hash || null;
        pushSpec(rel, sha);
      } else {
        throw new Error('Dataset manifest "files" array must contain file paths or objects');
      }
    }
  } else if (isPlainObject(obj.files)) {
    for (const [rel, val] of Object.entries(obj.files)) {
      if (FORBIDDEN_KEYS.has(rel)) continue;
      if (typeof val === 'string') {
        pushSpec(rel, val);
      } else if (isPlainObject(val)) {
        pushSpec(rel, val.sha256 || val.digest || val.hash || null);
      } else {
        throw new Error(`Invalid file entry for "${rel}" in dataset manifest`);
      }
    }
  }

  for (const mapKey of ['checksums', 'digests']) {
    if (isPlainObject(obj[mapKey])) {
      for (const [rel, val] of Object.entries(obj[mapKey])) {
        if (FORBIDDEN_KEYS.has(rel)) continue;
        pushSpec(rel, String(val || ''));
      }
    }
  }

  if (isPlainObject(obj.sha256)) {
    for (const [rel, val] of Object.entries(obj.sha256)) {
      if (FORBIDDEN_KEYS.has(rel)) continue;
      pushSpec(rel, String(val || ''));
    }
  }

  const singleFile = obj.file || obj.dataFile || (typeof obj.path === 'string' && DATASET_DATA_EXT_RE.test(obj.path) ? obj.path : null);
  if (singleFile) {
    const singleSha = typeof obj.sha256 === 'string'
      ? obj.sha256
      : (typeof obj.digest === 'string' ? obj.digest : null);
    pushSpec(singleFile, singleSha);
  }
}

function scanDatasetDirDataFiles(dirPath, datasetDir) {
  assertNoAncestorSymlinks(dirPath, 'dataset directory', datasetDir);
  const st = assertNotSymlinkIfExists(dirPath, 'dataset directory');
  if (!st || !st.isDirectory()) {
    throw new Error(`Dataset directory is not a regular directory: ${dirPath}`);
  }
  const names = fs.readdirSync(dirPath).sort();
  const specs = [];
  for (const name of names) {
    if (name === 'current.json' || name === 'manifest.json') continue;
    const full = path.join(dirPath, name);
    const entryStat = assertNotSymlinkIfExists(full, `dataset entry "${name}"`);
    if (!entryStat) continue;
    if (entryStat.isFile() && DATASET_DATA_EXT_RE.test(name)) {
      const relPath = path.relative(datasetDir, full).split(path.sep).join('/');
      specs.push({ resolved: full, relPath, sha256: null });
    }
  }
  return specs;
}

function loadOfflineDataset(datasetName, env = process.env) {
  const configDir = getCrewConfigDir(env);
  assertNonEmptyPath(configDir, 'CREW_CONFIG_DIR');
  if (CONTROL_CHAR_RE.test(configDir)) {
    throw new Error('Invalid CREW_CONFIG_DIR: contains control characters');
  }
  const resolvedConfigDir = path.resolve(configDir);
  const datasetsRoot = path.join(resolvedConfigDir, 'datasets');
  const datasetDir = path.join(datasetsRoot, datasetName);

  // Fail closed on symlinks anywhere on the dataset path or its ancestors.
  assertNoAncestorSymlinks(datasetDir, `${datasetName} dataset directory`);
  const dirStat = assertNotSymlinkIfExists(datasetDir, `${datasetName} dataset directory`);
  if (!dirStat) {
    return {
      synced: false,
      status: 'dataset-not-synced',
      dataset: datasetName,
      hint: DATASET_HINTS[datasetName] || `crew datasets sync --dataset ${datasetName}`,
      digestVerified: false,
      verifiedFileCount: 0,
      version: null,
      files: [],
    };
  }
  if (!dirStat.isDirectory()) {
    throw new Error(`Refusing non-directory at ${datasetName} dataset path: ${datasetDir}`);
  }

  const currentPath = path.join(datasetDir, 'current.json');
  const rootManifestPath = path.join(datasetDir, 'manifest.json');
  const currentStat = assertNotSymlinkIfExists(currentPath, `${datasetName}/current.json`);
  const rootManifestStat = assertNotSymlinkIfExists(rootManifestPath, `${datasetName}/manifest.json`);

  let version = null;
  let manifestVerified = false;
  const specs = [];

  if (currentStat) {
    if (!currentStat.isFile()) {
      throw new Error(`Refusing non-regular file at ${datasetName}/current.json`);
    }
    const rawCurrent = readRegularBufferBounded(currentPath, MAX_MANIFEST_BYTES, `${datasetName}/current.json`, datasetDir);
    let currentObj;
    try {
      currentObj = JSON.parse(rawCurrent.toString('utf8'));
    } catch (err) {
      throw new Error(`Invalid JSON in ${datasetName}/current.json: ${err.message}`);
    }
    if (!isPlainObject(currentObj)) {
      throw new Error(`Expected JSON object in ${datasetName}/current.json`);
    }

    version = typeof currentObj.version === 'string' && currentObj.version.trim()
      ? sanitizeText(currentObj.version, 64)
      : (typeof currentObj.snapshot === 'string' && currentObj.snapshot.trim()
        ? sanitizeText(currentObj.snapshot, 64)
        : null);

    let snapshotDir = datasetDir;
    const rawSubdir =
      (typeof currentObj.dir === 'string' && currentObj.dir.trim()) ||
      (typeof currentObj.snapshotDir === 'string' && currentObj.snapshotDir.trim()) ||
      (typeof currentObj.current === 'string' && !DATASET_DATA_EXT_RE.test(currentObj.current) && currentObj.current.trim()) ||
      (typeof currentObj.active === 'string' && !DATASET_DATA_EXT_RE.test(currentObj.active) && currentObj.active.trim()) ||
      (typeof currentObj.snapshot === 'string' && !DATASET_DATA_EXT_RE.test(currentObj.snapshot) && currentObj.snapshot.trim()) ||
      (typeof currentObj.path === 'string' && !DATASET_DATA_EXT_RE.test(currentObj.path) && currentObj.path.trim()) ||
      null;

    if (rawSubdir) {
      const candidateDir = resolveContainedPath(datasetDir, rawSubdir, `${datasetName} snapshot dir`);
      assertNoAncestorSymlinks(candidateDir, `${datasetName} snapshot dir`, datasetDir);
      const subStat = assertNotSymlinkIfExists(candidateDir, `${datasetName} snapshot dir`);
      if (subStat && subStat.isDirectory()) {
        snapshotDir = candidateDir;
      } else if (currentObj.dir || currentObj.snapshotDir || (currentObj.path && !DATASET_DATA_EXT_RE.test(currentObj.path))) {
        throw new Error(`Snapshot directory referenced by ${datasetName}/current.json does not exist: ${rawSubdir}`);
      }
    }

    // If current.json explicitly references a manifest file, verify its SHA-256 when pinned and parse it.
    const explicitManifest = typeof currentObj.manifest === 'string' && currentObj.manifest.trim()
      ? currentObj.manifest.trim()
      : null;

    if (explicitManifest) {
      const manifestPath = resolveContainedPath(snapshotDir, explicitManifest, `${datasetName} manifest`);
      const manifestBuf = readRegularBufferBounded(manifestPath, MAX_MANIFEST_BYTES, `${datasetName}/${explicitManifest}`, datasetDir);
      const expectedManifestSha =
        (typeof currentObj.manifestSha256 === 'string' && currentObj.manifestSha256.trim()) ||
        (typeof currentObj.manifestDigest === 'string' && currentObj.manifestDigest.trim()) ||
        (!currentObj.file && !currentObj.dataFile && typeof currentObj.sha256 === 'string' && currentObj.sha256.trim()) ||
        (!currentObj.file && !currentObj.dataFile && typeof currentObj.digest === 'string' && currentObj.digest.trim()) ||
        null;
      if (expectedManifestSha) {
        verifyBufferSha256(manifestBuf, expectedManifestSha, `${datasetName}/${explicitManifest}`);
        manifestVerified = true;
      }
      let manifestObj;
      try {
        manifestObj = JSON.parse(manifestBuf.toString('utf8'));
      } catch {
        throw new Error(`Invalid JSON in ${datasetName} manifest`);
      }
      if (!isPlainObject(manifestObj)) {
        throw new Error(`Expected JSON object in ${datasetName} manifest`);
      }
      collectManifestFileSpecs(manifestObj, path.dirname(manifestPath), datasetDir, specs);
    }

    collectManifestFileSpecs(currentObj, snapshotDir, datasetDir, specs);

    if (specs.length === 0 && snapshotDir !== datasetDir) {
      const snapManifestPath = path.join(snapshotDir, 'manifest.json');
      const snapManifestStat = assertNotSymlinkIfExists(snapManifestPath, `${datasetName} snapshot manifest.json`);
      if (snapManifestStat && snapManifestStat.isFile()) {
        const snapManifestBuf = readRegularBufferBounded(snapManifestPath, MAX_MANIFEST_BYTES, `${datasetName} snapshot manifest.json`, datasetDir);
        const expectedManifestSha =
          (typeof currentObj.manifestSha256 === 'string' && currentObj.manifestSha256.trim()) ||
          (typeof currentObj.sha256 === 'string' && currentObj.sha256.trim()) ||
          (typeof currentObj.digest === 'string' && currentObj.digest.trim()) ||
          null;
        if (expectedManifestSha) {
          verifyBufferSha256(snapManifestBuf, expectedManifestSha, `${datasetName} snapshot manifest.json`);
          manifestVerified = true;
        }
        let manifestObj;
        try {
          manifestObj = JSON.parse(snapManifestBuf.toString('utf8'));
        } catch {
          throw new Error(`Invalid JSON in ${datasetName} snapshot manifest.json`);
        }
        if (!isPlainObject(manifestObj)) {
          throw new Error(`Expected JSON object in ${datasetName} snapshot manifest.json`);
        }
        collectManifestFileSpecs(manifestObj, snapshotDir, datasetDir, specs);
      } else {
        const scanned = scanDatasetDirDataFiles(snapshotDir, datasetDir);
        const pinnedSha =
          (typeof currentObj.sha256 === 'string' && currentObj.sha256.trim()) ||
          (typeof currentObj.digest === 'string' && currentObj.digest.trim()) ||
          null;
        if (pinnedSha) {
          const parsedSha = parseSha256Digest(pinnedSha, `${datasetName}/current.json sha256`);
          if (scanned.length === 1) {
            scanned[0].sha256 = parsedSha;
          } else {
            throw new Error(`Pinned SHA-256 in ${datasetName}/current.json requires a single target file or manifest.json`);
          }
        }
        for (const item of scanned) {
          specs.push(item);
        }
      }
    }

    if (specs.length === 0) {
      throw new Error(`${datasetName}/current.json references no readable dataset files`);
    }
  } else if (rootManifestStat) {
    if (!rootManifestStat.isFile()) {
      throw new Error(`Refusing non-regular file at ${datasetName}/manifest.json`);
    }
    const manifestBuf = readRegularBufferBounded(rootManifestPath, MAX_MANIFEST_BYTES, `${datasetName}/manifest.json`, datasetDir);
    let manifestObj;
    try {
      manifestObj = JSON.parse(manifestBuf.toString('utf8'));
    } catch {
      throw new Error(`Invalid JSON in ${datasetName}/manifest.json`);
    }
    if (!isPlainObject(manifestObj)) {
      throw new Error(`Expected JSON object in ${datasetName}/manifest.json`);
    }
    if (typeof manifestObj.version === 'string' && manifestObj.version.trim()) {
      version = sanitizeText(manifestObj.version, 64);
    }
    collectManifestFileSpecs(manifestObj, datasetDir, datasetDir, specs);
    if (specs.length === 0) {
      throw new Error(`${datasetName}/manifest.json references no readable dataset files`);
    }
  } else {
    const scanned = scanDatasetDirDataFiles(datasetDir, datasetDir);
    if (scanned.length === 0) {
      return {
        synced: false,
        status: 'dataset-not-synced',
        dataset: datasetName,
        hint: DATASET_HINTS[datasetName] || `crew datasets sync --dataset ${datasetName}`,
        digestVerified: false,
        verifiedFileCount: 0,
        version: null,
        files: [],
      };
    }
    for (const s of scanned) specs.push(s);
  }

  if (specs.length > MAX_DATASET_FILES) {
    throw new Error(`Dataset ${datasetName} exceeds maximum file count of ${MAX_DATASET_FILES}`);
  }

  const loadedFiles = [];
  let totalBytes = 0;
  let verifiedFileCount = 0;

  for (const spec of specs) {
    const buf = readRegularBufferBounded(spec.resolved, MAX_DATASET_FILE_BYTES, `${datasetName}/${spec.relPath}`, datasetDir);
    totalBytes += buf.length;
    if (totalBytes > MAX_DATASET_TOTAL_BYTES) {
      throw new Error(`Dataset ${datasetName} exceeds total byte cap of ${MAX_DATASET_TOTAL_BYTES} bytes`);
    }
    let sha256 = null;
    if (spec.sha256) {
      sha256 = verifyBufferSha256(buf, spec.sha256, `${datasetName}/${spec.relPath}`);
      verifiedFileCount += 1;
    }
    loadedFiles.push({
      relPath: spec.relPath,
      ext: path.extname(spec.relPath).toLowerCase(),
      text: buf.toString('utf8'),
      bytes: buf.length,
      sha256,
    });
  }

  return {
    synced: true,
    status: 'synced',
    dataset: datasetName,
    hint: null,
    digestVerified: loadedFiles.length > 0 && verifiedFileCount === loadedFiles.length,
    manifestVerified,
    verifiedFileCount,
    totalFileCount: loadedFiles.length,
    version,
    files: loadedFiles,
  };
}

// --- CISA KEV & EPSS Index ---

function normalizeCveId(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim().toUpperCase();
  if (/^CVE-\d{4}-\d{4,7}$/.test(trimmed)) return trimmed;
  return null;
}

function extractCvesFromText(text, set = new Set()) {
  if (typeof text !== 'string' || !text) return set;
  CVE_RE.lastIndex = 0;
  let m;
  while ((m = CVE_RE.exec(text)) !== null) {
    set.add(m[0].toUpperCase());
  }
  CVE_RE.lastIndex = 0;
  return set;
}

function extractCwesFromText(text, set = new Set()) {
  if (typeof text !== 'string' || !text) return set;
  CWE_RE.lastIndex = 0;
  let m;
  while ((m = CWE_RE.exec(text)) !== null) {
    set.add(`CWE-${Number(m[1])}`);
  }
  CWE_RE.lastIndex = 0;
  return set;
}

function parseKevEpssRecord(rec, kevMap, epssMap) {
  if (!isPlainObject(rec)) return;
  const cve = normalizeCveId(rec.cveID || rec.cveId || rec.cve || rec.id || '');
  if (!cve) return;

  const isKevRecord =
    rec.inKev === true ||
    rec.kev === true ||
    rec.knownExploited === true ||
    typeof rec.dateAdded === 'string' ||
    typeof rec.dueDate === 'string' ||
    typeof rec.knownRansomwareCampaignUse === 'string';

  if (isKevRecord) {
    kevMap.set(cve, {
      dateAdded: typeof rec.dateAdded === 'string' ? sanitizeText(rec.dateAdded, 32) : null,
      dueDate: typeof rec.dueDate === 'string' ? sanitizeText(rec.dueDate, 32) : null,
      ransomware: typeof rec.knownRansomwareCampaignUse === 'string'
        ? sanitizeText(rec.knownRansomwareCampaignUse, 32)
        : null,
    });
  }

  const rawEpss = rec.epss !== undefined ? Number(rec.epss) : (rec.epssScore !== undefined ? Number(rec.epssScore) : NaN);
  if (Number.isFinite(rawEpss) && rawEpss >= 0 && rawEpss <= 1) {
    const rawPct = rec.percentile !== undefined ? Number(rec.percentile) : NaN;
    const prev = epssMap.get(cve);
    if (!prev || rawEpss > prev.epss) {
      epssMap.set(cve, {
        epss: Math.round(rawEpss * 100000) / 100000,
        percentile: Number.isFinite(rawPct) && rawPct >= 0 && rawPct <= 1
          ? Math.round(rawPct * 100000) / 100000
          : null,
      });
    }
  }
}

function loadKevEpssIndex(env = process.env) {
  const ds = loadOfflineDataset(DATASET_CISA_KEV_EPSS, env);
  const kevMap = new Map();
  const epssMap = new Map();

  if (!ds.synced) {
    return {
      synced: false,
      digestVerified: false,
      version: null,
      kevCount: 0,
      epssCount: 0,
      kevMap,
      epssMap,
    };
  }

  for (const file of ds.files) {
    if (file.ext === '.csv') {
      const lines = file.text.split(/\r?\n/);
      let count = 0;
      for (const rawLine of lines) {
        if (count >= MAX_ADVISORY_RECORDS) break;
        const line = rawLine.trim();
        if (!line || line.startsWith('#')) continue;
        const cols = line.split(',');
        if (cols.length < 2) continue;
        const cve = normalizeCveId(cols[0]);
        if (!cve) continue;
        const score = Number(cols[1]);
        if (Number.isFinite(score) && score >= 0 && score <= 1) {
          const pct = cols.length >= 3 ? Number(cols[2]) : NaN;
          epssMap.set(cve, {
            epss: Math.round(score * 100000) / 100000,
            percentile: Number.isFinite(pct) && pct >= 0 && pct <= 1
              ? Math.round(pct * 100000) / 100000
              : null,
          });
          count += 1;
        }
      }
      continue;
    }

    if (file.ext === '.jsonl' || file.ext === '.ndjson') {
      const lines = file.text.split(/\r?\n/);
      let count = 0;
      for (const rawLine of lines) {
        if (count >= MAX_ADVISORY_RECORDS) break;
        const line = rawLine.trim();
        if (!line) continue;
        let parsed;
        try {
          parsed = JSON.parse(line);
        } catch {
          throw new Error(`Invalid JSONL in ${DATASET_CISA_KEV_EPSS}/${file.relPath}`);
        }
        parseKevEpssRecord(parsed, kevMap, epssMap);
        count += 1;
      }
      continue;
    }

    // Standard .json file
    let parsed;
    try {
      parsed = JSON.parse(file.text);
    } catch {
      throw new Error(`Invalid JSON in ${DATASET_CISA_KEV_EPSS}/${file.relPath}`);
    }

    if (Array.isArray(parsed)) {
      for (let i = 0; i < Math.min(parsed.length, MAX_ADVISORY_RECORDS); i += 1) {
        parseKevEpssRecord(parsed[i], kevMap, epssMap);
      }
    } else if (isPlainObject(parsed)) {
      if (Array.isArray(parsed.vulnerabilities)) {
        for (let i = 0; i < Math.min(parsed.vulnerabilities.length, MAX_ADVISORY_RECORDS); i += 1) {
          const v = parsed.vulnerabilities[i];
          if (isPlainObject(v)) {
            parseKevEpssRecord({ ...v, inKev: true }, kevMap, epssMap);
          }
        }
      }
      if (Array.isArray(parsed.kev)) {
        for (let i = 0; i < Math.min(parsed.kev.length, MAX_ADVISORY_RECORDS); i += 1) {
          const item = parsed.kev[i];
          if (typeof item === 'string') {
            const cve = normalizeCveId(item);
            if (cve) kevMap.set(cve, { dateAdded: null, dueDate: null, ransomware: null });
          } else if (isPlainObject(item)) {
            parseKevEpssRecord({ ...item, inKev: true }, kevMap, epssMap);
          }
        }
      }
      if (Array.isArray(parsed.data)) {
        for (let i = 0; i < Math.min(parsed.data.length, MAX_ADVISORY_RECORDS); i += 1) {
          parseKevEpssRecord(parsed.data[i], kevMap, epssMap);
        }
      }
      if (Array.isArray(parsed.records)) {
        for (let i = 0; i < Math.min(parsed.records.length, MAX_ADVISORY_RECORDS); i += 1) {
          parseKevEpssRecord(parsed.records[i], kevMap, epssMap);
        }
      }
      if (isPlainObject(parsed.epss)) {
        let epssCount = 0;
        for (const [k, v] of Object.entries(parsed.epss)) {
          if (epssCount >= MAX_ADVISORY_RECORDS) break;
          if (FORBIDDEN_KEYS.has(k)) continue;
          const cve = normalizeCveId(k);
          if (!cve) continue;
          epssCount += 1;
          if (typeof v === 'number' || typeof v === 'string') {
            parseKevEpssRecord({ cve, epss: v }, kevMap, epssMap);
          } else if (isPlainObject(v)) {
            parseKevEpssRecord({ cve, ...v }, kevMap, epssMap);
          }
        }
      }
      if (parsed.cve || parsed.cveID || parsed.cveId) {
        parseKevEpssRecord(parsed, kevMap, epssMap);
      }
    }
  }

  return {
    synced: true,
    digestVerified: ds.digestVerified,
    version: ds.version,
    kevCount: kevMap.size,
    epssCount: epssMap.size,
    kevMap,
    epssMap,
  };
}

function lookupKevEpss(cves, kevEpssIndex) {
  if (!kevEpssIndex || !kevEpssIndex.synced || !Array.isArray(cves) || cves.length === 0) {
    return { inKev: false, epss: null, highEpss: false };
  }
  let inKev = false;
  let maxEpss = null;
  for (const rawCve of cves) {
    const cve = normalizeCveId(rawCve);
    if (!cve) continue;
    if (kevEpssIndex.kevMap.has(cve)) {
      inKev = true;
    }
    const epssEntry = kevEpssIndex.epssMap.get(cve);
    if (epssEntry && (maxEpss === null || epssEntry.epss > maxEpss)) {
      maxEpss = epssEntry.epss;
    }
  }
  return {
    inKev,
    epss: maxEpss,
    highEpss: maxEpss !== null && maxEpss >= HIGH_EPSS_THRESHOLD,
  };
}

// --- .neckbeard.json [ext] -> [int] Boundary Bridge Index ---

function parseBoundaryEntry(entry) {
  if (typeof entry !== 'string') return null;
  const idx = entry.indexOf('->');
  const rawFile = idx >= 0 ? entry.slice(0, idx) : entry;
  const rawSinks = idx >= 0 ? entry.slice(idx + 2) : '';
  const norm = path.posix.normalize(rawFile.replace(/\\/g, '/').trim()).replace(/^(?:\.\/)+/, '');
  if (!norm || norm === '.' || norm.startsWith('/') || norm.startsWith('..')) return null;
  const sinks = rawSinks ? rawSinks.split(',').map((s) => s.trim()).filter(Boolean) : [];
  return { file: norm, sinks };
}

function extractBoundaryBridgeIndex(projectConfig) {
  const byFile = new Map();
  const ensure = (file) => {
    let rec = byFile.get(file);
    if (!rec) {
      rec = { external: new Set(), internal: new Set() };
      byFile.set(file, rec);
    }
    return rec;
  };

  const boundaries = isPlainObject(projectConfig && projectConfig.boundaries)
    ? projectConfig.boundaries
    : null;

  if (boundaries) {
    const ext = isPlainObject(boundaries.external) ? boundaries.external : {};
    for (const cat of EXTERNAL_CATEGORIES) {
      const list = Array.isArray(ext[cat]) ? ext[cat] : [];
      for (const item of list) {
        const parsed = parseBoundaryEntry(item);
        if (!parsed) continue;
        const rec = ensure(parsed.file);
        for (const s of parsed.sinks.length ? parsed.sinks : [cat]) rec.external.add(s);
      }
    }

    const intB = isPlainObject(boundaries.internal) ? boundaries.internal : {};
    for (const cat of INTERNAL_CATEGORIES) {
      const list = Array.isArray(intB[cat]) ? intB[cat] : [];
      for (const item of list) {
        const parsed = parseBoundaryEntry(item);
        if (!parsed) continue;
        const rec = ensure(parsed.file);
        for (const s of parsed.sinks.length ? parsed.sinks : [cat]) rec.internal.add(s);
      }
    }
  }

  const bridgeFiles = new Map();
  const boundaryFiles = new Map();
  const indirectBridgeFiles = new Map();
  let indirectBridgeCount = 0;

  for (const [file, rec] of byFile.entries()) {
    const extArr = [...rec.external].sort();
    const intArr = [...rec.internal].sort();
    const info = {
      file,
      external: extArr,
      internal: intArr,
      isBridge: extArr.length > 0 && intArr.length > 0,
    };
    boundaryFiles.set(file, info);
    if (info.isBridge) {
      bridgeFiles.set(file, info);
    }
  }

  const arch = isPlainObject(projectConfig && projectConfig.architecture)
    ? projectConfig.architecture
    : null;
  if (arch && Array.isArray(arch.indirectBridges)) {
    for (const rawEntry of arch.indirectBridges) {
      const parsed = parseIndirectBridgeEntry(rawEntry);
      if (!parsed) continue;
      indirectBridgeCount += 1;
      for (const chainFile of parsed.chain) {
        let entry = indirectBridgeFiles.get(chainFile);
        if (!entry) {
          entry = { chains: [], sinks: new Set(), minHops: parsed.hops };
          indirectBridgeFiles.set(chainFile, entry);
        }
        if (entry.chains.length < 4 && !entry.chains.includes(parsed.normalized)) {
          entry.chains.push(parsed.normalized);
        }
        for (const s of parsed.sinks) entry.sinks.add(s);
        if (parsed.hops < entry.minHops) entry.minHops = parsed.hops;
      }
    }
  }

  return {
    configPresent: Boolean(projectConfig),
    boundaryCount: boundaryFiles.size,
    bridgeCount: bridgeFiles.size,
    indirectBridgeCount,
    boundaryFiles,
    bridgeFiles,
    indirectBridgeFiles,
  };
}

function buildBridgePackageUsageIndex(repoRoot, bridgeIndex) {
  // Maps "ecosystem:normalizedPkg" -> Set<bridgeFile> for packages directly imported by [ext]->[int] bridge files.
  const usage = new Map();
  if (!bridgeIndex || bridgeIndex.bridgeFiles.size === 0) return usage;

  const addRef = (eco, rawPkg, bridgeFile) => {
    const norm = normalizePackageName(eco, rawPkg);
    if (!norm) return;
    const key = `${eco}:${norm}`;
    let set = usage.get(key);
    if (!set) {
      set = new Set();
      usage.set(key, set);
    }
    set.add(bridgeFile);
  };

  let inspected = 0;
  for (const bridgeFile of bridgeIndex.bridgeFiles.keys()) {
    if (inspected >= MAX_BRIDGE_SOURCE_FILES) break;
    if (!SAFE_REL_PATH_RE.test(bridgeFile)) continue;
    let full;
    try {
      full = resolveContainedPath(repoRoot, bridgeFile, `bridge file "${bridgeFile}"`);
    } catch {
      continue;
    }
    let text;
    try {
      text = readRegularFileBounded(full, MAX_BRIDGE_SOURCE_BYTES, bridgeFile, repoRoot);
    } catch {
      continue;
    }
    inspected += 1;
    const ext = path.extname(bridgeFile).toLowerCase();

    if (/\.(?:js|jsx|mjs|cjs|ts|tsx)$/.test(ext)) {
      const jsRe = /(?:require\s*\(\s*['"]([^'"]+)['"]\s*\)|from\s+['"]([^'"]+)['"]|import\s*\(\s*['"]([^'"]+)['"]\s*\))/g;
      let m;
      while ((m = jsRe.exec(text)) !== null) {
        const spec = (m[1] || m[2] || m[3] || '').trim();
        if (!spec || spec.startsWith('.') || spec.startsWith('/') || spec.startsWith('node:')) continue;
        const pkg = spec.startsWith('@') ? spec.split('/').slice(0, 2).join('/') : spec.split('/')[0];
        addRef('npm', pkg, bridgeFile);
      }
    } else if (ext === '.rs') {
      const rsRe = /\b(?:use|extern\s+crate)\s+([a-zA-Z_][a-zA-Z0-9_]*)\b/g;
      let m;
      while ((m = rsRe.exec(text)) !== null) {
        const crateName = m[1];
        if (!crateName || crateName === 'std' || crateName === 'core' || crateName === 'alloc' || crateName === 'crate' || crateName === 'self' || crateName === 'super') continue;
        addRef('crates.io', crateName, bridgeFile);
      }
    } else if (ext === '.py') {
      const pyRe = /^[ \t]*(?:import[ \t]+([a-zA-Z_][a-zA-Z0-9_]*)|from[ \t]+([a-zA-Z_][a-zA-Z0-9_]*)\b)/gm;
      let m;
      while ((m = pyRe.exec(text)) !== null) {
        const mod = m[1] || m[2];
        if (mod) addRef('pypi', mod, bridgeFile);
      }
    }
  }

  return usage;
}

// --- Priority Cross-Ranking ---

function normalizeSeverity(rawSev, rawLevel, numericScore) {
  if (typeof rawSev === 'string' && rawSev.trim()) {
    const s = rawSev.trim().toLowerCase();
    if (s === 'critical' || s === 'crit') return 'critical';
    if (s === 'high' || s === 'error') return 'high';
    if (s === 'medium' || s === 'moderate' || s === 'med' || s === 'warning' || s === 'warn') return 'medium';
    if (s === 'low' || s === 'note') return 'low';
    if (s === 'info' || s === 'informational' || s === 'none') return 'info';
  }
  const score = Number(numericScore);
  if (Number.isFinite(score) && score >= 0) {
    if (score >= 9.0) return 'critical';
    if (score >= 7.0) return 'high';
    if (score >= 4.0) return 'medium';
    if (score > 0) return 'low';
    return 'info';
  }
  if (typeof rawLevel === 'string' && rawLevel.trim()) {
    const l = rawLevel.trim().toLowerCase();
    if (l === 'error') return 'high';
    if (l === 'warning') return 'medium';
    if (l === 'note') return 'low';
    if (l === 'none') return 'info';
  }
  return 'medium';
}

function scoreFinding(item) {
  const sev = item.severity && SEVERITY_BASE_SCORE[item.severity] ? item.severity : 'medium';
  let score = SEVERITY_BASE_SCORE[sev];
  if (item.onBoundaryBridge) {
    score += 250;
  } else if (item.onIndirectBridge) {
    score += 150;
  } else if (item.onBoundaryFile) {
    score += 50;
  }
  if (item.taintFlow) {
    score += 100;
    if (item.taintCrossesBoundary) score += 50;
  }
  if (item.inKev) {
    score += 500;
  }
  if (item.highEpss) {
    score += 200;
  }
  if (typeof item.epss === 'number' && Number.isFinite(item.epss) && item.epss > 0) {
    score += Math.round(item.epss * 50);
  }
  const queue =
    item.inKev ||
    item.highEpss ||
    sev === 'critical' ||
    sev === 'high' ||
    (sev === 'medium' && (item.onBoundaryBridge || item.onIndirectBridge || Boolean(item.taintFlow)))
      ? 'Must fix'
      : (sev === 'medium' ? 'Should fix' : 'Track');

  return { priorityScore: score, queue };
}

function crossRankFindings(findings, bridgeIndex, kevEpssIndex, bridgePkgUsage = null) {
  const ranked = findings.map((f) => {
    let onBoundaryBridge = false;
    let onIndirectBridge = false;
    let onBoundaryFile = false;
    let boundarySinks = null;
    let bridgeFiles = null;
    let indirectBridgeChains = null;
    let taintCrossesBoundary = false;

    if (bridgeIndex) {
      if (f.file && bridgeIndex.boundaryFiles.has(f.file)) {
        const info = bridgeIndex.boundaryFiles.get(f.file);
        onBoundaryFile = true;
        onBoundaryBridge = info.isBridge;
        boundarySinks = { external: info.external, internal: info.internal };
      } else if (f.ecosystem && f.package && bridgePkgUsage) {
        const key = `${f.ecosystem}:${normalizePackageName(f.ecosystem, f.package)}`;
        const usedBy = bridgePkgUsage.get(key);
        if (usedBy && usedBy.size > 0) {
          onBoundaryBridge = true;
          onBoundaryFile = true;
          bridgeFiles = [...usedBy].sort().slice(0, 8);
        }
      }
      if (f.file && bridgeIndex.indirectBridgeFiles && bridgeIndex.indirectBridgeFiles.has(f.file)) {
        const ind = bridgeIndex.indirectBridgeFiles.get(f.file);
        onIndirectBridge = true;
        onBoundaryFile = true;
        indirectBridgeChains = ind.chains.slice(0, 2);
      }
      if (f.taintFlow && Array.isArray(f.taintFlow.files) && f.taintFlow.files.length > 0) {
        let sawExt = false;
        let sawInt = false;
        for (const tfFile of f.taintFlow.files) {
          const info = bridgeIndex.boundaryFiles.get(tfFile);
          if (!info) continue;
          if (info.external.length > 0) sawExt = true;
          if (info.internal.length > 0) sawInt = true;
        }
        if (sawExt && sawInt) taintCrossesBoundary = true;
      }
    }

    const kevInfo = lookupKevEpss(f.cves || [], kevEpssIndex);
    const enriched = {
      ...f,
      onBoundaryBridge,
      ...(onIndirectBridge ? { onIndirectBridge: true } : {}),
      ...(indirectBridgeChains ? { indirectBridgeChains } : {}),
      ...(taintCrossesBoundary ? { taintCrossesBoundary: true } : {}),
      ...(boundarySinks ? { boundarySinks } : {}),
      ...(bridgeFiles ? { bridgeFiles } : {}),
      inKev: kevInfo.inKev,
      ...(kevInfo.epss !== null ? { epss: kevInfo.epss } : {}),
      ...(kevInfo.highEpss ? { highEpss: true } : {}),
    };
    const { priorityScore, queue } = scoreFinding({
      ...enriched,
      onBoundaryFile,
    });
    return {
      ...enriched,
      queue,
      priorityScore,
    };
  });

  ranked.sort((a, b) => (
    (b.priorityScore - a.priorityScore) ||
    (Number(Boolean(b.inKev)) - Number(Boolean(a.inKev))) ||
    (Number(Boolean(b.highEpss)) - Number(Boolean(a.highEpss))) ||
    (Number(Boolean(b.onBoundaryBridge)) - Number(Boolean(a.onBoundaryBridge))) ||
    (Number(Boolean(b.onIndirectBridge)) - Number(Boolean(a.onIndirectBridge))) ||
    (Number(Boolean(b.taintFlow)) - Number(Boolean(a.taintFlow))) ||
    ((SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0)) ||
    String(a.file || a.package || '').localeCompare(String(b.file || b.package || '')) ||
    ((a.line || 0) - (b.line || 0)) ||
    String(a.ruleId || a.id || '').localeCompare(String(b.ruleId || b.id || ''))
  ));

  return ranked;
}

// --- TinFoil SARIF v2.1.0 Parser & Bridge ---

function normalizeSarifFile(rawUri, repoRoot) {
  if (typeof rawUri !== 'string' || !rawUri.trim()) return 'unknown';
  let cleaned = rawUri.trim();

  if (/^file:\/\//i.test(cleaned)) {
    cleaned = cleaned.replace(/^file:\/\//i, '');
    if (/^\/[A-Za-z]:/.test(cleaned)) cleaned = cleaned.slice(1);
    try {
      cleaned = decodeURIComponent(cleaned);
    } catch {
      // keep unescaped string
    }
  }

  cleaned = cleaned.replace(/\\/g, '/');

  if (repoRoot && (cleaned.startsWith('/') || /^[A-Za-z]:\//.test(cleaned))) {
    const resolvedRoot = path.resolve(repoRoot);
    const resolvedCand = path.resolve(cleaned);
    const rel = path.relative(resolvedRoot, resolvedCand);
    if (rel && rel !== '.' && rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel)) {
      cleaned = rel.split(path.sep).join('/');
    } else {
      // Never leak host filesystem paths outside repoRoot; reduce to sanitized relative placeholder.
      const base = path.posix.basename(cleaned);
      return base && !CONTROL_CHAR_RE.test(base) ? `<external>/${sanitizeText(base, 80)}` : 'unknown';
    }
  }

  const norm = path.posix.normalize(cleaned).replace(/^(?:\.\/)+/, '');
  if (!norm || norm === '.' || norm.startsWith('/') || norm.startsWith('..')) {
    const base = path.posix.basename(norm);
    return base && base !== '..' && base !== '.' ? `<external>/${sanitizeText(base, 80)}` : 'unknown';
  }
  if (CONTROL_CHAR_RE.test(norm) || findSensitiveMatch(norm)) {
    return '<redacted-path>';
  }
  return norm.slice(0, 240);
}

function extractSarifRuleMeta(run) {
  const byId = new Map();
  const byIndex = [];

  const registerRules = (rules) => {
    if (!Array.isArray(rules)) return;
    for (let i = 0; i < rules.length; i += 1) {
      const r = rules[i];
      if (!isPlainObject(r)) continue;
      const props = isPlainObject(r.properties) ? r.properties : {};
      const cwes = new Set();
      const cves = new Set();

      if (typeof r.id === 'string') {
        extractCwesFromText(r.id, cwes);
        extractCvesFromText(r.id, cves);
      }
      if (typeof props.cwe === 'string') extractCwesFromText(props.cwe, cwes);
      if (Array.isArray(props.cwe)) {
        for (const c of props.cwe) extractCwesFromText(String(c || ''), cwes);
      }
      if (Array.isArray(props.tags)) {
        for (const tag of props.tags) {
          extractCwesFromText(String(tag || ''), cwes);
          extractCvesFromText(String(tag || ''), cves);
        }
      }
      if (Array.isArray(r.relationships)) {
        for (const rel of r.relationships) {
          const targetId = rel && rel.target && typeof rel.target.id === 'string' ? rel.target.id : '';
          extractCwesFromText(targetId, cwes);
          extractCvesFromText(targetId, cves);
        }
      }
      const shortDesc = r.shortDescription && typeof r.shortDescription.text === 'string'
        ? r.shortDescription.text
        : (typeof r.name === 'string' ? r.name : '');
      extractCwesFromText(shortDesc, cwes);
      extractCvesFromText(shortDesc, cves);

      const meta = {
        id: typeof r.id === 'string' ? r.id.trim() : '',
        defaultLevel: r.defaultConfiguration && typeof r.defaultConfiguration.level === 'string'
          ? r.defaultConfiguration.level
          : null,
        severity: typeof props.severity === 'string'
          ? props.severity
          : (isPlainObject(props.problem) && typeof props.problem.severity === 'string' ? props.problem.severity : null),
        securitySeverity: props['security-severity'] !== undefined ? props['security-severity'] : null,
        shortDescription: shortDesc,
        cwes: [...cwes].sort(),
        cves: [...cves].sort(),
      };
      if (meta.id && !byId.has(meta.id)) byId.set(meta.id, meta);
      byIndex.push(meta);
    }
  };

  if (isPlainObject(run.tool)) {
    if (isPlainObject(run.tool.driver)) registerRules(run.tool.driver.rules);
    if (Array.isArray(run.tool.extensions)) {
      for (const ext of run.tool.extensions) {
        if (isPlainObject(ext)) registerRules(ext.rules);
      }
    }
  }

  return { byId, byIndex };
}

function extractSarifTaintFlow(res, repoRoot) {
  if (!isPlainObject(res) || !Array.isArray(res.codeFlows) || res.codeFlows.length === 0) {
    return null;
  }
  const cfLimit = Math.min(res.codeFlows.length, MAX_SARIF_CODEFLOWS);
  for (let i = 0; i < cfLimit; i += 1) {
    const cf = res.codeFlows[i];
    if (!isPlainObject(cf) || !Array.isArray(cf.threadFlows)) continue;
    const tfLimit = Math.min(cf.threadFlows.length, MAX_SARIF_THREADFLOWS);
    for (let j = 0; j < tfLimit; j += 1) {
      const tf = cf.threadFlows[j];
      if (!isPlainObject(tf) || !Array.isArray(tf.locations) || tf.locations.length === 0) continue;
      const locLimit = Math.min(tf.locations.length, MAX_SARIF_FLOW_LOCATIONS);
      const steps = [];
      const uniqueFiles = [];
      const seenFiles = new Set();
      for (let k = 0; k < locLimit; k += 1) {
        const tfLoc = tf.locations[k];
        if (!isPlainObject(tfLoc)) continue;
        const loc = isPlainObject(tfLoc.location) ? tfLoc.location : tfLoc;
        const phys = isPlainObject(loc.physicalLocation) ? loc.physicalLocation : null;
        if (!phys) continue;
        const uri = isPlainObject(phys.artifactLocation) ? phys.artifactLocation.uri : '';
        const stepFile = normalizeSarifFile(uri, repoRoot);
        if (!stepFile || stepFile === 'unknown') continue;
        let stepLine = 0;
        if (isPlainObject(phys.region)) {
          const sl = Number(phys.region.startLine);
          if (Number.isInteger(sl) && sl > 0) stepLine = sl;
        }
        steps.push({ file: stepFile, line: stepLine });
        if (!seenFiles.has(stepFile)) {
          seenFiles.add(stepFile);
          if (uniqueFiles.length < 8) uniqueFiles.push(stepFile);
        }
      }
      if (steps.length >= 2) {
        const first = steps[0];
        const last = steps[steps.length - 1];
        return {
          hops: steps.length - 1,
          source: first.line > 0 ? `${first.file}:${first.line}` : first.file,
          sink: last.line > 0 ? `${last.file}:${last.line}` : last.file,
          files: uniqueFiles,
        };
      }
    }
  }
  return null;
}

function parseSarifDocument(parsed, repoRoot = null) {
  if (!isPlainObject(parsed)) {
    throw new Error('Invalid SARIF: root must be a JSON object');
  }
  if (parsed.version !== undefined) {
    if (typeof parsed.version !== 'string' || !/^2\.1(?:\.\d+)?$/.test(parsed.version.trim())) {
      throw new Error(`Unsupported SARIF version "${String(parsed.version)}": expected 2.1.0`);
    }
  }
  if (!Array.isArray(parsed.runs)) {
    throw new Error('Invalid SARIF: missing "runs" array');
  }

  const dedup = new Map();
  let rawCount = 0;
  let duplicatesRemoved = 0;
  let truncatedResults = false;
  const tools = new Set();

  for (const run of parsed.runs) {
    if (!isPlainObject(run)) continue;
    const toolName = run.tool && isPlainObject(run.tool.driver) && typeof run.tool.driver.name === 'string'
      ? sanitizeText(run.tool.driver.name, 48)
      : 'sarif';
    if (toolName) tools.add(toolName);

    const ruleMeta = extractSarifRuleMeta(run);
    const results = Array.isArray(run.results) ? run.results : [];

    for (const res of results) {
      if (rawCount >= MAX_SARIF_RESULTS) {
        truncatedResults = true;
        break;
      }
      if (!isPlainObject(res)) continue;
      rawCount += 1;

      const ruleObj =
        (typeof res.ruleId === 'string' && ruleMeta.byId.get(res.ruleId.trim())) ||
        (Number.isInteger(res.ruleIndex) && res.ruleIndex >= 0 ? ruleMeta.byIndex[res.ruleIndex] : null) ||
        null;

      const ruleId = sanitizeText(
        (typeof res.ruleId === 'string' && res.ruleId.trim()) ||
        (ruleObj && ruleObj.id) ||
        'unknown-rule',
        96
      ) || 'unknown-rule';

      const props = isPlainObject(res.properties) ? res.properties : {};
      const severity = normalizeSeverity(
        props.severity || (ruleObj && ruleObj.severity),
        res.level || (ruleObj && ruleObj.defaultLevel),
        props['security-severity'] !== undefined
          ? props['security-severity']
          : (ruleObj ? ruleObj.securitySeverity : NaN)
      );

      let file = 'unknown';
      let line = 0;
      if (Array.isArray(res.locations) && res.locations.length > 0) {
        const loc = res.locations[0];
        const phys = isPlainObject(loc) && isPlainObject(loc.physicalLocation) ? loc.physicalLocation : null;
        if (phys) {
          const uri = isPlainObject(phys.artifactLocation) ? phys.artifactLocation.uri : '';
          file = normalizeSarifFile(uri, repoRoot);
          if (isPlainObject(phys.region)) {
            const startLine = Number(phys.region.startLine);
            if (Number.isInteger(startLine) && startLine > 0) line = startLine;
          }
        }
      }

      const rawMsg =
        (isPlainObject(res.message) && (res.message.text || res.message.markdown)) ||
        (ruleObj && ruleObj.shortDescription) ||
        ruleId;
      const message = sanitizeText(rawMsg, 240);

      const cweSet = new Set(ruleObj ? ruleObj.cwes : []);
      const cveSet = new Set(ruleObj ? ruleObj.cves : []);

      extractCwesFromText(ruleId, cweSet);
      extractCvesFromText(ruleId, cveSet);
      extractCwesFromText(String(rawMsg || ''), cweSet);
      extractCvesFromText(String(rawMsg || ''), cveSet);

      if (typeof props.cwe === 'string') extractCwesFromText(props.cwe, cweSet);
      if (Array.isArray(props.cwe)) {
        for (const c of props.cwe) extractCwesFromText(String(c || ''), cweSet);
      }
      if (typeof props.cve === 'string') extractCvesFromText(props.cve, cveSet);
      if (Array.isArray(props.cve)) {
        for (const c of props.cve) extractCvesFromText(String(c || ''), cveSet);
      }
      if (Array.isArray(props.cves)) {
        for (const c of props.cves) extractCvesFromText(String(c || ''), cveSet);
      }
      if (Array.isArray(props.tags)) {
        for (const t of props.tags) {
          extractCwesFromText(String(t || ''), cweSet);
          extractCvesFromText(String(t || ''), cveSet);
        }
      }
      if (Array.isArray(res.taxa)) {
        for (const tx of res.taxa) {
          if (isPlainObject(tx) && typeof tx.id === 'string') {
            extractCwesFromText(tx.id, cweSet);
            extractCvesFromText(tx.id, cveSet);
          }
        }
      }

      const cwes = [...cweSet].sort();
      const cves = [...cveSet].sort();
      const cwe = cwes.length > 0 ? cwes[0] : null;
      const taintFlow = extractSarifTaintFlow(res, repoRoot);

      const dedupKey = `${ruleId.toLowerCase()}|${file}|${line}|${cwe || ''}`;
      const existing = dedup.get(dedupKey);
      if (existing) {
        duplicatesRemoved += 1;
        existing.variantsCollapsed += 1;
        if ((SEVERITY_RANK[severity] || 0) > (SEVERITY_RANK[existing.severity] || 0)) {
          existing.severity = severity;
        }
        if (!existing.taintFlow && taintFlow) {
          existing.taintFlow = taintFlow;
        }
        for (const c of cves) {
          existing._cveSet.add(c);
        }
      } else {
        dedup.set(dedupKey, {
          source: 'sarif',
          ruleId,
          severity,
          file,
          line,
          message,
          cwe,
          _cveSet: new Set(cves),
          tool: toolName,
          taintFlow,
          variantsCollapsed: 1,
        });
      }
    }
    if (truncatedResults) break;
  }

  const findings = [...dedup.values()].map((item) => {
    const sortedCves = [...item._cveSet].sort();
    const out = {
      source: item.source,
      ruleId: item.ruleId,
      severity: item.severity,
      file: item.file,
      line: item.line,
      message: item.message,
      cwe: item.cwe,
      tool: item.tool,
      ...(item.taintFlow ? { taintFlow: item.taintFlow } : {}),
      ...(sortedCves.length > 0 ? { cves: sortedCves } : {}),
      ...(item.variantsCollapsed > 1 ? { variantsCollapsed: item.variantsCollapsed } : {}),
    };
    return out;
  });

  return {
    version: typeof parsed.version === 'string' ? parsed.version.trim() : '2.1.0',
    tools: [...tools].sort(),
    rawResultCount: rawCount,
    duplicatesRemoved,
    truncatedResults,
    findings,
  };
}

// --- Semgrep JSON Parser & Taint dataflow_trace Extractor ---

function isSemgrepJsonDocument(parsed) {
  if (!isPlainObject(parsed)) return false;
  if (Array.isArray(parsed.runs)) return false;
  if (!Array.isArray(parsed.results)) return false;
  if (
    Array.isArray(parsed.errors) ||
    isPlainObject(parsed.paths) ||
    typeof parsed.engine_requested === 'string'
  ) {
    return true;
  }
  return parsed.results.some((r) => isPlainObject(r) && typeof r.check_id === 'string');
}

function collectSemgrepLocStep(rawLoc, repoRoot, steps) {
  if (steps.length >= MAX_SARIF_FLOW_LOCATIONS || !isPlainObject(rawLoc)) return;
  const rawPath = typeof rawLoc.path === 'string' ? rawLoc.path : '';
  const stepFile = normalizeSarifFile(rawPath, repoRoot);
  if (!stepFile || stepFile === 'unknown') return;
  let stepLine = 0;
  if (isPlainObject(rawLoc.start)) {
    const sl = Number(rawLoc.start.line);
    if (Number.isInteger(sl) && sl > 0) stepLine = sl;
  }
  const prev = steps.length > 0 ? steps[steps.length - 1] : null;
  if (prev && prev.file === stepFile && prev.line === stepLine) return;
  steps.push({ file: stepFile, line: stepLine });
}

function walkSemgrepTraceNode(node, repoRoot, steps, depth = 0) {
  if (depth > MAX_SEMGREP_TRACE_DEPTH || steps.length >= MAX_SARIF_FLOW_LOCATIONS || !node) return;
  if (Array.isArray(node) && node.length >= 2 && typeof node[0] === 'string') {
    const tag = node[0];
    const body = node[1];
    if (tag === 'CliLoc' && Array.isArray(body) && isPlainObject(body[0])) {
      collectSemgrepLocStep(body[0], repoRoot, steps);
      return;
    }
    if (tag === 'CliCall' && Array.isArray(body)) {
      const callLoc = body[0];
      if (Array.isArray(callLoc) && isPlainObject(callLoc[0])) {
        collectSemgrepLocStep(callLoc[0], repoRoot, steps);
      } else if (isPlainObject(callLoc)) {
        collectSemgrepLocStep(callLoc, repoRoot, steps);
      }
      const interVars = Array.isArray(body[1]) ? body[1] : [];
      for (const iv of interVars) {
        if (steps.length >= MAX_SARIF_FLOW_LOCATIONS) break;
        if (isPlainObject(iv)) collectSemgrepLocStep(iv.location || iv, repoRoot, steps);
      }
      if (body[2]) walkSemgrepTraceNode(body[2], repoRoot, steps, depth + 1);
      return;
    }
  }
  if (isPlainObject(node)) {
    if (isPlainObject(node.location)) {
      collectSemgrepLocStep(node.location, repoRoot, steps);
    } else if (typeof node.path === 'string') {
      collectSemgrepLocStep(node, repoRoot, steps);
    }
  }
}

function extractSemgrepTaintFlow(dataflowTrace, fallbackFile, fallbackLine, repoRoot) {
  if (!isPlainObject(dataflowTrace)) return null;
  const steps = [];
  if (dataflowTrace.taint_source) {
    walkSemgrepTraceNode(dataflowTrace.taint_source, repoRoot, steps, 0);
  }
  if (Array.isArray(dataflowTrace.intermediate_vars)) {
    for (const iv of dataflowTrace.intermediate_vars) {
      if (steps.length >= MAX_SARIF_FLOW_LOCATIONS) break;
      if (isPlainObject(iv)) collectSemgrepLocStep(iv.location || iv, repoRoot, steps);
    }
  }
  if (dataflowTrace.taint_sink) {
    walkSemgrepTraceNode(dataflowTrace.taint_sink, repoRoot, steps, 0);
  } else if (steps.length === 1 && fallbackFile && fallbackFile !== 'unknown') {
    collectSemgrepLocStep({ path: fallbackFile, start: { line: fallbackLine } }, repoRoot, steps);
  }
  if (steps.length < 2) return null;

  const uniqueFiles = [];
  const seenFiles = new Set();
  for (const st of steps) {
    if (!seenFiles.has(st.file)) {
      seenFiles.add(st.file);
      if (uniqueFiles.length < 8) uniqueFiles.push(st.file);
    }
  }
  const first = steps[0];
  const last = steps[steps.length - 1];
  return {
    hops: steps.length - 1,
    source: first.line > 0 ? `${first.file}:${first.line}` : first.file,
    sink: last.line > 0 ? `${last.file}:${last.line}` : last.file,
    files: uniqueFiles,
  };
}

function parseSemgrepJsonDocument(parsed, repoRoot = null) {
  if (!isPlainObject(parsed)) {
    throw new Error('Invalid Semgrep JSON: root must be a JSON object');
  }
  if (!Array.isArray(parsed.results)) {
    throw new Error('Invalid Semgrep JSON: missing "results" array');
  }

  const dedup = new Map();
  let rawCount = 0;
  let duplicatesRemoved = 0;
  let truncatedResults = false;
  const tools = new Set();
  const defaultTool = typeof parsed.engine_requested === 'string' && parsed.engine_requested.trim()
    ? `Semgrep ${sanitizeText(parsed.engine_requested.trim(), 16)}`
    : 'Semgrep';

  for (const res of parsed.results) {
    if (rawCount >= MAX_SARIF_RESULTS) {
      truncatedResults = true;
      break;
    }
    if (!isPlainObject(res)) continue;
    rawCount += 1;

    const ruleId = sanitizeText(
      (typeof res.check_id === 'string' && res.check_id.trim()) ||
      (typeof res.rule_id === 'string' && res.rule_id.trim()) ||
      'unknown-rule',
      96
    ) || 'unknown-rule';

    const extra = isPlainObject(res.extra) ? res.extra : {};
    const meta = isPlainObject(extra.metadata) ? extra.metadata : {};
    const engineKind = typeof extra.engine_kind === 'string' && extra.engine_kind.trim()
      ? `Semgrep ${sanitizeText(extra.engine_kind.trim(), 16)}`
      : defaultTool;
    tools.add(engineKind);

    const file = normalizeSarifFile(typeof res.path === 'string' ? res.path : '', repoRoot);
    let line = 0;
    if (isPlainObject(res.start)) {
      const startLine = Number(res.start.line);
      if (Number.isInteger(startLine) && startLine > 0) line = startLine;
    }

    const rawSev = typeof extra.severity === 'string' ? extra.severity.trim().toLowerCase() : '';
    const mappedLevel = rawSev === 'error' ? 'error'
      : rawSev === 'warning' ? 'warning'
      : rawSev === 'info' ? 'note'
      : null;
    const explicitSev = rawSev === 'critical'
      ? 'critical'
      : (typeof meta.severity === 'string' ? meta.severity : (typeof meta.impact === 'string' && /^(?:critical|high|medium|low)$/i.test(meta.impact.trim()) ? meta.impact.trim() : null));
    const severity = normalizeSeverity(
      explicitSev,
      mappedLevel,
      meta['security-severity'] !== undefined ? meta['security-severity'] : NaN
    );

    const rawMsg = typeof extra.message === 'string' && extra.message.trim()
      ? extra.message
      : ruleId;
    const message = sanitizeText(rawMsg, 240);

    const cweSet = new Set();
    const cveSet = new Set();
    extractCwesFromText(ruleId, cweSet);
    extractCvesFromText(ruleId, cveSet);
    extractCwesFromText(String(rawMsg || ''), cweSet);
    extractCvesFromText(String(rawMsg || ''), cveSet);

    if (typeof meta.cwe === 'string') extractCwesFromText(meta.cwe, cweSet);
    if (Array.isArray(meta.cwe)) {
      for (const c of meta.cwe) extractCwesFromText(String(c || ''), cweSet);
    }
    if (typeof meta.cve === 'string') extractCvesFromText(meta.cve, cveSet);
    if (Array.isArray(meta.cve)) {
      for (const c of meta.cve) extractCvesFromText(String(c || ''), cveSet);
    }
    if (Array.isArray(meta.cves)) {
      for (const c of meta.cves) extractCvesFromText(String(c || ''), cveSet);
    }
    if (Array.isArray(meta.tags)) {
      for (const t of meta.tags) {
        extractCwesFromText(String(t || ''), cweSet);
        extractCvesFromText(String(t || ''), cveSet);
      }
    }

    const cwes = [...cweSet].sort();
    const cves = [...cveSet].sort();
    const cwe = cwes.length > 0 ? cwes[0] : null;
    const taintFlow = extractSemgrepTaintFlow(extra.dataflow_trace, file, line, repoRoot);

    const dedupKey = `${ruleId.toLowerCase()}|${file}|${line}|${cwe || ''}`;
    const existing = dedup.get(dedupKey);
    if (existing) {
      duplicatesRemoved += 1;
      existing.variantsCollapsed += 1;
      if ((SEVERITY_RANK[severity] || 0) > (SEVERITY_RANK[existing.severity] || 0)) {
        existing.severity = severity;
      }
      if (!existing.taintFlow && taintFlow) {
        existing.taintFlow = taintFlow;
      }
      for (const c of cves) existing._cveSet.add(c);
    } else {
      dedup.set(dedupKey, {
        source: 'semgrep-json',
        ruleId,
        severity,
        file,
        line,
        message,
        cwe,
        _cveSet: new Set(cves),
        tool: engineKind,
        taintFlow,
        variantsCollapsed: 1,
      });
    }
  }

  if (tools.size === 0) tools.add(defaultTool);

  const findings = [...dedup.values()].map((item) => {
    const sortedCves = [...item._cveSet].sort();
    return {
      source: item.source,
      ruleId: item.ruleId,
      severity: item.severity,
      file: item.file,
      line: item.line,
      message: item.message,
      cwe: item.cwe,
      tool: item.tool,
      ...(item.taintFlow ? { taintFlow: item.taintFlow } : {}),
      ...(sortedCves.length > 0 ? { cves: sortedCves } : {}),
      ...(item.variantsCollapsed > 1 ? { variantsCollapsed: item.variantsCollapsed } : {}),
    };
  });

  return {
    format: 'semgrep-json',
    version: typeof parsed.version === 'string' ? sanitizeText(parsed.version.trim(), 32) : 'unknown',
    tools: [...tools].sort(),
    rawResultCount: rawCount,
    duplicatesRemoved,
    truncatedResults,
    findings,
  };
}

// --- Dependency Manifest Parsers (package-lock.json, Cargo.lock, requirements.txt) ---

function normalizeEcosystem(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (s === 'npm' || s === 'node' || s === 'nodejs') return 'npm';
  if (s === 'crates.io' || s === 'cargo' || s === 'rust' || s === 'rustsec') return 'crates.io';
  if (s === 'pypi' || s === 'python' || s === 'pip') return 'pypi';
  return s;
}

function normalizePackageName(ecosystem, rawName) {
  if (typeof rawName !== 'string') return '';
  const trimmed = rawName.trim();
  if (!trimmed) return '';
  const eco = normalizeEcosystem(ecosystem);
  if (eco === 'pypi') {
    return trimmed.toLowerCase().replace(/[-_.]+/g, '-');
  }
  if (eco === 'crates.io') {
    return trimmed.toLowerCase().replace(/_/g, '-');
  }
  return trimmed.toLowerCase();
}

function parsePackageLock(rawText) {
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new Error('Invalid JSON in package-lock.json');
  }
  if (!isPlainObject(parsed)) {
    throw new Error('Expected JSON object in package-lock.json');
  }

  const deps = [];
  const seen = new Set();
  const add = (name, version) => {
    if (deps.length >= MAX_PACKAGES_PER_MANIFEST) return;
    if (typeof name !== 'string' || typeof version !== 'string') return;
    let n = name.trim();
    let v = version.trim();
    // Unwrap npm v1 alias specifiers like `"my-alias": { "version": "npm:lodash@4.17.20" }`.
    const aliasMatch = /^npm:(@?[^@\s]+)@([^\s]+)$/.exec(v);
    if (aliasMatch) {
      n = aliasMatch[1].trim();
      v = aliasMatch[2].trim();
    }
    if (!n || !v) return;
    const key = `${n.toLowerCase()}@${v}`;
    if (seen.has(key)) return;
    seen.add(key);
    deps.push({ ecosystem: 'npm', name: n, version: v, manifest: 'package-lock.json' });
  };

  if (isPlainObject(parsed.packages)) {
    for (const [pkgPath, meta] of Object.entries(parsed.packages)) {
      if (deps.length >= MAX_PACKAGES_PER_MANIFEST) break;
      if (!pkgPath || FORBIDDEN_KEYS.has(pkgPath) || !isPlainObject(meta)) continue;
      if (typeof meta.version !== 'string') continue;
      let name = typeof meta.name === 'string' && meta.name.trim() ? meta.name.trim() : '';
      if (!name) {
        const marker = 'node_modules/';
        const idx = pkgPath.lastIndexOf(marker);
        name = idx >= 0 ? pkgPath.slice(idx + marker.length) : pkgPath;
      }
      if (name) add(name, meta.version);
    }
  }

  if (deps.length === 0 && isPlainObject(parsed.dependencies)) {
    const seenObjs = new WeakSet();
    let visitedNodes = 0;
    const MAX_LOCK_NODES = 50000;
    const walkDeps = (obj, depth) => {
      if (depth > 16 || deps.length >= MAX_PACKAGES_PER_MANIFEST || visitedNodes >= MAX_LOCK_NODES || !isPlainObject(obj)) return;
      if (seenObjs.has(obj)) return;
      seenObjs.add(obj);
      for (const [name, meta] of Object.entries(obj)) {
        visitedNodes += 1;
        if (deps.length >= MAX_PACKAGES_PER_MANIFEST || visitedNodes >= MAX_LOCK_NODES) break;
        if (FORBIDDEN_KEYS.has(name) || !isPlainObject(meta)) continue;
        if (typeof meta.version === 'string') add(name, meta.version);
        if (isPlainObject(meta.dependencies)) walkDeps(meta.dependencies, depth + 1);
      }
    };
    walkDeps(parsed.dependencies, 0);
  }

  return deps;
}

function parseCargoLock(rawText) {
  const deps = [];
  const seen = new Set();
  const lines = String(rawText || '').split(/\r?\n/);

  let inPackage = false;
  let curName = null;
  let curVersion = null;

  const flush = () => {
    if (deps.length >= MAX_PACKAGES_PER_MANIFEST) return;
    if (curName && curVersion) {
      const key = `${normalizePackageName('crates.io', curName)}@${curVersion}`;
      if (!seen.has(key)) {
        seen.add(key);
        deps.push({ ecosystem: 'crates.io', name: curName, version: curVersion, manifest: 'Cargo.lock' });
      }
    }
    curName = null;
    curVersion = null;
  };

  for (const rawLine of lines) {
    const line = rawLine.replace(/#.*$/, '').trim();
    if (!line) continue;
    if (line === '[[package]]') {
      flush();
      inPackage = true;
      continue;
    }
    if (line.startsWith('[')) {
      flush();
      inPackage = false;
      continue;
    }
    if (!inPackage) continue;
    const nm = /^name\s*=\s*"([^"]+)"$/.exec(line);
    if (nm) {
      curName = nm[1].trim();
      continue;
    }
    const vm = /^version\s*=\s*"([^"]+)"$/.exec(line);
    if (vm) {
      curVersion = vm[1].trim();
    }
  }
  flush();
  return deps;
}

function parseRequirementsTxt(rawText) {
  const deps = [];
  const seen = new Set();
  const rawLines = String(rawText || '').split(/\r?\n/);

  // Join backslash-continued lines (common in pip-compile / hashed requirements.txt).
  const logicalLines = [];
  let buf = '';
  for (const rawLine of rawLines) {
    const trimmedRight = rawLine.trimEnd();
    if (!buf && trimmedRight.trimStart().startsWith('#')) {
      continue;
    }
    if (trimmedRight.endsWith('\\')) {
      buf += trimmedRight.slice(0, -1) + ' ';
      continue;
    }
    buf += rawLine;
    logicalLines.push(buf);
    buf = '';
  }
  if (buf.trim()) logicalLines.push(buf);

  for (const rawLine of logicalLines) {
    if (deps.length >= MAX_PACKAGES_PER_MANIFEST) break;
    // Strip inline comments and environment markers.
    const noComment = rawLine.replace(/(?:^|\s)#.*$/, '').trim();
    if (!noComment || noComment.startsWith('-')) continue;
    const spec = noComment.split(';')[0].trim();
    if (!spec || spec.includes('://') || spec.startsWith('git+')) continue;

    // Match pinned versions like `requests[security,socks]==2.31.0`, `requests [security] == 2.31.0`, or `urllib3===1.26.18`.
    // Require version token to end cleanly (whitespace, comma, or EOL) so wildcards like `==2.31.*` are not truncated.
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:[ \t]*\[[^\]]*\])?[ \t]*(?:===|==)[ \t]*([A-Za-z0-9.+!_-]+)(?=$|\s|,)/.exec(spec);
    if (!m) continue;
    const name = m[1].trim();
    const version = m[2].trim();
    if (!version || version.endsWith('.')) continue;
    const key = `${normalizePackageName('pypi', name)}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deps.push({ ecosystem: 'pypi', name, version, manifest: 'requirements.txt' });
  }

  return deps;
}

function collectRepoDependencies(repoRoot) {
  const manifestsScanned = [];
  const dependencies = [];
  const manifestSpecs = [
    { file: 'package-lock.json', parser: parsePackageLock },
    { file: 'Cargo.lock', parser: parseCargoLock },
    { file: 'requirements.txt', parser: parseRequirementsTxt },
  ];

  for (const spec of manifestSpecs) {
    const fullPath = path.join(repoRoot, spec.file);
    // Fail closed if a manifest exists as a symlink or non-regular file or > 4 MiB.
    assertNoAncestorSymlinks(fullPath, spec.file, repoRoot);
    const st = assertNotSymlinkIfExists(fullPath, spec.file);
    if (!st) continue;
    const raw = readRegularFileBounded(fullPath, MAX_LOCKFILE_BYTES, spec.file, repoRoot);
    const parsed = spec.parser(raw);
    manifestsScanned.push(spec.file);
    for (const d of parsed) dependencies.push(d);
  }

  return { manifestsScanned, dependencies };
}

// --- Version Comparator & OSV / RustSec / GHSA Matcher ---

function parseVersionParts(rawVer) {
  let cleaned = String(rawVer || '').trim().replace(/^v(?=\d)/i, '').split('+')[0];
  // Normalize PEP 440 attached prerelease suffixes (e.g. 2.0.0rc1 -> 2.0.0-rc.1) only when no SemVer hyphen exists.
  if (!cleaned.includes('-')) {
    cleaned = cleaned.replace(/(\d)(?:\.)?(alpha|beta|rc|dev|a|b)(\d*)$/i, (_, d, tag, num) => (
      num ? `${d}-${tag.toLowerCase()}.${num}` : `${d}-${tag.toLowerCase()}`
    ));
  }
  const dashIdx = cleaned.indexOf('-');
  const mainPart = dashIdx >= 0 ? cleaned.slice(0, dashIdx) : cleaned;
  const prePart = dashIdx >= 0 ? cleaned.slice(dashIdx + 1) : '';
  const nums = mainPart.split('.').map((seg) => {
    const n = /^\d+$/.test(seg) ? Number(seg) : NaN;
    return Number.isFinite(n) ? n : seg;
  });
  const pre = prePart
    ? prePart.split('.').map((seg) => (/^\d+$/.test(seg) ? Number(seg) : seg.toLowerCase()))
    : [];
  return { nums, pre };
}

function compareVersions(a, b) {
  const pa = parseVersionParts(a);
  const pb = parseVersionParts(b);
  const maxLen = Math.max(pa.nums.length, pb.nums.length);
  for (let i = 0; i < maxLen; i += 1) {
    const va = i < pa.nums.length ? pa.nums[i] : 0;
    const vb = i < pb.nums.length ? pb.nums[i] : 0;
    if (va === vb) continue;
    if (typeof va === 'number' && typeof vb === 'number') return va < vb ? -1 : 1;
    const sa = String(va);
    const sb = String(vb);
    return sa < sb ? -1 : sa > sb ? 1 : 0;
  }
  if (pa.pre.length === 0 && pb.pre.length === 0) return 0;
  if (pa.pre.length === 0) return 1;
  if (pb.pre.length === 0) return -1;
  const preLen = Math.max(pa.pre.length, pb.pre.length);
  for (let i = 0; i < preLen; i += 1) {
    if (i >= pa.pre.length) return -1;
    if (i >= pb.pre.length) return 1;
    const va = pa.pre[i];
    const vb = pb.pre[i];
    if (va === vb) continue;
    if (typeof va === 'number' && typeof vb === 'number') return va < vb ? -1 : 1;
    if (typeof va === 'number') return -1;
    if (typeof vb === 'number') return 1;
    const sa = String(va);
    const sb = String(vb);
    return sa < sb ? -1 : sa > sb ? 1 : 0;
  }
  return 0;
}

function matchesSimpleConstraint(version, constraintExpr) {
  if (typeof constraintExpr !== 'string' || !constraintExpr.trim()) return false;
  const clauses = constraintExpr.split(',').map((c) => c.trim()).filter(Boolean);
  if (clauses.length === 0) return false;
  for (const clause of clauses) {
    const m = /^(<=|>=|<|>|===|==|=)\s*([^\s,]+)$/.exec(clause);
    if (!m) return false;
    const op = m[1];
    const target = m[2];
    const cmp = compareVersions(version, target);
    if (op === '<' && !(cmp < 0)) return false;
    if (op === '<=' && !(cmp <= 0)) return false;
    if (op === '>' && !(cmp > 0)) return false;
    if (op === '>=' && !(cmp >= 0)) return false;
    if ((op === '=' || op === '==' || op === '===') && cmp !== 0) return false;
  }
  return true;
}

function isVersionAffected(version, affectedSpec) {
  if (!version || !isPlainObject(affectedSpec)) return { affected: false, fixedVersion: null };

  if (Array.isArray(affectedSpec.versions)) {
    for (const v of affectedSpec.versions) {
      if (typeof v === 'string' && (v === version || compareVersions(version, v) === 0)) {
        return { affected: true, fixedVersion: affectedSpec.fixedVersion || null };
      }
    }
  }

  let fixedVersion = null;
  if (Array.isArray(affectedSpec.ranges)) {
    for (const range of affectedSpec.ranges) {
      if (!isPlainObject(range) || !Array.isArray(range.events)) continue;
      let introduced = null;
      let matched = false;
      for (const ev of range.events) {
        if (!isPlainObject(ev)) continue;
        if (typeof ev.introduced === 'string') {
          introduced = ev.introduced;
        } else if (typeof ev.fixed === 'string' && introduced !== null) {
          const geIntro = introduced === '0' || compareVersions(version, introduced) >= 0;
          const ltFixed = compareVersions(version, ev.fixed) < 0;
          if (geIntro && ltFixed) {
            matched = true;
            fixedVersion = ev.fixed;
            break;
          }
          introduced = null;
        } else if (typeof ev.last_affected === 'string' && introduced !== null) {
          const geIntro = introduced === '0' || compareVersions(version, introduced) >= 0;
          const leLast = compareVersions(version, ev.last_affected) <= 0;
          if (geIntro && leLast) {
            matched = true;
            break;
          }
          introduced = null;
        } else if (typeof ev.limit === 'string' && introduced !== null) {
          const geIntro = introduced === '0' || compareVersions(version, introduced) >= 0;
          const ltLimit = compareVersions(version, ev.limit) < 0;
          if (geIntro && ltLimit) {
            matched = true;
            break;
          }
          introduced = null;
        }
      }
      if (!matched && introduced !== null) {
        if (introduced === '0' || compareVersions(version, introduced) >= 0) {
          matched = true;
        }
      }
      if (matched) return { affected: true, fixedVersion };
    }
  }

  if (typeof affectedSpec.vulnerableRange === 'string' && matchesSimpleConstraint(version, affectedSpec.vulnerableRange)) {
    return {
      affected: true,
      fixedVersion: typeof affectedSpec.fixed === 'string' ? affectedSpec.fixed : null,
    };
  }

  return { affected: false, fixedVersion: null };
}

function extractAdvisorySeverity(rec) {
  const dbSpec = isPlainObject(rec.database_specific) ? rec.database_specific : {};
  const rawSev = dbSpec.severity || (typeof rec.severity === 'string' ? rec.severity : null);
  let score = NaN;
  if (typeof rec.cvssScore === 'number' || typeof rec.cvss_score === 'number') {
    score = Number(rec.cvssScore !== undefined ? rec.cvssScore : rec.cvss_score);
  } else if (Array.isArray(rec.severity)) {
    for (const s of rec.severity) {
      if (!isPlainObject(s)) continue;
      const n = Number(s.score);
      if (Number.isFinite(n)) {
        score = Math.max(Number.isFinite(score) ? score : 0, n);
      }
    }
  }
  return normalizeSeverity(rawSev, null, score);
}

function indexAdvisoryRecord(rec, byPkg) {
  if (!isPlainObject(rec)) return;
  const id = typeof rec.id === 'string' && rec.id.trim() ? sanitizeText(rec.id, 64) : '';
  if (!id) return;

  const aliasSet = new Set();
  const cveSet = new Set();
  extractCvesFromText(id, cveSet);
  if (Array.isArray(rec.aliases)) {
    for (const a of rec.aliases) {
      if (typeof a === 'string' && a.trim()) {
        const clean = sanitizeText(a, 64);
        if (clean) aliasSet.add(clean);
        extractCvesFromText(clean, cveSet);
      }
    }
  }
  if (typeof rec.cve === 'string') {
    const clean = normalizeCveId(rec.cve);
    if (clean) {
      aliasSet.add(clean);
      cveSet.add(clean);
    }
  }

  const cweSet = new Set();
  if (isPlainObject(rec.database_specific) && Array.isArray(rec.database_specific.cwe_ids)) {
    for (const c of rec.database_specific.cwe_ids) extractCwesFromText(String(c || ''), cweSet);
  }
  if (typeof rec.cwe === 'string') extractCwesFromText(rec.cwe, cweSet);

  const severity = extractAdvisorySeverity(rec);
  const summary = sanitizeText(rec.summary || rec.title || rec.details || id, 200);
  const cwes = [...cweSet].sort();
  const cves = [...cveSet].sort();
  const aliases = [...aliasSet].sort();

  const pushTarget = (rawEco, rawPkg, affectedSpec) => {
    const eco = normalizeEcosystem(rawEco);
    const pkg = normalizePackageName(eco, rawPkg);
    if (!eco || !pkg) return;
    const key = `${eco}:${pkg}`;
    let list = byPkg.get(key);
    if (!list) {
      list = [];
      byPkg.set(key, list);
    }
    list.push({
      id,
      aliases,
      cves,
      cwe: cwes.length > 0 ? cwes[0] : null,
      severity,
      summary,
      affectedSpec,
    });
  };

  if (Array.isArray(rec.affected) && rec.affected.length > 0) {
    for (const aff of rec.affected) {
      if (!isPlainObject(aff) || !isPlainObject(aff.package)) continue;
      pushTarget(aff.package.ecosystem, aff.package.name, aff);
    }
  } else if (typeof rec.package === 'string' && typeof rec.ecosystem === 'string') {
    // Support simplified flat advisory records.
    const ranges = [];
    if (typeof rec.introduced === 'string' || typeof rec.fixed === 'string' || typeof rec.last_affected === 'string') {
      const events = [{ introduced: typeof rec.introduced === 'string' ? rec.introduced : '0' }];
      if (typeof rec.fixed === 'string') events.push({ fixed: rec.fixed });
      if (typeof rec.last_affected === 'string') events.push({ last_affected: rec.last_affected });
      ranges.push({ type: 'SEMVER', events });
    }
    pushTarget(rec.ecosystem, rec.package, {
      versions: Array.isArray(rec.versions) ? rec.versions : undefined,
      ranges: ranges.length > 0 ? ranges : undefined,
      vulnerableRange: typeof rec.vulnerableRange === 'string' ? rec.vulnerableRange : undefined,
      fixed: typeof rec.fixed === 'string' ? rec.fixed : undefined,
    });
  }
}

function loadOsvAdvisoryIndex(env = process.env) {
  const ds = loadOfflineDataset(DATASET_OSV_RUSTSEC, env);
  if (!ds.synced) {
    return {
      synced: false,
      status: ds.status,
      dataset: ds.dataset,
      hint: ds.hint,
      digestVerified: false,
      version: null,
      recordCount: 0,
      byPkg: new Map(),
    };
  }

  const byPkg = new Map();
  let recordCount = 0;

  for (const file of ds.files) {
    if (file.ext === '.jsonl' || file.ext === '.ndjson') {
      const lines = file.text.split(/\r?\n/);
      for (const rawLine of lines) {
        if (recordCount >= MAX_ADVISORY_RECORDS) break;
        const line = rawLine.trim();
        if (!line) continue;
        let rec;
        try {
          rec = JSON.parse(line);
        } catch {
          throw new Error(`Invalid JSONL in ${DATASET_OSV_RUSTSEC}/${file.relPath}`);
        }
        indexAdvisoryRecord(rec, byPkg);
        recordCount += 1;
      }
      continue;
    }

    if (file.ext !== '.json') continue;
    let parsed;
    try {
      parsed = JSON.parse(file.text);
    } catch {
      throw new Error(`Invalid JSON in ${DATASET_OSV_RUSTSEC}/${file.relPath}`);
    }

    if (Array.isArray(parsed)) {
      for (const rec of parsed) {
        if (recordCount >= MAX_ADVISORY_RECORDS) break;
        indexAdvisoryRecord(rec, byPkg);
        recordCount += 1;
      }
    } else if (isPlainObject(parsed)) {
      const arr =
        (Array.isArray(parsed.advisories) && parsed.advisories) ||
        (Array.isArray(parsed.vulnerabilities) && parsed.vulnerabilities) ||
        (Array.isArray(parsed.records) && parsed.records) ||
        (Array.isArray(parsed.items) && parsed.items) ||
        null;
      if (arr) {
        for (const rec of arr) {
          if (recordCount >= MAX_ADVISORY_RECORDS) break;
          indexAdvisoryRecord(rec, byPkg);
          recordCount += 1;
        }
      } else if (typeof parsed.id === 'string') {
        indexAdvisoryRecord(parsed, byPkg);
        recordCount += 1;
      }
    }
  }

  return {
    synced: true,
    status: 'synced',
    dataset: DATASET_OSV_RUSTSEC,
    hint: null,
    digestVerified: ds.digestVerified,
    verifiedFileCount: ds.verifiedFileCount,
    version: ds.version,
    recordCount,
    byPkg,
  };
}

// --- Bridge & Checker Execution ---

function readProjectConfigSafe(repoRoot, env) {
  const cfgPath = path.join(repoRoot, '.neckbeard.json');
  assertNoAncestorSymlinks(cfgPath, '.neckbeard.json', repoRoot);
  const st = assertNotSymlinkIfExists(cfgPath, '.neckbeard.json');
  if (st && !st.isFile()) {
    throw new Error('Refusing non-regular file at .neckbeard.json');
  }
  return readProjectConfig(repoRoot, env);
}

function summarizeFindings(findings) {
  const counts = {
    total: findings.length,
    mustFix: 0,
    shouldFix: 0,
    track: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    onBoundaryBridge: 0,
    onIndirectBridge: 0,
    withTaintFlow: 0,
    inKev: 0,
    highEpss: 0,
  };
  for (const f of findings) {
    if (f.queue === 'Must fix') counts.mustFix += 1;
    else if (f.queue === 'Should fix') counts.shouldFix += 1;
    else counts.track += 1;
    if (Object.prototype.hasOwnProperty.call(counts, f.severity)) {
      counts[f.severity] += 1;
    }
    if (f.onBoundaryBridge) counts.onBoundaryBridge += 1;
    if (f.onIndirectBridge) counts.onIndirectBridge += 1;
    if (f.taintFlow) counts.withTaintFlow += 1;
    if (f.inKev) counts.inKev += 1;
    if (f.highEpss) counts.highEpss += 1;
  }
  return counts;
}

function runStaticReportBridge(reportPathInput, repoRoot, opts = {}, deps = {}, expectedFormat = 'auto') {
  const env = deps.env || process.env;
  const cwd = deps.cwd || process.cwd();
  const resolvedRoot = validateRepoRoot(repoRoot);
  const flagLabel = expectedFormat === 'semgrep-json' ? '--semgrep-json' : '--sarif';
  const fileLabel = expectedFormat === 'semgrep-json' ? 'Semgrep JSON file' : 'SARIF file';

  assertNonEmptyPath(reportPathInput, flagLabel);
  if (CONTROL_CHAR_RE.test(reportPathInput)) {
    throw new Error(`Invalid ${flagLabel} path: contains control characters`);
  }
  const resolvedReport = path.isAbsolute(reportPathInput)
    ? path.resolve(reportPathInput)
    : path.resolve(cwd, reportPathInput);

  assertNoAncestorSymlinks(resolvedReport, fileLabel);
  const rawReport = readRegularFileBounded(resolvedReport, MAX_SARIF_BYTES, fileLabel);
  let parsedDoc;
  try {
    parsedDoc = JSON.parse(rawReport);
  } catch {
    throw new Error(expectedFormat === 'semgrep-json' ? 'Invalid Semgrep JSON' : 'Invalid SARIF JSON');
  }

  const useSemgrep = expectedFormat === 'semgrep-json' || (expectedFormat === 'auto' && isSemgrepJsonDocument(parsedDoc));
  const report = useSemgrep
    ? parseSemgrepJsonDocument(parsedDoc, resolvedRoot)
    : parseSarifDocument(parsedDoc, resolvedRoot);

  const projectConfig = readProjectConfigSafe(resolvedRoot, env);
  const bridgeIndex = extractBoundaryBridgeIndex(projectConfig);
  const kevEpssIndex = loadKevEpssIndex(env);
  const ranked = crossRankFindings(report.findings, bridgeIndex, kevEpssIndex);
  const summary = {
    ...summarizeFindings(ranked),
    rawResults: report.rawResultCount,
    duplicatesRemoved: report.duplicatesRemoved,
    boundaryBridgesConfigured: bridgeIndex.bridgeCount,
    ...(bridgeIndex.indirectBridgeCount > 0 ? { indirectBridgesConfigured: bridgeIndex.indirectBridgeCount } : {}),
    ...(report.truncatedResults ? { sarifResultsTruncated: true } : {}),
  };

  const failed = Boolean(
    (opts.failOnMustFix && summary.mustFix > 0) ||
    (opts.failOnKev && summary.inKev > 0)
  );

  return {
    exitCode: failed ? 1 : 0,
    payload: {
      status: failed ? 'fail' : 'ok',
      mode: useSemgrep ? 'semgrep-json' : 'sarif',
      enclave: isEnclaveEnabled(opts, env),
      ...(useSemgrep ? { semgrepVersion: report.version } : { sarifVersion: report.version }),
      tools: report.tools,
      kevEpss: {
        synced: kevEpssIndex.synced,
        digestVerified: kevEpssIndex.digestVerified,
        kevCount: kevEpssIndex.kevCount,
        epssCount: kevEpssIndex.epssCount,
      },
      summary,
      findings: ranked,
    },
  };
}

function runSarifBridge(sarifPathInput, repoRoot, opts = {}, deps = {}) {
  return runStaticReportBridge(sarifPathInput, repoRoot, opts, deps, 'auto');
}

function runSemgrepJsonBridge(semgrepPathInput, repoRoot, opts = {}, deps = {}) {
  return runStaticReportBridge(semgrepPathInput, repoRoot, opts, deps, 'semgrep-json');
}

function runCveCheck(repoRoot, opts = {}, deps = {}) {
  const env = deps.env || process.env;
  const resolvedRoot = validateRepoRoot(repoRoot);

  const osvIndex = loadOsvAdvisoryIndex(env);
  if (!osvIndex.synced) {
    return {
      exitCode: 0,
      payload: {
        status: 'dataset-not-synced',
        dataset: DATASET_OSV_RUSTSEC,
        hint: DATASET_HINTS[DATASET_OSV_RUSTSEC],
      },
    };
  }

  const kevEpssIndex = loadKevEpssIndex(env);
  const projectConfig = readProjectConfigSafe(resolvedRoot, env);
  const bridgeIndex = extractBoundaryBridgeIndex(projectConfig);
  const bridgePkgUsage = buildBridgePackageUsageIndex(resolvedRoot, bridgeIndex);
  const { manifestsScanned, dependencies } = collectRepoDependencies(resolvedRoot);

  const rawMatches = [];
  const seenMatches = new Set();

  for (const dep of dependencies) {
    const key = `${dep.ecosystem}:${normalizePackageName(dep.ecosystem, dep.name)}`;
    const advisories = osvIndex.byPkg.get(key);
    if (!advisories || advisories.length === 0) continue;

    for (const adv of advisories) {
      const check = isVersionAffected(dep.version, adv.affectedSpec);
      if (!check.affected) continue;
      const dedupKey = `${adv.id}|${dep.ecosystem}|${dep.name.toLowerCase()}|${dep.version}|${dep.manifest}`;
      if (seenMatches.has(dedupKey)) continue;
      seenMatches.add(dedupKey);

      rawMatches.push({
        source: 'osv',
        id: adv.id,
        ruleId: adv.id,
        severity: adv.severity,
        ecosystem: dep.ecosystem,
        package: dep.name,
        installedVersion: dep.version,
        ...(check.fixedVersion ? { fixedVersion: check.fixedVersion } : {}),
        file: dep.manifest,
        line: 0,
        cwe: adv.cwe,
        ...(adv.aliases.length > 0 ? { aliases: adv.aliases } : {}),
        ...(adv.cves.length > 0 ? { cves: adv.cves } : {}),
        message: adv.summary,
      });
    }
  }

  const ranked = crossRankFindings(rawMatches, bridgeIndex, kevEpssIndex, bridgePkgUsage);
  const summary = {
    ...summarizeFindings(ranked),
    manifestsScanned: manifestsScanned.length,
    dependenciesScanned: dependencies.length,
    advisoriesIndexed: osvIndex.recordCount,
    boundaryBridgesConfigured: bridgeIndex.bridgeCount,
  };

  const failed = Boolean(
    (opts.failOnMustFix && summary.mustFix > 0) ||
    (opts.failOnKev && summary.inKev > 0)
  );

  return {
    exitCode: failed ? 1 : 0,
    payload: {
      status: failed ? 'fail' : 'ok',
      mode: 'cve',
      enclave: isEnclaveEnabled(opts, env),
      dataset: {
        name: DATASET_OSV_RUSTSEC,
        synced: true,
        digestVerified: osvIndex.digestVerified,
        ...(osvIndex.version ? { version: osvIndex.version } : {}),
      },
      kevEpss: {
        synced: kevEpssIndex.synced,
        digestVerified: kevEpssIndex.digestVerified,
        kevCount: kevEpssIndex.kevCount,
        epssCount: kevEpssIndex.epssCount,
      },
      manifests: manifestsScanned,
      summary,
      findings: ranked,
    },
  };
}

// --- Compact <= 8 KiB JSON Cap ---

function capCompactJson(payload, maxBytes = MAX_STDOUT_BYTES) {
  const limit = Number.isInteger(maxBytes) && maxBytes >= 2 ? maxBytes : MAX_STDOUT_BYTES;
  const safePayload = isPlainObject(payload) ? payload : { value: payload };
  const full = JSON.stringify(safePayload);
  const originalBytes = Buffer.byteLength(full, 'utf8');
  if (originalBytes <= limit) return full;

  const base = {};
  const scalarKeys = ['status', 'mode', 'enclave', 'sarifVersion', 'semgrepVersion', 'dataset', 'hint', 'fullReport'];
  for (const k of scalarKeys) {
    if (safePayload[k] !== undefined) {
      if (k === 'fullReport' && typeof safePayload[k] === 'string') {
        base[k] = truncateUtf8(safePayload[k], 256);
      } else {
        base[k] = safePayload[k];
      }
    }
  }
  if (Array.isArray(safePayload.tools)) base.tools = safePayload.tools.slice(0, 8);
  if (Array.isArray(safePayload.manifests)) base.manifests = safePayload.manifests.slice(0, 8);
  if (isPlainObject(safePayload.kevEpss)) base.kevEpss = { ...safePayload.kevEpss };
  if (isPlainObject(safePayload.summary)) base.summary = { ...safePayload.summary };
  if (typeof safePayload.error === 'string') base.error = truncateUtf8(safePayload.error, 512);
  base.truncated = true;
  base.originalBytes = originalBytes;

  if (Array.isArray(safePayload.findings)) {
    const allFindings = safePayload.findings;
    let lo = 0;
    let hi = Math.min(allFindings.length, Math.max(1, Math.floor(limit / 32)));
    let best = null;
    while (lo <= hi) {
      const mid = Math.floor((lo + hi) / 2);
      const attempt = {
        ...base,
        findingsShown: mid,
        findingsTotal: allFindings.length,
        findings: allFindings.slice(0, mid),
      };
      const serialized = JSON.stringify(attempt);
      if (Buffer.byteLength(serialized, 'utf8') <= limit) {
        best = serialized;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    if (best !== null) return best;
  }

  let candidate = JSON.stringify(base);
  if (Buffer.byteLength(candidate, 'utf8') <= limit) return candidate;

  for (const dropKey of ['tools', 'manifests', 'kevEpss', 'fullReport', 'summary', 'dataset']) {
    if (Object.prototype.hasOwnProperty.call(base, dropKey)) {
      delete base[dropKey];
      candidate = JSON.stringify(base);
      if (Buffer.byteLength(candidate, 'utf8') <= limit) return candidate;
    }
  }

  const minimal = {
    status: typeof safePayload.status === 'string' ? truncateUtf8(safePayload.status, 32) : 'truncated',
    ...(typeof safePayload.mode === 'string' ? { mode: truncateUtf8(safePayload.mode, 32) } : {}),
    truncated: true,
    originalBytes,
  };
  if (typeof safePayload.error === 'string') {
    const baseLen = Buffer.byteLength(JSON.stringify({ ...minimal, error: '' }), 'utf8');
    const remain = limit - baseLen - 16;
    if (remain > 8) {
      minimal.error = truncateUtf8(safePayload.error, remain);
    }
  }
  candidate = JSON.stringify(minimal);
  if (Buffer.byteLength(candidate, 'utf8') <= limit) return candidate;

  const tiny = JSON.stringify({ truncated: true, originalBytes });
  if (Buffer.byteLength(tiny, 'utf8') <= limit) return tiny;

  const tiniest = '{"truncated":true}';
  return Buffer.byteLength(tiniest, 'utf8') <= limit ? tiniest : '{}';
}

// --- CLI Parsing & Entrypoint ---

function parseCliArgs(argv) {
  if (!Array.isArray(argv)) {
    throw new Error('Invalid CLI arguments: expected array');
  }
  const parsed = {
    help: false,
    sarif: null,
    semgrepJson: null,
    cve: false,
    repo: null,
    out: null,
    enclave: false,
    failOnMustFix: false,
    failOnKev: false,
    json: true,
  };

  const takeValue = (flag, inlineVal, idx) => {
    if (inlineVal !== null) {
      if (inlineVal === '') throw new Error(`Missing value for ${flag}`);
      return { value: inlineVal, nextIdx: idx };
    }
    const next = argv[idx + 1];
    if (next === undefined || next === '') {
      throw new Error(`Missing value for ${flag}`);
    }
    return { value: next, nextIdx: idx + 1 };
  };

  for (let i = 0; i < argv.length; i += 1) {
    const raw = String(argv[i]);
    if (raw === '-h' || raw === '--help') { parsed.help = true; continue; }
    if (raw === '--json') { parsed.json = true; continue; }
    if (raw === '--enclave') { parsed.enclave = true; continue; }
    if (raw === '--fail-on-must-fix') { parsed.failOnMustFix = true; continue; }
    if (raw === '--fail-on-kev') { parsed.failOnKev = true; continue; }
    if (raw === '--cve') {
      parsed.cve = true;
      const next = argv[i + 1];
      if (next !== undefined && !String(next).startsWith('-') && parsed.repo === null) {
        parsed.repo = String(next);
        i += 1;
      }
      continue;
    }

    let flag = raw;
    let inlineVal = null;
    if (raw.startsWith('--') && raw.includes('=')) {
      const eq = raw.indexOf('=');
      flag = raw.slice(0, eq);
      inlineVal = raw.slice(eq + 1);
    }

    switch (flag) {
      case '--sarif': {
        const res = takeValue(flag, inlineVal, i);
        parsed.sarif = res.value;
        i = res.nextIdx;
        break;
      }
      case '--semgrep-json': {
        const res = takeValue(flag, inlineVal, i);
        parsed.semgrepJson = res.value;
        i = res.nextIdx;
        break;
      }
      case '--cve': {
        parsed.cve = true;
        if (inlineVal !== null && inlineVal !== '') parsed.repo = inlineVal;
        break;
      }
      case '--repo':
      case '--cwd': {
        const res = takeValue(flag, inlineVal, i);
        parsed.repo = res.value;
        i = res.nextIdx;
        break;
      }
      case '--out': {
        const res = takeValue(flag, inlineVal, i);
        parsed.out = res.value;
        i = res.nextIdx;
        break;
      }
      default: {
        throw new Error(`Unknown argument: ${raw}`);
      }
    }
  }

  return parsed;
}

function formatHelp() {
  return [
    'Usage: node engine/sarif-osv.js <--sarif <path> | --semgrep-json <path> | --cve [repo-root]> [options]',
    '',
    'Enclave-safe SARIF v2.1.0 / Semgrep JSON remediation bridge and offline OSV/RustSec/GHSA',
    '+ CISA KEV/EPSS CVE checker (zero network I/O, stdout <= 8 KiB JSON).',
    'Writes full overflow reports to .local/neckbeard-sarif/ or explicit --out.',
    '',
    'Modes:',
    '  --sarif <path>          Ingest bounded SARIF v2.1.0 (or auto-detected Semgrep) JSON (<= 8 MiB),',
    '                          deduplicate, extract codeFlows/dataflow_trace taint paths, and cross-rank',
    '                          on .neckbeard.json direct/indirect bridges + KEV/EPSS',
    '  --semgrep-json <path>   Ingest bounded Semgrep --json output (<= 8 MiB) including extra.dataflow_trace',
    '  --cve [repo-root]       Match local lockfiles (package-lock.json, Cargo.lock,',
    '                          requirements.txt <= 4 MiB) offline against $CREW_CONFIG_DIR/datasets/',
    '',
    'Options:',
    '  --repo, --cwd <path>    Repository root for .neckbeard.json & lockfiles (default: cwd)',
    '  --out <path>            Write full JSON report to path (symlink-rejected)',
    '  --enclave               Explicitly mark enclave mode (zero network I/O always enforced)',
    '  --fail-on-must-fix      Exit 1 if any Must fix findings exist',
    '  --fail-on-kev           Exit 1 if any CISA KEV known-exploited findings exist',
    '  --json                  Emit compact JSON output (default)',
    '  -h, --help              Show this help message',
    '',
    'Exit codes: 0 = pass/ok or dataset-not-synced, 1 = gate failure or validation/security error',
  ].join('\n');
}

function runSarifOsv(argv, deps = {}) {
  const env = deps.env || process.env;
  const cwd = deps.cwd || process.cwd();
  const nowDate = deps.now ? new Date(deps.now) : new Date();
  const stdoutLimit = Number.isInteger(deps.maxStdoutBytes) && deps.maxStdoutBytes >= 64
    ? deps.maxStdoutBytes
    : MAX_STDOUT_BYTES - 1;

  const opts = parseCliArgs(argv);
  if (opts.help) {
    return { exitCode: 0, text: formatHelp() + '\n' };
  }
  if (!opts.sarif && !opts.semgrepJson && !opts.cve) {
    throw new Error('Missing mode flag: specify --sarif <path>, --semgrep-json <path>, --cve [repo-root], or combine them');
  }
  if (opts.sarif && opts.semgrepJson) {
    throw new Error('Specify either --sarif <path> or --semgrep-json <path>, not both');
  }

  const resolvedRepoRoot = validateRepoRoot(opts.repo || cwd);
  const hasStaticReport = Boolean(opts.sarif || opts.semgrepJson);
  const mode = hasStaticReport && opts.cve
    ? (opts.semgrepJson ? 'semgrep-cve' : 'sarif-cve')
    : (opts.semgrepJson ? 'semgrep-json' : (opts.sarif ? 'sarif' : 'cve'));

  // Validate explicit --out and default .local/neckbeard-sarif/ path upfront (fail-closed on symlinks).
  const artifact = validateOutPath(resolvedRepoRoot, mode, opts.out, nowDate, env);

  let runResult;
  if (mode === 'sarif') {
    runResult = runSarifBridge(opts.sarif, resolvedRepoRoot, opts, { env, cwd });
  } else if (mode === 'semgrep-json') {
    runResult = runSemgrepJsonBridge(opts.semgrepJson, resolvedRepoRoot, opts, { env, cwd });
  } else if (mode === 'cve') {
    runResult = runCveCheck(resolvedRepoRoot, opts, { env, cwd });
  } else {
    const reportRes = opts.semgrepJson
      ? runSemgrepJsonBridge(opts.semgrepJson, resolvedRepoRoot, opts, { env, cwd })
      : runSarifBridge(opts.sarif, resolvedRepoRoot, opts, { env, cwd });
    const cveRes = runCveCheck(resolvedRepoRoot, opts, { env, cwd });
    const combinedFindings = [
      ...(Array.isArray(reportRes.payload.findings) ? reportRes.payload.findings : []),
      ...(Array.isArray(cveRes.payload.findings) ? cveRes.payload.findings : []),
    ];
    combinedFindings.sort((a, b) => (
      (b.priorityScore - a.priorityScore) ||
      (Number(Boolean(b.inKev)) - Number(Boolean(a.inKev))) ||
      (Number(Boolean(b.highEpss)) - Number(Boolean(a.highEpss))) ||
      (Number(Boolean(b.onBoundaryBridge)) - Number(Boolean(a.onBoundaryBridge))) ||
      (Number(Boolean(b.onIndirectBridge)) - Number(Boolean(a.onIndirectBridge))) ||
      (Number(Boolean(b.taintFlow)) - Number(Boolean(a.taintFlow))) ||
      ((SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0))
    ));
    const summary = {
      ...summarizeFindings(combinedFindings),
      sarifFindings: Array.isArray(reportRes.payload.findings) ? reportRes.payload.findings.length : 0,
      cveFindings: Array.isArray(cveRes.payload.findings) ? cveRes.payload.findings.length : 0,
      cveDatasetStatus: cveRes.payload.status === 'dataset-not-synced' ? 'dataset-not-synced' : 'synced',
    };
    const failed = Boolean(
      (opts.failOnMustFix && summary.mustFix > 0) ||
      (opts.failOnKev && summary.inKev > 0)
    );
    runResult = {
      exitCode: failed ? 1 : 0,
      payload: {
        status: failed ? 'fail' : 'ok',
        mode,
        enclave: isEnclaveEnabled(opts, env),
        kevEpss: reportRes.payload.kevEpss,
        summary,
        findings: combinedFindings,
      },
    };
  }

  const fullPayload = runResult.payload;
  const fullJson = JSON.stringify(fullPayload);
  const needsOverflowFile = Buffer.byteLength(fullJson, 'utf8') > stdoutLimit;

  if (artifact.explicit || needsOverflowFile) {
    writeAtomicNoFollow(
      artifact.resolved,
      JSON.stringify(fullPayload, null, 2) + '\n',
      'sarif-osv report',
      0o600,
      artifact.insideRepo ? resolvedRepoRoot : null
    );
    fullPayload.fullReport = artifact.display;
  }

  return {
    exitCode: runResult.exitCode,
    payload: fullPayload,
  };
}

function main(argv = process.argv.slice(2)) {
  try {
    const result = runSarifOsv(argv);
    if (typeof result.text === 'string') {
      process.stdout.write(result.text);
    } else {
      const compact = capCompactJson(result.payload, MAX_STDOUT_BYTES - 1);
      process.stdout.write(compact + '\n');
    }
    process.exitCode = result.exitCode;
  } catch (err) {
    const compact = capCompactJson(
      {
        status: 'error',
        error: err && err.message ? err.message : String(err),
      },
      MAX_STDOUT_BYTES - 1
    );
    process.stdout.write(compact + '\n');
    process.exitCode = 1;
  }
}

module.exports = {
  MAX_STDOUT_BYTES,
  MAX_SARIF_BYTES,
  MAX_LOCKFILE_BYTES,
  MAX_DATASET_FILE_BYTES,
  MAX_DATASET_TOTAL_BYTES,
  HIGH_EPSS_THRESHOLD,
  DATASET_OSV_RUSTSEC,
  DATASET_CISA_KEV_EPSS,
  DATASET_HINTS,
  readRegularBufferBounded,
  parseSha256Digest,
  verifyBufferSha256,
  loadOfflineDataset,
  loadKevEpssIndex,
  loadOsvAdvisoryIndex,
  extractBoundaryBridgeIndex,
  parseSarifDocument,
  isSemgrepJsonDocument,
  extractSemgrepTaintFlow,
  parseSemgrepJsonDocument,
  normalizeSarifFile,
  parsePackageLock,
  parseCargoLock,
  parseRequirementsTxt,
  collectRepoDependencies,
  compareVersions,
  isVersionAffected,
  crossRankFindings,
  runSarifBridge,
  runSemgrepJsonBridge,
  runCveCheck,
  capCompactJson,
  parseCliArgs,
  validateRepoRoot,
  validateOutPath,
  formatHelp,
  runSarifOsv,
};

if (require.main === module) {
  main();
}
