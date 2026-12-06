#!/usr/bin/env node
'use strict';
// Deterministic local performance benchmark engine for NeckBeard.
// Wraps hyperfine (CLI), oha (HTTP load), and k6 (load scripts) with strict security boundaries:
// - shell: false everywhere with strict argv arrays and scrubbed child env
// - fail-closed symlink rejection on repo root, .local/neckbeard-bench/, --out, and --script
// - loopback-only URLs by default; enclave mode refuses all remote/non-loopback traffic
// - raw tool payloads written to .local/neckbeard-bench/ (or --out); stdout strictly <= 8192 UTF-8 bytes
// - sanitized p50/p95/p99/mean/maxRssMb/rps/samples baselines persisted in .neckbeard.json

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const {
  assertNonEmptyPath,
  assertNotSymlinkIfExists,
  assertNoAncestorSymlinks,
  filterWindowsPathext,
  isPlainObject,
  readRegularFileBounded,
  writeAtomicNoFollow,
} = require('../lib/fs-safe');
const { findExecutableOnPath } = require('../hooks/tooling');
const {
  ALLOWED_BENCHMARK_TOOLS,
  BENCHMARK_METRIC_KEYS,
  BENCHMARK_TARGET_RE,
  checkNeckbeardJson,
  findSensitiveMatch,
  readProjectConfig,
  sanitizeBenchmarks,
  writeProjectConfig,
} = require('../hooks/surface');

const MAX_STDOUT_BYTES = 8192;
const MAX_RAW_ARTIFACT_BYTES = 32 * 1024 * 1024;
const MAX_SUBPROCESS_BUFFER = 16 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 120 * 1000;
const MIN_TIMEOUT_MS = 1000;
const MAX_TIMEOUT_MS = 600 * 1000;
const DEFAULT_THRESHOLD_PCT = 15;
const MAX_THRESHOLD_PCT = 1000;
const DEFAULT_WARMUP = 2;
const DEFAULT_RUNS = 10;
const DEFAULT_DURATION_SEC = 5;
const DEFAULT_CONNECTIONS = 10;
const MAX_CMD_ARGS = 64;
const MAX_CMD_ARG_LEN = 512;
const TOOL_MISSING_HINT = 'node scripts/install-tools.js --category bench';

const SCRUBBED_ENV_KEYS = Object.freeze([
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
]);
const EXTRA_SCRUBBED_ENV_UPPER = new Set([
  ...SCRUBBED_ENV_KEYS.map((k) => k.toUpperCase()),
  'NODE_PATH',
  'LD_AUDIT',
  'LD_ORIGIN_PATH',
  'DYLD_FRAMEWORK_PATH',
  'DYLD_FALLBACK_LIBRARY_PATH',
  'DYLD_FORCE_FLAT_NAMESPACE',
  'ZDOTDIR',
  'IFS',
  'HTTP_PROXY',
  'HTTPS_PROXY',
  'ALL_PROXY',
  'NO_PROXY',
]);
const SCRUBBED_ENV_PREFIX_RE = /^(?:GIT_|BASH_FUNC_|K6_(?:OUT|CLOUD|INFLUXDB|PROMETHEUS|OTEL|STATSD))/i;
const K6_NON_LOOPBACK_CIDRS = Object.freeze([
  '0.0.0.0/2',
  '64.0.0.0/3',
  '96.0.0.0/4',
  '112.0.0.0/5',
  '120.0.0.0/6',
  '124.0.0.0/7',
  '126.0.0.0/8',
  '128.0.0.0/1',
  '::/128',
  '::ffff:0:0/96',
  '2000::/3',
  'fc00::/7',
  'fe80::/10',
  'ff00::/8',
]);

const FORBIDDEN_TARGET_SLUGS = new Set(['__proto__', 'constructor', 'prototype']);
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const SHELL_META_RE = /[;&|`$<>()\\'"*?~!\s]/;
const COMMIT_SHA_RE = /^[0-9a-f]{7,40}$/i;

const HIGHER_IS_WORSE_METRICS = Object.freeze(['p50Ms', 'p95Ms', 'p99Ms', 'meanMs', 'maxRssMb']);
const LOWER_IS_WORSE_METRICS = Object.freeze(['rps']);

function isFiniteNonNeg(val) {
  return typeof val === 'number' && Number.isFinite(val) && val >= 0;
}

function roundMetric(val) {
  if (!isFiniteNonNeg(val)) return 0;
  const rounded = Math.round(val * 10000) / 10000;
  return rounded === 0 ? 0 : rounded;
}

function roundSigned(val) {
  if (typeof val !== 'number' || !Number.isFinite(val)) return 0;
  const rounded = Math.round(val * 10000) / 10000;
  return rounded === 0 ? 0 : rounded;
}

function isEnclaveEnabled(flags = {}, env = process.env) {
  if (flags && flags.enclave === true) return true;
  const safeEnv = env && typeof env === 'object' ? env : {};
  const raw = String(safeEnv.CREW_ENCLAVE || '').trim().toLowerCase();
  return raw === '1' || raw === 'true' || raw === 'yes';
}

function scrubChildEnv(env = process.env) {
  const source = env && typeof env === 'object' ? env : {};
  const clean = {};
  for (const [key, val] of Object.entries(source)) {
    if (typeof key !== 'string' || !key || CONTROL_CHAR_RE.test(key)) continue;
    if (FORBIDDEN_TARGET_SLUGS.has(key)) continue;
    const upper = key.toUpperCase();
    if (EXTRA_SCRUBBED_ENV_UPPER.has(upper) || SCRUBBED_ENV_PREFIX_RE.test(key)) continue;
    if (val === undefined || val === null) continue;
    const strVal = String(val);
    if (strVal.includes('\0')) continue;
    if (process.platform === 'win32' && upper === 'PATHEXT') {
      clean[key] = filterWindowsPathext(strVal).join(';');
    } else {
      clean[key] = strVal;
    }
  }
  return clean;
}

function validateTargetSlug(slug) {
  if (typeof slug !== 'string' || !slug) {
    throw new Error('Missing or invalid --target slug: expected lowercase slug matching ^[a-z0-9][a-z0-9._-]{0,63}$');
  }
  if (FORBIDDEN_TARGET_SLUGS.has(slug) || slug.includes('..') || CONTROL_CHAR_RE.test(slug)) {
    throw new Error(`Invalid --target slug "${slug}": forbidden token or traversal sequence`);
  }
  if (!BENCHMARK_TARGET_RE.test(slug)) {
    throw new Error(`Invalid --target slug "${slug}": must match ^[a-z0-9][a-z0-9._-]{0,63}$`);
  }
  if (findSensitiveMatch(slug)) {
    throw new Error('Invalid --target slug: contains sensitive pattern');
  }
  return slug;
}

function validateTargetUrl(rawUrl, options = {}) {
  const allowRemote = Boolean(options && options.allowRemote);
  const enclave = Boolean(options && options.enclave);

  if (enclave && allowRemote) {
    throw new Error('Refusing --allow-remote in enclave mode (--enclave or CREW_ENCLAVE=1)');
  }
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw new Error('Invalid --url: expected a non-empty http:// or https:// URL');
  }
  if (CONTROL_CHAR_RE.test(rawUrl)) {
    throw new Error('Invalid --url: contains control characters');
  }

  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error('Invalid --url: failed to parse URL');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Refusing disallowed URL protocol "${parsed.protocol}": only http: and https: are permitted`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('Refusing URL with embedded credentials');
  }

  const rawHost = String(parsed.hostname || '').toLowerCase();
  if (!rawHost) {
    throw new Error('Invalid --url: missing hostname');
  }
  const host = rawHost.startsWith('[') && rawHost.endsWith(']') ? rawHost.slice(1, -1) : rawHost;
  const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '::1';
  const isLinkLocalOrMetadata =
    /^169\.254\.\d{1,3}\.\d{1,3}$/.test(host) ||
    /^fe[89ab][0-9a-f]:/i.test(host) ||
    /^::ffff:(?:169\.254\.|a9fe:)/i.test(host) ||
    host === 'fd00:ec2::254' ||
    host === 'metadata.google.internal';

  if (isLinkLocalOrMetadata) {
    throw new Error(`Refusing non-loopback link-local or cloud metadata target host "${parsed.hostname}"`);
  }

  if (!isLoopback) {
    if (enclave) {
      throw new Error(`Refusing non-loopback target host "${parsed.hostname}" in enclave mode`);
    }
    if (!allowRemote) {
      throw new Error(`Refusing non-loopback target host "${parsed.hostname}" without --allow-remote`);
    }
  }

  return {
    url: parsed.href,
    href: parsed.href,
    protocol: parsed.protocol,
    hostname: parsed.hostname,
    port: parsed.port,
    isLoopback,
  };
}

function validateCmdArgv(rawCmd) {
  let argv;
  if (Array.isArray(rawCmd)) {
    argv = rawCmd;
  } else if (typeof rawCmd === 'string') {
    const trimmed = rawCmd.trim();
    if (!trimmed.startsWith('[')) {
      throw new Error('Invalid --cmd: expected a JSON array of argv strings (e.g. \'["node","--version"]\')');
    }
    try {
      argv = JSON.parse(trimmed);
    } catch {
      throw new Error('Invalid --cmd: malformed JSON array');
    }
  } else {
    throw new Error('Invalid --cmd: expected a JSON array of argv strings');
  }

  if (!Array.isArray(argv) || argv.length === 0 || argv.length > MAX_CMD_ARGS) {
    throw new Error(`Invalid --cmd: expected 1..${MAX_CMD_ARGS} argv entries`);
  }

  const clean = [];
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (typeof token !== 'string' || token.length === 0 || token.length > MAX_CMD_ARG_LEN) {
      throw new Error(`Invalid --cmd element at index ${i}: expected non-empty string (<= ${MAX_CMD_ARG_LEN} chars)`);
    }
    if (CONTROL_CHAR_RE.test(token) || SHELL_META_RE.test(token)) {
      throw new Error(`Refusing unsafe --cmd element at index ${i}: contains shell metacharacters, whitespace, or control chars`);
    }
    clean.push(token);
  }
  return clean;
}

function validateScriptPath(rawScript, repoRoot, opts = {}) {
  const requireExists = Boolean(opts && opts.requireExists);
  if (typeof rawScript !== 'string' || !rawScript.trim() || CONTROL_CHAR_RE.test(rawScript)) {
    throw new Error('Invalid --script: expected a repo-relative script path');
  }
  const trimmed = rawScript.trim();
  if (path.isAbsolute(trimmed) || /^[A-Za-z]:[\\/]/.test(trimmed)) {
    throw new Error('Refusing absolute --script path: must be repo-relative');
  }

  const resolvedRoot = path.resolve(repoRoot);
  const resolvedScript = path.resolve(resolvedRoot, trimmed);
  const rel = path.relative(resolvedRoot, resolvedScript);
  if (!rel || rel === '.' || rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
    throw new Error(`Refusing --script outside repo root: ${trimmed}`);
  }

  assertNoAncestorSymlinks(resolvedScript, '--script', resolvedRoot);
  const st = assertNotSymlinkIfExists(resolvedScript, '--script');
  if (st && !st.isFile()) {
    throw new Error(`Refusing non-regular file for --script: ${trimmed}`);
  }
  if (requireExists && !st) {
    throw new Error(`k6 script not found: ${trimmed}`);
  }

  return {
    resolved: resolvedScript,
    relative: rel.split(path.sep).join('/'),
  };
}

function parseBoundedInt(raw, flagName, min, max) {
  const str = String(raw === undefined || raw === null ? '' : raw).trim();
  if (!/^\d+$/.test(str)) {
    throw new Error(`Invalid ${flagName}: expected integer between ${min} and ${max}`);
  }
  const num = Number(str);
  if (!Number.isSafeInteger(num) || num < min || num > max) {
    throw new Error(`Invalid ${flagName}: expected integer between ${min} and ${max}`);
  }
  return num;
}

function parseDurationSeconds(raw, flagName = '--duration') {
  const str = String(raw === undefined || raw === null ? '' : raw).trim().toLowerCase();
  const match = /^(\d+)s?$/.exec(str);
  if (!match) {
    throw new Error(`Invalid ${flagName}: expected positive seconds (e.g. 5 or 5s, max 300s)`);
  }
  const secs = Number(match[1]);
  if (!Number.isSafeInteger(secs) || secs < 1 || secs > 300) {
    throw new Error(`Invalid ${flagName}: expected 1..300 seconds`);
  }
  return secs;
}

function parseThresholdPct(raw) {
  const str = String(raw === undefined || raw === null ? '' : raw).trim();
  if (!/^\d+(?:\.\d+)?$/.test(str)) {
    throw new Error(`Invalid --threshold-pct: expected finite number between 0 and ${MAX_THRESHOLD_PCT}`);
  }
  const num = Number(str);
  if (!Number.isFinite(num) || num < 0 || num > MAX_THRESHOLD_PCT) {
    throw new Error(`Invalid --threshold-pct: expected finite number between 0 and ${MAX_THRESHOLD_PCT}`);
  }
  return num;
}

function parseCliArgs(argv = []) {
  if (!Array.isArray(argv)) {
    throw new Error('parseCliArgs expected an argv array');
  }

  const parsed = {
    help: false,
    tool: null,
    target: null,
    cmd: null,
    url: null,
    script: null,
    record: false,
    compare: false,
    thresholdPct: DEFAULT_THRESHOLD_PCT,
    out: null,
    repo: null,
    enclave: false,
    allowRemote: false,
    dryRun: false,
    json: false,
    warmup: DEFAULT_WARMUP,
    runs: DEFAULT_RUNS,
    requests: null,
    durationSec: null,
    connections: DEFAULT_CONNECTIONS,
    vus: null,
    timeoutMs: DEFAULT_TIMEOUT_MS,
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
    if (raw === '-h' || raw === '--help') {
      parsed.help = true;
      continue;
    }
    if (raw === '--record') { parsed.record = true; continue; }
    if (raw === '--compare') { parsed.compare = true; continue; }
    if (raw === '--enclave') { parsed.enclave = true; continue; }
    if (raw === '--allow-remote') { parsed.allowRemote = true; continue; }
    if (raw === '--dry-run') { parsed.dryRun = true; continue; }
    if (raw === '--json') { parsed.json = true; continue; }

    let flag = raw;
    let inlineVal = null;
    if (raw.startsWith('--') && raw.includes('=')) {
      const eq = raw.indexOf('=');
      flag = raw.slice(0, eq);
      inlineVal = raw.slice(eq + 1);
    }

    switch (flag) {
      case '--tool': {
        const res = takeValue(flag, inlineVal, i);
        const tool = String(res.value).trim().toLowerCase();
        if (!ALLOWED_BENCHMARK_TOOLS.has(tool)) {
          throw new Error(`Invalid --tool "${res.value}": expected hyperfine, oha, or k6`);
        }
        parsed.tool = tool;
        i = res.nextIdx;
        break;
      }
      case '--target': {
        const res = takeValue(flag, inlineVal, i);
        parsed.target = res.value;
        i = res.nextIdx;
        break;
      }
      case '--cmd': {
        const res = takeValue(flag, inlineVal, i);
        parsed.cmd = res.value;
        i = res.nextIdx;
        break;
      }
      case '--url': {
        const res = takeValue(flag, inlineVal, i);
        parsed.url = res.value;
        i = res.nextIdx;
        break;
      }
      case '--script': {
        const res = takeValue(flag, inlineVal, i);
        parsed.script = res.value;
        i = res.nextIdx;
        break;
      }
      case '--threshold-pct': {
        const res = takeValue(flag, inlineVal, i);
        parsed.thresholdPct = parseThresholdPct(res.value);
        i = res.nextIdx;
        break;
      }
      case '--out': {
        const res = takeValue(flag, inlineVal, i);
        parsed.out = res.value;
        i = res.nextIdx;
        break;
      }
      case '--repo':
      case '--cwd': {
        const res = takeValue(flag, inlineVal, i);
        parsed.repo = res.value;
        i = res.nextIdx;
        break;
      }
      case '--warmup': {
        const res = takeValue(flag, inlineVal, i);
        parsed.warmup = parseBoundedInt(res.value, '--warmup', 0, 50);
        i = res.nextIdx;
        break;
      }
      case '--runs': {
        const res = takeValue(flag, inlineVal, i);
        parsed.runs = parseBoundedInt(res.value, '--runs', 1, 200);
        i = res.nextIdx;
        break;
      }
      case '--requests':
      case '-n': {
        const res = takeValue(flag, inlineVal, i);
        parsed.requests = parseBoundedInt(res.value, flag, 1, 100000);
        i = res.nextIdx;
        break;
      }
      case '--duration':
      case '-z': {
        const res = takeValue(flag, inlineVal, i);
        parsed.durationSec = parseDurationSeconds(res.value, flag);
        i = res.nextIdx;
        break;
      }
      case '--connections':
      case '-c': {
        const res = takeValue(flag, inlineVal, i);
        parsed.connections = parseBoundedInt(res.value, flag, 1, 500);
        i = res.nextIdx;
        break;
      }
      case '--vus': {
        const res = takeValue(flag, inlineVal, i);
        parsed.vus = parseBoundedInt(res.value, '--vus', 1, 500);
        i = res.nextIdx;
        break;
      }
      case '--timeout-ms': {
        const res = takeValue(flag, inlineVal, i);
        parsed.timeoutMs = parseBoundedInt(res.value, '--timeout-ms', MIN_TIMEOUT_MS, MAX_TIMEOUT_MS);
        i = res.nextIdx;
        break;
      }
      default:
        throw new Error(`Unknown argument: ${raw}`);
    }
  }

  return parsed;
}

function parseJsonPayload(input, label) {
  if (isPlainObject(input)) return input;
  if (typeof input === 'string') {
    let parsed;
    try {
      parsed = JSON.parse(input);
    } catch (err) {
      throw new Error(`Invalid JSON in ${label}: ${err.message}`);
    }
    if (!isPlainObject(parsed)) {
      throw new Error(`Expected JSON object in ${label}`);
    }
    return parsed;
  }
  throw new Error(`Invalid ${label}: expected JSON string or plain object`);
}

function computePercentile(sortedValues, pct) {
  if (!Array.isArray(sortedValues) || sortedValues.length === 0) return null;
  if (sortedValues.length === 1) return sortedValues[0];
  const rank = (pct / 100) * (sortedValues.length - 1);
  const lo = Math.floor(rank);
  const hi = Math.ceil(rank);
  if (lo === hi) return sortedValues[lo];
  const weight = rank - lo;
  return sortedValues[lo] + (sortedValues[hi] - sortedValues[lo]) * weight;
}

function filterAllowedMetrics(metrics) {
  const out = {};
  for (const key of BENCHMARK_METRIC_KEYS) {
    if (Object.prototype.hasOwnProperty.call(metrics, key) && isFiniteNonNeg(metrics[key])) {
      out[key] = roundMetric(metrics[key]);
    }
  }
  return out;
}

function parseHyperfineExport(rawInput) {
  const parsed = parseJsonPayload(rawInput, 'hyperfine export');
  if (!Array.isArray(parsed.results) || parsed.results.length === 0 || !isPlainObject(parsed.results[0])) {
    throw new Error('Invalid hyperfine export: missing non-empty results[0]');
  }
  const entry = parsed.results[0];
  const times = Array.isArray(entry.times)
    ? entry.times.filter((v) => isFiniteNonNeg(v)).sort((a, b) => a - b)
    : [];

  const metrics = {};
  if (times.length > 0) {
    metrics.p50Ms = computePercentile(times, 50) * 1000;
    metrics.p95Ms = computePercentile(times, 95) * 1000;
    metrics.p99Ms = computePercentile(times, 99) * 1000;
    metrics.samples = times.length;
  } else {
    if (isFiniteNonNeg(entry.median)) metrics.p50Ms = entry.median * 1000;
    if (isFiniteNonNeg(entry.max)) {
      metrics.p95Ms = entry.max * 1000;
      metrics.p99Ms = entry.max * 1000;
    }
    if (Array.isArray(entry.exit_codes) && entry.exit_codes.length > 0) {
      metrics.samples = entry.exit_codes.length;
    }
  }

  if (isFiniteNonNeg(entry.mean)) {
    metrics.meanMs = entry.mean * 1000;
  } else if (times.length > 0) {
    const sum = times.reduce((acc, v) => acc + v, 0);
    metrics.meanMs = (sum / times.length) * 1000;
  }

  if (Array.isArray(entry.memory_usage_byte)) {
    let maxMem = -1;
    for (const v of entry.memory_usage_byte) {
      if (isFiniteNonNeg(v) && v > maxMem) maxMem = v;
    }
    if (maxMem >= 0) {
      metrics.maxRssMb = maxMem / (1024 * 1024);
    }
  } else if (isFiniteNonNeg(entry.memory_usage_byte)) {
    metrics.maxRssMb = entry.memory_usage_byte / (1024 * 1024);
  }

  const clean = filterAllowedMetrics(metrics);
  if (Object.keys(clean).length === 0) {
    throw new Error('Invalid hyperfine export: no numeric benchmark metrics found');
  }
  return clean;
}

function parseOhaOutput(rawInput) {
  const parsed = parseJsonPayload(rawInput, 'oha output');
  const summary = isPlainObject(parsed.summary) ? parsed.summary : null;
  const lat = isPlainObject(parsed.latencyPercentiles) ? parsed.latencyPercentiles : null;
  if (!summary && !lat) {
    throw new Error('Invalid oha output: missing summary and latencyPercentiles');
  }

  const metrics = {};
  if (lat) {
    if (isFiniteNonNeg(lat.p50)) metrics.p50Ms = lat.p50 * 1000;
    if (isFiniteNonNeg(lat.p95)) metrics.p95Ms = lat.p95 * 1000;
    if (isFiniteNonNeg(lat.p99)) metrics.p99Ms = lat.p99 * 1000;
  }
  if (summary) {
    if (isFiniteNonNeg(summary.average)) metrics.meanMs = summary.average * 1000;
    if (isFiniteNonNeg(summary.requestsPerSec)) metrics.rps = summary.requestsPerSec;
    if (isFiniteNonNeg(summary.maxRssMb)) metrics.maxRssMb = summary.maxRssMb;
  }
  if (metrics.rps === undefined && isPlainObject(parsed.rps) && isFiniteNonNeg(parsed.rps.mean)) {
    metrics.rps = parsed.rps.mean;
  }

  let sampleTotal = 0;
  let hasDist = false;
  for (const distKey of ['statusCodeDistribution', 'errorDistribution']) {
    if (isPlainObject(parsed[distKey])) {
      hasDist = true;
      for (const count of Object.values(parsed[distKey])) {
        if (isFiniteNonNeg(count)) sampleTotal += Math.floor(count);
      }
    }
  }
  if (hasDist && sampleTotal > 0) {
    metrics.samples = sampleTotal;
  }

  const clean = filterAllowedMetrics(metrics);
  if (Object.keys(clean).length === 0) {
    throw new Error('Invalid oha output: no numeric benchmark metrics found');
  }
  return clean;
}

function unwrapK6Metric(metricObj) {
  if (!isPlainObject(metricObj)) return null;
  if (isPlainObject(metricObj.values)) return metricObj.values;
  return metricObj;
}

function parseK6Summary(rawInput) {
  const parsed = parseJsonPayload(rawInput, 'k6 summary');
  if (!isPlainObject(parsed.metrics)) {
    throw new Error('Invalid k6 summary: missing metrics object');
  }

  const dur = unwrapK6Metric(parsed.metrics.http_req_duration)
    || unwrapK6Metric(parsed.metrics.iteration_duration);
  const reqs = unwrapK6Metric(parsed.metrics.http_reqs)
    || unwrapK6Metric(parsed.metrics.iterations);
  const mem = unwrapK6Metric(parsed.metrics.max_rss_mb)
    || unwrapK6Metric(parsed.metrics.process_max_rss_mb);

  const metrics = {};
  if (dur) {
    if (isFiniteNonNeg(dur['p(50)'])) metrics.p50Ms = dur['p(50)'];
    else if (isFiniteNonNeg(dur.med)) metrics.p50Ms = dur.med;

    if (isFiniteNonNeg(dur['p(95)'])) metrics.p95Ms = dur['p(95)'];
    if (isFiniteNonNeg(dur['p(99)'])) metrics.p99Ms = dur['p(99)'];
    if (isFiniteNonNeg(dur.avg)) metrics.meanMs = dur.avg;
  }

  if (reqs) {
    if (isFiniteNonNeg(reqs.rate)) metrics.rps = reqs.rate;
    if (isFiniteNonNeg(reqs.count)) metrics.samples = Math.floor(reqs.count);
  }

  if (mem) {
    if (isFiniteNonNeg(mem.max)) metrics.maxRssMb = mem.max;
    else if (isFiniteNonNeg(mem.value)) metrics.maxRssMb = mem.value;
    else if (isFiniteNonNeg(mem.avg)) metrics.maxRssMb = mem.avg;
  }

  const clean = filterAllowedMetrics(metrics);
  if (Object.keys(clean).length === 0) {
    throw new Error('Invalid k6 summary: no numeric benchmark metrics found');
  }
  return clean;
}

function compareAgainstBaseline(currentMetrics, baselineMetrics, opts = {}) {
  if (!isPlainObject(currentMetrics) || !isPlainObject(baselineMetrics)) {
    throw new Error('compareAgainstBaseline requires plain metric objects for current and baseline');
  }

  const rawThreshold = typeof opts === 'number'
    ? opts
    : (opts && opts.thresholdPct !== undefined ? Number(opts.thresholdPct) : DEFAULT_THRESHOLD_PCT);
  if (!Number.isFinite(rawThreshold) || rawThreshold < 0) {
    throw new Error('Invalid thresholdPct: expected finite non-negative number');
  }
  const thresholdPct = roundMetric(rawThreshold);

  const deltas = {};
  const regressions = [];
  const comparedMetrics = [];

  for (const metric of HIGHER_IS_WORSE_METRICS) {
    if (!isFiniteNonNeg(currentMetrics[metric]) || !isFiniteNonNeg(baselineMetrics[metric])) continue;
    const base = baselineMetrics[metric];
    const cur = currentMetrics[metric];
    const delta = roundSigned(cur - base);
    let deltaPct;
    let regressed;
    if (base === 0) {
      deltaPct = cur === 0 ? 0 : null;
      regressed = cur > 0;
    } else {
      deltaPct = roundSigned(((cur - base) / base) * 100);
      regressed = deltaPct > thresholdPct;
    }
    comparedMetrics.push(metric);
    deltas[metric] = { baseline: base, current: cur, delta, deltaPct, regressed };
    if (regressed) {
      regressions.push({
        metric,
        direction: 'higher-is-worse',
        baseline: base,
        current: cur,
        delta,
        deltaPct,
      });
    }
  }

  for (const metric of LOWER_IS_WORSE_METRICS) {
    if (!isFiniteNonNeg(currentMetrics[metric]) || !isFiniteNonNeg(baselineMetrics[metric])) continue;
    const base = baselineMetrics[metric];
    const cur = currentMetrics[metric];
    const delta = roundSigned(cur - base);
    let deltaPct;
    let regressed;
    if (base === 0) {
      deltaPct = 0;
      regressed = false;
    } else {
      deltaPct = roundSigned(((cur - base) / base) * 100);
      regressed = -deltaPct > thresholdPct;
    }
    comparedMetrics.push(metric);
    deltas[metric] = { baseline: base, current: cur, delta, deltaPct, regressed };
    if (regressed) {
      regressions.push({
        metric,
        direction: 'lower-is-worse',
        baseline: base,
        current: cur,
        delta,
        deltaPct,
      });
    }
  }

  if (comparedMetrics.length === 0) {
    return {
      passed: false,
      thresholdPct,
      comparedMetrics,
      deltas,
      regressions,
      reason: 'no-overlapping-metrics',
    };
  }

  return {
    passed: regressions.length === 0,
    thresholdPct,
    comparedMetrics,
    deltas,
    regressions,
  };
}

function truncateUtf8(str, maxBytes) {
  const s = String(str === undefined || str === null ? '' : str);
  if (maxBytes <= 0) return '';
  if (Buffer.byteLength(s, 'utf8') <= maxBytes) return s;
  const suffix = '...';
  const suffixBytes = Buffer.byteLength(suffix, 'utf8');
  if (maxBytes <= suffixBytes) {
    return suffix.slice(0, maxBytes);
  }
  const budget = maxBytes - suffixBytes;
  let out = '';
  let used = 0;
  for (const ch of s) {
    const chBytes = Buffer.byteLength(ch, 'utf8');
    if (used + chBytes > budget) break;
    out += ch;
    used += chBytes;
  }
  return out + suffix;
}

function capCompactJson(payload, maxBytes = MAX_STDOUT_BYTES) {
  const limit = Number.isInteger(maxBytes) && maxBytes >= 2 ? maxBytes : MAX_STDOUT_BYTES;
  const safePayload = isPlainObject(payload) ? payload : { value: payload };
  const full = JSON.stringify(safePayload);
  const originalBytes = Buffer.byteLength(full, 'utf8');
  if (originalBytes <= limit) return full;

  const core = {};
  const preserveScalar = ['status', 'tool', 'target', 'dryRun', 'enclave', 'binaryFound', 'recorded', 'record', 'compare', 'thresholdPct'];
  for (const k of preserveScalar) {
    if (safePayload[k] !== undefined) core[k] = safePayload[k];
  }
  if (isPlainObject(safePayload.metrics)) core.metrics = filterAllowedMetrics(safePayload.metrics);
  if (typeof safePayload.rawArtifact === 'string') core.rawArtifact = truncateUtf8(safePayload.rawArtifact, 256);
  if (typeof safePayload.hint === 'string') core.hint = truncateUtf8(safePayload.hint, 256);
  if (typeof safePayload.error === 'string') core.error = truncateUtf8(safePayload.error, 512);
  if (isPlainObject(safePayload.comparison)) {
    const cmp = safePayload.comparison;
    core.comparison = {
      passed: Boolean(cmp.passed),
      thresholdPct: cmp.thresholdPct,
      regressionCount: Array.isArray(cmp.regressions) ? cmp.regressions.length : 0,
      regressions: Array.isArray(cmp.regressions) ? cmp.regressions.slice(0, 8) : [],
      ...(cmp.reason ? { reason: truncateUtf8(cmp.reason, 128) } : {}),
    };
  }
  core.truncated = true;
  core.originalBytes = originalBytes;

  let candidate = JSON.stringify(core);
  if (Buffer.byteLength(candidate, 'utf8') <= limit) return candidate;

  // Drop regressions detail array if still over limit.
  if (core.comparison && Array.isArray(core.comparison.regressions)) {
    delete core.comparison.regressions;
    candidate = JSON.stringify(core);
    if (Buffer.byteLength(candidate, 'utf8') <= limit) return candidate;
  }

  // Drop optional string fields progressively.
  for (const field of ['hint', 'rawArtifact', 'comparison', 'metrics']) {
    if (Object.prototype.hasOwnProperty.call(core, field)) {
      delete core[field];
      candidate = JSON.stringify(core);
      if (Buffer.byteLength(candidate, 'utf8') <= limit) return candidate;
    }
  }

  // Shrink error/target/tool/status to fit strict limit.
  const minimal = {
    status: typeof safePayload.status === 'string' ? truncateUtf8(safePayload.status, 32) : 'truncated',
    ...(typeof safePayload.tool === 'string' ? { tool: truncateUtf8(safePayload.tool, 16) } : {}),
    ...(typeof safePayload.target === 'string' ? { target: truncateUtf8(safePayload.target, 64) } : {}),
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

function formatTimestamp(nowDate = new Date()) {
  const iso = (nowDate instanceof Date ? nowDate : new Date(nowDate)).toISOString();
  return iso.replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
}

function isPathInsideBase(targetPath, baseDir) {
  const rel = path.relative(path.resolve(baseDir), path.resolve(targetPath));
  return Boolean(rel && rel !== '.' && rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
}

function getAllowedTempRoots(env = process.env) {
  const roots = [];
  const addRoot = (candidate) => {
    if (typeof candidate !== 'string' || !candidate.trim()) return;
    try {
      roots.push(fs.realpathSync(candidate));
    } catch {
      roots.push(path.resolve(candidate));
    }
  };
  addRoot(os.tmpdir());
  if (env && typeof env === 'object' && env.CREW_TMP_DIR) {
    addRoot(env.CREW_TMP_DIR);
  }
  return roots;
}

function resolveRawArtifactPath(repoRoot, target, explicitOut, nowDate = new Date(), env = process.env) {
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
    const displayPath = insideRepo
      ? rel.split(path.sep).join('/')
      : resolvedOut;
    return { resolved: resolvedOut, display: displayPath, insideRepo };
  }

  const ts = formatTimestamp(nowDate);
  const benchDir = path.join(resolvedRoot, '.local', 'neckbeard-bench');
  const fileName = `${target}-${ts}.json`;
  const resolvedArtifact = path.join(benchDir, fileName);
  assertNoAncestorSymlinks(resolvedArtifact, 'benchmark artifact', resolvedRoot);
  const st = assertNotSymlinkIfExists(resolvedArtifact, 'benchmark artifact');
  if (st && !st.isFile()) {
    throw new Error(`Refusing non-regular file at benchmark artifact path: ${fileName}`);
  }
  return {
    resolved: resolvedArtifact,
    display: `.local/neckbeard-bench/${fileName}`,
    insideRepo: true,
  };
}

function readGitHeadCommit(repoRoot, env, spawnImpl = spawnSync) {
  try {
    const gitBin = findExecutableOnPath('git', env);
    if (!gitBin) return null;
    const res = spawnImpl(gitBin, ['rev-parse', '--verify', 'HEAD'], {
      cwd: repoRoot,
      env: scrubChildEnv(env),
      shell: false,
      encoding: 'utf8',
      timeout: 3000,
      maxBuffer: 64 * 1024,
      stdio: ['ignore', 'pipe', 'ignore'],
      windowsHide: true,
    });
    if (!res || res.error || res.status !== 0) return null;
    const sha = String(res.stdout || '').trim().toLowerCase();
    return COMMIT_SHA_RE.test(sha) ? sha : null;
  } catch {
    return null;
  }
}

function buildToolInvocation(opts, resolvedExportPath) {
  const { tool } = opts;
  if (tool === 'hyperfine') {
    const cmdStr = opts.cmdArgv.join(' ');
    return {
      argv: [
        '--shell=none',
        '--warmup', String(opts.warmup),
        '--runs', String(opts.runs),
        '--export-json', resolvedExportPath,
        '--',
        cmdStr,
      ],
      extraEnv: {},
      readsExportFile: true,
    };
  }

  if (tool === 'oha') {
    const argv = [
      '--output-format', 'json',
      '--no-tui',
      '-c', String(opts.connections),
    ];
    if (!opts.allowRemote || opts.enclave) {
      argv.push('--redirect', '0');
    }
    if (opts.requests !== null) {
      argv.push('-n', String(opts.requests));
    } else {
      argv.push('-z', `${opts.durationSec || DEFAULT_DURATION_SEC}s`);
    }
    argv.push('--', opts.validatedUrl.href);
    return {
      argv,
      extraEnv: {},
      readsExportFile: false,
    };
  }

  if (tool === 'k6') {
    const restrictLoopback = !opts.allowRemote || opts.enclave;
    const argv = [
      'run',
      '--no-usage-report',
      '--summary-trend-stats=avg,min,med,max,p(50),p(90),p(95),p(99)',
      '--summary-export', resolvedExportPath,
    ];
    const extraEnv = { K6_NO_USAGE_REPORT: 'true' };
    if (restrictLoopback) {
      argv.push('--max-redirects', '0');
      for (const cidr of K6_NON_LOOPBACK_CIDRS) {
        argv.push('--blacklist-ip', cidr);
      }
      extraEnv.K6_MAX_REDIRECTS = '0';
      extraEnv.K6_BLACKLIST_IPS = K6_NON_LOOPBACK_CIDRS.join(',');
    }
    if (opts.vus !== null) {
      argv.push('--vus', String(opts.vus));
    }
    if (opts.durationSec !== null) {
      argv.push('--duration', `${opts.durationSec}s`);
    }
    if (opts.validatedUrl) {
      argv.push('--env', `TARGET_URL=${opts.validatedUrl.href}`);
    }
    argv.push('--', opts.scriptInfo.resolved);
    return {
      argv,
      extraEnv,
      readsExportFile: true,
    };
  }

  throw new Error(`Unsupported benchmark tool: ${tool}`);
}

function formatHelp() {
  return [
    'Usage: node engine/perf-bench.js --tool <hyperfine|oha|k6> --target <slug> [options]',
    '',
    'Deterministic local performance benchmark engine (stdout capped at <= 8 KiB JSON).',
    'Writes full raw tool payloads to .local/neckbeard-bench/<target>-<ts>.json or --out.',
    '',
    'Required:',
    '  --tool <hyperfine|oha|k6>   Benchmark tool to execute',
    '  --target <slug>             Baseline target slug (^[a-z0-9][a-z0-9._-]{0,63}$)',
    '',
    'Tool inputs:',
    '  --cmd <argv-json>           JSON argv array for hyperfine (e.g. \'["node","--version"]\')',
    '  --url <loopback-url>        Target URL for oha (or k6 TARGET_URL); loopback only by default',
    '  --script <repo-rel-path>    Repo-relative script path for k6',
    '',
    'Baseline & gate options:',
    '  --record                    Save sanitized baseline metrics to .neckbeard.json',
    '  --compare                   Compare against saved .neckbeard.json baseline (exit 1 on regression)',
    `  --threshold-pct <num>       Regression threshold percent (default: ${DEFAULT_THRESHOLD_PCT})`,
    '  --out <path>                Explicit raw JSON artifact path (symlink-rejected)',
    '  --repo <path>               Repository root (default: cwd)',
    '',
    'Security & execution options:',
    '  --enclave                   Refuse all non-loopback / remote traffic (also CREW_ENCLAVE=1)',
    '  --allow-remote              Allow non-loopback --url (refused in --enclave mode)',
    '  --dry-run                   Validate boundaries and print execution plan without running tool',
    '  --warmup <int>              hyperfine warmup runs (default: 2, 0..50)',
    '  --runs <int>                hyperfine measured runs (default: 10, 1..200)',
    '  --requests, -n <int>        oha total requests (1..100000)',
    '  --duration, -z <sec>        oha/k6 duration in seconds (default: 5s for oha, 1..300s)',
    '  --connections, -c <int>     oha concurrent connections (default: 10, 1..500)',
    '  --vus <int>                 k6 virtual users (1..500)',
    `  --timeout-ms <int>          Subprocess timeout ms (default: ${DEFAULT_TIMEOUT_MS})`,
    '  --json                      Emit compact JSON output (default for benchmark runs)',
    '  -h, --help                  Show this help message',
    '',
    'Exit codes: 0 = pass/ok, 1 = validation/execution/regression error, 2 = tool missing on PATH',
  ].join('\n');
}

function unlinkIfRegular(filePath) {
  try {
    const st = fs.lstatSync(filePath);
    if (!st.isSymbolicLink() && st.isFile()) {
      fs.unlinkSync(filePath);
    }
  } catch {
    // ignore cleanup failures
  }
}

function runBenchmark(argv, deps = {}) {
  const env = deps.env || process.env;
  const cwd = deps.cwd || process.cwd();
  const findBin = deps.findExecutableOnPath || findExecutableOnPath;
  const spawnImpl = deps.spawnSync || spawnSync;
  const nowDate = deps.now ? new Date(deps.now) : new Date();

  const opts = parseCliArgs(argv);
  if (opts.help) {
    return { exitCode: 0, text: formatHelp() + '\n' };
  }

  const enclave = isEnclaveEnabled(opts, env);
  if (enclave && opts.allowRemote) {
    throw new Error('Refusing --allow-remote in enclave mode (--enclave or CREW_ENCLAVE=1)');
  }

  if (!opts.tool) {
    throw new Error('Missing required flag --tool <hyperfine|oha|k6>');
  }
  const target = validateTargetSlug(opts.target);

  // Validate repo root against symlinks.
  const repoRootInput = opts.repo || cwd;
  assertNonEmptyPath(repoRootInput, 'repo root');
  if (CONTROL_CHAR_RE.test(repoRootInput)) {
    throw new Error('Invalid repo root: contains control characters');
  }
  const resolvedRepoRoot = assertNoAncestorSymlinks(repoRootInput, 'repo root');
  const rootStat = assertNotSymlinkIfExists(resolvedRepoRoot, 'repo root');
  if (!rootStat || !rootStat.isDirectory()) {
    throw new Error(`Repo root does not exist or is not a directory: ${repoRootInput}`);
  }

  // Validate raw artifact path (checks .local/neckbeard-bench/ or --out for symlink escapes).
  const artifact = resolveRawArtifactPath(resolvedRepoRoot, target, opts.out, nowDate, env);

  // Validate tool-specific inputs BEFORE checking PATH so hostile inputs always fail closed.
  let cmdArgv = null;
  let validatedUrl = null;
  let scriptInfo = null;
  let defaultedInput = false;

  if (opts.tool === 'hyperfine') {
    if (opts.cmd !== null) {
      cmdArgv = validateCmdArgv(opts.cmd);
    } else if (opts.dryRun) {
      cmdArgv = ['node', '--version'];
      defaultedInput = true;
    } else {
      throw new Error('Missing required --cmd <argv-json> for hyperfine');
    }
  } else if (opts.tool === 'oha') {
    if (opts.url !== null) {
      validatedUrl = validateTargetUrl(opts.url, { allowRemote: opts.allowRemote, enclave });
    } else if (opts.dryRun) {
      validatedUrl = validateTargetUrl('http://127.0.0.1:8080/', { allowRemote: false, enclave });
      defaultedInput = true;
    } else {
      throw new Error('Missing required --url <loopback-url> for oha');
    }
  } else if (opts.tool === 'k6') {
    if (opts.url !== null) {
      validatedUrl = validateTargetUrl(opts.url, { allowRemote: opts.allowRemote, enclave });
    }
    if (opts.script !== null) {
      scriptInfo = validateScriptPath(opts.script, resolvedRepoRoot, { requireExists: !opts.dryRun });
    } else if (opts.dryRun) {
      scriptInfo = { resolved: path.join(resolvedRepoRoot, 'bench.k6.js'), relative: 'bench.k6.js' };
      defaultedInput = true;
    } else {
      throw new Error('Missing required --script <repo-rel-path> for k6');
    }
  }

  const binaryPath = findBin(opts.tool, env);

  if (opts.dryRun) {
    const previewInvocation = buildToolInvocation(
      {
        ...opts,
        enclave,
        cmdArgv,
        validatedUrl,
        scriptInfo: scriptInfo ? { ...scriptInfo, resolved: scriptInfo.relative } : null,
      },
      artifact.display
    );
    const payload = {
      status: 'dry-run',
      dryRun: true,
      tool: opts.tool,
      target,
      enclave,
      binaryFound: Boolean(binaryPath),
      ...(binaryPath ? {} : { hint: TOOL_MISSING_HINT }),
      ...(defaultedInput ? { defaultedInput: true } : {}),
      invocation: {
        tool: opts.tool,
        shell: false,
        argv: previewInvocation.argv,
      },
      rawArtifact: artifact.display,
      record: opts.record,
      compare: opts.compare,
      thresholdPct: opts.thresholdPct,
    };
    return { exitCode: 0, payload };
  }

  if (!binaryPath) {
    return {
      exitCode: 2,
      payload: {
        status: 'tool-missing',
        tool: opts.tool,
        hint: TOOL_MISSING_HINT,
      },
    };
  }

  // Ensure artifact parent directory exists without symlink escapes.
  const artifactDir = path.dirname(artifact.resolved);
  assertNoAncestorSymlinks(artifact.resolved, 'benchmark artifact', artifact.insideRepo ? resolvedRepoRoot : null);
  fs.mkdirSync(artifactDir, { recursive: true, mode: 0o700 });
  assertNoAncestorSymlinks(artifact.resolved, 'benchmark artifact', artifact.insideRepo ? resolvedRepoRoot : null);

  const exportTmpPath = `${artifact.resolved}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.export.tmp`;
  const invocation = buildToolInvocation(
    { ...opts, enclave, cmdArgv, validatedUrl, scriptInfo },
    exportTmpPath
  );
  const childEnv = { ...scrubChildEnv(env), ...invocation.extraEnv };

  let rawText = '';
  try {
    const res = spawnImpl(binaryPath, invocation.argv, {
      cwd: resolvedRepoRoot,
      env: childEnv,
      shell: false,
      timeout: opts.timeoutMs,
      maxBuffer: MAX_SUBPROCESS_BUFFER,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });

    if (!res) {
      throw new Error(`Failed to execute ${opts.tool}: empty spawn result`);
    }
    if (res.error) {
      const code = res.error.code ? ` (${res.error.code})` : '';
      throw new Error(`Failed to execute ${opts.tool}${code}: ${res.error.message}`);
    }
    if (res.status !== 0) {
      const stderrSnippet = truncateUtf8(String(res.stderr || '').trim(), 256);
      throw new Error(
        `${opts.tool} exited with code ${res.status}${stderrSnippet ? `: ${stderrSnippet}` : ''}`
      );
    }

    if (invocation.readsExportFile) {
      rawText = readRegularFileBounded(
        exportTmpPath,
        MAX_RAW_ARTIFACT_BYTES,
        `${opts.tool} export`,
        artifact.insideRepo ? resolvedRepoRoot : null
      );
    } else {
      rawText = String(res.stdout || '');
      if (Buffer.byteLength(rawText, 'utf8') > MAX_RAW_ARTIFACT_BYTES) {
        throw new Error(`${opts.tool} raw output exceeds max size of ${MAX_RAW_ARTIFACT_BYTES} bytes`);
      }
    }
  } finally {
    unlinkIfRegular(exportTmpPath);
  }

  let metrics;
  if (opts.tool === 'hyperfine') {
    metrics = parseHyperfineExport(rawText);
  } else if (opts.tool === 'oha') {
    metrics = parseOhaOutput(rawText);
  } else {
    metrics = parseK6Summary(rawText);
  }

  // Persist raw payload atomically without following symlinks.
  writeAtomicNoFollow(
    artifact.resolved,
    rawText.endsWith('\n') ? rawText : rawText + '\n',
    'benchmark raw output',
    0o600,
    artifact.insideRepo ? resolvedRepoRoot : null
  );

  let comparison = null;
  if (opts.compare || opts.record) {
    assertNotSymlinkIfExists(path.join(resolvedRepoRoot, '.neckbeard.json'), '.neckbeard.json');
  }
  if (opts.compare) {
    const cfg = readProjectConfig(resolvedRepoRoot, env);
    const baseline = cfg && isPlainObject(cfg.benchmarks) && isPlainObject(cfg.benchmarks[target])
      ? cfg.benchmarks[target]
      : null;
    if (!baseline) {
      return {
        exitCode: 1,
        payload: {
          status: 'baseline-missing',
          tool: opts.tool,
          target,
          metrics,
          rawArtifact: artifact.display,
          hint: `Record a baseline first with --record --target ${target}`,
        },
      };
    }
    comparison = compareAgainstBaseline(metrics, baseline, { thresholdPct: opts.thresholdPct });
    if (!comparison.passed) {
      return {
        exitCode: 1,
        payload: {
          status: 'regression',
          tool: opts.tool,
          target,
          metrics,
          comparison,
          rawArtifact: artifact.display,
          recorded: false,
        },
      };
    }
  }

  let recorded = false;
  if (opts.record) {
    const commit = readGitHeadCommit(resolvedRepoRoot, env, spawnImpl);
    const entry = {
      tool: opts.tool,
      ...metrics,
      recordedAt: nowDate.toISOString(),
      ...(commit ? { commit } : {}),
    };
    const sanitized = sanitizeBenchmarks({ [target]: entry });
    if (!sanitized[target]) {
      throw new Error('Failed to sanitize benchmark baseline for .neckbeard.json');
    }
    const saved = writeProjectConfig(
      resolvedRepoRoot,
      { benchmarks: { [target]: sanitized[target] } },
      env
    );
    const checkErr = checkNeckbeardJson(JSON.stringify(saved, null, 2));
    if (checkErr) {
      throw new Error(`Sanitized .neckbeard.json failed hygiene check: ${checkErr}`);
    }
    recorded = true;
  }

  return {
    exitCode: 0,
    payload: {
      status: 'ok',
      tool: opts.tool,
      target,
      metrics,
      ...(comparison ? { comparison } : {}),
      rawArtifact: artifact.display,
      recorded,
    },
  };
}

function main(argv = process.argv.slice(2)) {
  try {
    const result = runBenchmark(argv);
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
  MAX_RAW_ARTIFACT_BYTES,
  DEFAULT_THRESHOLD_PCT,
  SCRUBBED_ENV_KEYS,
  TOOL_MISSING_HINT,
  isEnclaveEnabled,
  scrubChildEnv,
  validateTargetSlug,
  validateTargetUrl,
  validateCmdArgv,
  validateScriptPath,
  parseCliArgs,
  parseHyperfineExport,
  parseOhaOutput,
  parseK6Summary,
  compareAgainstBaseline,
  capCompactJson,
  buildToolInvocation,
  formatHelp,
  runBenchmark,
};

if (require.main === module) {
  main();
}
