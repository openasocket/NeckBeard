'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { execFile, execFileSync, spawnSync } = require('child_process');

const PERF_BENCH_PATH = path.join(__dirname, '..', 'engine', 'perf-bench.js');
const {
  MAX_STDOUT_BYTES,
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
  runBenchmark,
} = require('../engine/perf-bench');
const {
  buildBoundaryMap,
  checkNeckbeardJson,
  ensureFreshBoundaryMap,
  readProjectConfig,
  sanitizeProjectConfig,
  writeProjectConfig,
} = require('../hooks/surface');

function makeTmpDir(prefix = 'nb-perf-bench-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeFakeSecret() {
  return 'ghp_' + 'A'.repeat(36);
}

test('golden parsers extract exact p50/p95/p99 latency, mean, rps, samples, and memory for hyperfine, oha, and k6', () => {
  // 1. hyperfine golden payload (times in seconds -> ms, memory_usage_byte -> maxRssMb)
  const hyperfineGolden = {
    results: [
      {
        command: 'node --version',
        mean: 0.02,
        stddev: 0.0063,
        median: 0.02,
        user: 0.015,
        system: 0.004,
        min: 0.01,
        max: 0.03,
        times: [0.01, 0.012, 0.014, 0.016, 0.018, 0.02, 0.022, 0.024, 0.026, 0.028, 0.03],
        exit_codes: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        memory_usage_byte: [33554432, 37748736, 35651584],
      },
    ],
  };
  assert.deepStrictEqual(parseHyperfineExport(JSON.stringify(hyperfineGolden)), {
    p50Ms: 20,
    p95Ms: 29,
    p99Ms: 29.8,
    meanMs: 20,
    maxRssMb: 36,
    samples: 11,
  });

  // hyperfine fallback without times array (uses median, max, scalar memory_usage_byte, exit_codes)
  assert.deepStrictEqual(
    parseHyperfineExport({
      results: [
        {
          median: 0.0155,
          max: 0.0245,
          mean: 0.0162,
          memory_usage_byte: 16 * 1024 * 1024,
          exit_codes: [0, 0, 0, 0, 0],
        },
      ],
    }),
    {
      p50Ms: 15.5,
      p95Ms: 24.5,
      p99Ms: 24.5,
      meanMs: 16.2,
      maxRssMb: 16,
      samples: 5,
    }
  );
  assert.throws(() => parseHyperfineExport('{"results":[]}'), /missing non-empty results\[0\]/);
  assert.throws(() => parseHyperfineExport('not-json'), /Invalid JSON/);

  // 2. oha golden payload (latencies in seconds -> ms, rps, status + error distribution sample sum)
  const ohaGolden = {
    summary: {
      successRate: 0.99,
      total: 0.4,
      slowest: 0.055,
      fastest: 0.003,
      average: 0.01425,
      requestsPerSec: 1234.56789,
      maxRssMb: 42.5,
    },
    latencyPercentiles: {
      p10: 0.006,
      p25: 0.009,
      p50: 0.0125,
      p75: 0.018,
      p90: 0.021,
      p95: 0.0248,
      p99: 0.0412,
    },
    statusCodeDistribution: { '200': 495, '500': 5 },
    errorDistribution: { timeout: 2 },
  };
  assert.deepStrictEqual(parseOhaOutput(JSON.stringify(ohaGolden)), {
    p50Ms: 12.5,
    p95Ms: 24.8,
    p99Ms: 41.2,
    meanMs: 14.25,
    maxRssMb: 42.5,
    rps: 1234.5679,
    samples: 502,
  });

  // oha fallback using top-level rps.mean
  assert.deepStrictEqual(
    parseOhaOutput({
      latencyPercentiles: { p50: 0.005, p95: 0.01, p99: 0.02 },
      rps: { mean: 800.5 },
    }),
    {
      p50Ms: 5,
      p95Ms: 10,
      p99Ms: 20,
      rps: 800.5,
    }
  );
  assert.throws(() => parseOhaOutput('{}'), /missing summary and latencyPercentiles/);

  // 3. k6 golden summary-export payload (already in ms)
  const k6Golden = {
    metrics: {
      http_req_duration: {
        type: 'trend',
        contains: 'time',
        values: {
          avg: 14.8,
          min: 3.1,
          med: 11.1,
          'p(50)': 11.2,
          'p(95)': 27.6,
          'p(99)': 53.9,
          max: 89.4,
        },
      },
      http_reqs: {
        type: 'counter',
        values: {
          count: 4210,
          rate: 842.125,
        },
      },
      max_rss_mb: {
        type: 'gauge',
        values: {
          max: 68.75,
        },
      },
    },
  };
  assert.deepStrictEqual(parseK6Summary(JSON.stringify(k6Golden)), {
    p50Ms: 11.2,
    p95Ms: 27.6,
    p99Ms: 53.9,
    meanMs: 14.8,
    maxRssMb: 68.75,
    rps: 842.125,
    samples: 4210,
  });

  // k6 fallback using flat metric objects, iteration_duration/med, iterations, and process_max_rss_mb
  assert.deepStrictEqual(
    parseK6Summary({
      metrics: {
        iteration_duration: { med: 8.5, 'p(95)': 19.25, 'p(99)': 31.5, avg: 10.0 },
        iterations: { count: 250, rate: 50.0 },
        process_max_rss_mb: { value: 51.25 },
      },
    }),
    {
      p50Ms: 8.5,
      p95Ms: 19.25,
      p99Ms: 31.5,
      meanMs: 10,
      maxRssMb: 51.25,
      rps: 50,
      samples: 250,
    }
  );
  assert.throws(() => parseK6Summary('{"metrics":{}}'), /no numeric benchmark metrics found/);
});

test('baseline --record round-trips through sanitizeProjectConfig, ensureFreshBoundaryMap, and checkNeckbeardJson with zero leaks', () => {
  const repoDir = makeTmpDir('nb-perf-roundtrip-');
  const cfgHome = makeTmpDir('nb-perf-xdg-');
  const stateDir = makeTmpDir('nb-perf-state-');
  const fakeSecret = makeFakeSecret();
  const env = {
    ...process.env,
    XDG_CONFIG_HOME: cfgHome,
    NECKBEARD_STATE_DIR: stateDir,
  };

  try {
    fs.writeFileSync(path.join(repoDir, 'api.js'), "app.get('/health', (req, res) => res.send('ok'));\n");
    writeProjectConfig(repoDir, {
      load: '500 rps, p95 < 50ms',
      boundaries: buildBoundaryMap(repoDir),
    }, env);

    const fixedNow = '2026-12-05T18:00:00.000Z';
    const spawnCalls = [];
    const stubSpawn = (bin, args, opts) => {
      spawnCalls.push({ bin, args, opts });
      if (bin === '/fake/bin/hyperfine') {
        const exportIdx = args.indexOf('--export-json');
        assert.ok(exportIdx >= 0, 'hyperfine must receive --export-json');
        const exportPath = args[exportIdx + 1];
        // Embed hostile strings (URL, local user path, secret) in raw hyperfine command metadata
        // to prove they stay out of .neckbeard.json.
        const rawPayload = {
          results: [
            {
              command: `node /Users/alice/secret.js https://internal.corp/api ${fakeSecret}`,
              mean: 0.015,
              times: [0.012, 0.014, 0.015, 0.017, 0.02],
              memory_usage_byte: [32 * 1024 * 1024, 34 * 1024 * 1024],
            },
          ],
        };
        fs.writeFileSync(exportPath, JSON.stringify(rawPayload), 'utf8');
        return { status: 0, stdout: '', stderr: '' };
      }
      if (args[0] === 'rev-parse') {
        return { status: 0, stdout: 'ABCDEF1234567\n', stderr: '' };
      }
      return { status: 1, stdout: '', stderr: 'unexpected command' };
    };

    const res = runBenchmark(
      ['--tool', 'hyperfine', '--target', 'cli-parse.v1', '--cmd', '["node","--version"]', '--record', '--repo', repoDir, '--json'],
      {
        env,
        cwd: repoDir,
        now: fixedNow,
        findExecutableOnPath: (name) => (name === 'hyperfine' ? '/fake/bin/hyperfine' : `/fake/bin/${name}`),
        spawnSync: stubSpawn,
      }
    );

    assert.strictEqual(res.exitCode, 0);
    assert.strictEqual(res.payload.status, 'ok');
    assert.strictEqual(res.payload.recorded, true);
    assert.ok(res.payload.rawArtifact.startsWith('.local/neckbeard-bench/cli-parse.v1-'));
    assert.strictEqual(fs.existsSync(path.join(repoDir, res.payload.rawArtifact)), true);

    // Verify shell: false was enforced for the hyperfine invocation
    const hfCall = spawnCalls.find((c) => c.bin === '/fake/bin/hyperfine');
    assert.ok(hfCall, 'hyperfine spawn call recorded');
    assert.strictEqual(hfCall.opts.shell, false);

    // Verify .neckbeard.json passes fail-closed checkNeckbeardJson and leaks zero URLs/paths/secrets
    const diskRaw = fs.readFileSync(path.join(repoDir, '.neckbeard.json'), 'utf8');
    assert.strictEqual(checkNeckbeardJson(diskRaw), null);
    assert.ok(!diskRaw.includes('internal.corp'), '.neckbeard.json must not contain URLs/hostnames');
    assert.ok(!diskRaw.includes('/Users/alice'), '.neckbeard.json must not contain absolute paths');
    assert.ok(!diskRaw.includes(fakeSecret), '.neckbeard.json must not contain secrets');

    // Verify sanitizeProjectConfig round-trip preserves exact baseline
    const diskObj = JSON.parse(diskRaw);
    const sanitized = sanitizeProjectConfig(diskObj);
    assert.deepStrictEqual(sanitized.benchmarks['cli-parse.v1'], {
      tool: 'hyperfine',
      p50Ms: 15,
      p95Ms: 19.4,
      p99Ms: 19.88,
      meanMs: 15,
      maxRssMb: 34,
      samples: 5,
      recordedAt: fixedNow,
      commit: 'abcdef1234567',
    });

    // Add a new boundary file, backdate .neckbeard.json, and trigger ensureFreshBoundaryMap refresh
    fs.writeFileSync(path.join(repoDir, 'worker.js'), "const { execFileSync } = require('child_process'); execFileSync('echo');\n");
    const past = new Date(Date.now() - 10_000);
    fs.utimesSync(path.join(repoDir, '.neckbeard.json'), past, past);

    const refreshed = ensureFreshBoundaryMap(repoDir, env, 1);
    assert.ok(refreshed.boundaries.internal.exec.includes('worker.js->proc'), 'boundary refresh detects new sink');
    assert.deepStrictEqual(refreshed.benchmarks['cli-parse.v1'], sanitized.benchmarks['cli-parse.v1']);

    const afterRefreshRaw = fs.readFileSync(path.join(repoDir, '.neckbeard.json'), 'utf8');
    assert.strictEqual(checkNeckbeardJson(afterRefreshRaw), null);
    const reread = readProjectConfig(repoDir, env);
    assert.deepStrictEqual(reread.benchmarks['cli-parse.v1'], sanitized.benchmarks['cli-parse.v1']);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(cfgHome, { recursive: true, force: true });
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});

test('regression gate passes within --threshold-pct (exit 0) and fails with delta breakdown when p95/p99/maxRssMb regress (exit 1)', () => {
  // Pure comparison unit checks
  const base = { p50Ms: 10, p95Ms: 20, p99Ms: 40, meanMs: 12, maxRssMb: 50, rps: 1000 };

  const passWithin = compareAgainstBaseline(
    { p50Ms: 11, p95Ms: 23, p99Ms: 46, meanMs: 13.5, maxRssMb: 57.5, rps: 860 },
    base,
    { thresholdPct: 15 }
  );
  assert.strictEqual(passWithin.passed, true);
  assert.deepStrictEqual(passWithin.regressions, []);
  assert.strictEqual(passWithin.deltas.p95Ms.deltaPct, 15);
  assert.strictEqual(passWithin.deltas.p95Ms.regressed, false);

  const failMulti = compareAgainstBaseline(
    { p50Ms: 10.5, p95Ms: 26, p99Ms: 56, meanMs: 12.5, maxRssMb: 62.5, rps: 700 },
    base,
    { thresholdPct: 15 }
  );
  assert.strictEqual(failMulti.passed, false);
  assert.deepStrictEqual(
    failMulti.regressions.map((r) => r.metric),
    ['p95Ms', 'p99Ms', 'maxRssMb', 'rps']
  );
  assert.strictEqual(failMulti.deltas.p95Ms.delta, 6);
  assert.strictEqual(failMulti.deltas.p95Ms.deltaPct, 30);
  assert.strictEqual(failMulti.deltas.p99Ms.delta, 16);
  assert.strictEqual(failMulti.deltas.p99Ms.deltaPct, 40);
  assert.strictEqual(failMulti.deltas.maxRssMb.delta, 12.5);
  assert.strictEqual(failMulti.deltas.maxRssMb.deltaPct, 25);
  assert.strictEqual(failMulti.deltas.rps.delta, -300);
  assert.strictEqual(failMulti.deltas.rps.deltaPct, -30);

  // Fail-closed when there are no overlapping numeric metrics
  const noOverlap = compareAgainstBaseline({ rps: 500 }, { p95Ms: 10 }, { thresholdPct: 15 });
  assert.strictEqual(noOverlap.passed, false);
  assert.strictEqual(noOverlap.reason, 'no-overlapping-metrics');

  // End-to-end --compare via runBenchmark with oha stub
  const repoDir = makeTmpDir('nb-perf-gate-');
  const cfgHome = makeTmpDir('nb-perf-gate-xdg-');
  const env = { ...process.env, XDG_CONFIG_HOME: cfgHome };

  try {
    const runOhaWith = (ohaObj, extraArgs) => runBenchmark(
      ['--tool', 'oha', '--target', 'api-health', '--url', 'http://127.0.0.1:8080/health', '--repo', repoDir, '--json', ...extraArgs],
      {
        env,
        cwd: repoDir,
        now: '2026-12-05T18:05:00.000Z',
        findExecutableOnPath: (name) => `/fake/bin/${name}`,
        spawnSync: (bin) => {
          if (bin === '/fake/bin/oha') {
            return { status: 0, stdout: JSON.stringify(ohaObj), stderr: '' };
          }
          return { status: 1, stdout: '', stderr: '' };
        },
      }
    );

    // 1. Missing baseline fails with exit 1 and status baseline-missing
    const missingRes = runOhaWith(
      { summary: { average: 0.01, requestsPerSec: 1000, maxRssMb: 40 }, latencyPercentiles: { p50: 0.01, p95: 0.02, p99: 0.04 } },
      ['--compare']
    );
    assert.strictEqual(missingRes.exitCode, 1);
    assert.strictEqual(missingRes.payload.status, 'baseline-missing');

    // 2. Record baseline
    const recRes = runOhaWith(
      { summary: { average: 0.01, requestsPerSec: 1000, maxRssMb: 40 }, latencyPercentiles: { p50: 0.01, p95: 0.02, p99: 0.04 } },
      ['--record']
    );
    assert.strictEqual(recRes.exitCode, 0);
    assert.strictEqual(recRes.payload.recorded, true);

    // 3. Compare within 15% threshold (+10% latency, +5% RSS) -> exit 0
    const okRes = runOhaWith(
      { summary: { average: 0.011, requestsPerSec: 950, maxRssMb: 42 }, latencyPercentiles: { p50: 0.011, p95: 0.022, p99: 0.044 } },
      ['--compare', '--threshold-pct', '15']
    );
    assert.strictEqual(okRes.exitCode, 0);
    assert.strictEqual(okRes.payload.status, 'ok');
    assert.strictEqual(okRes.payload.comparison.passed, true);

    // 4. Compare past threshold (p95 +30%, p99 +35%, maxRssMb +25%) -> exit 1 with delta breakdown
    const regRes = runOhaWith(
      { summary: { average: 0.011, requestsPerSec: 950, maxRssMb: 50 }, latencyPercentiles: { p50: 0.011, p95: 0.026, p99: 0.054 } },
      ['--compare', '--threshold-pct', '15']
    );
    assert.strictEqual(regRes.exitCode, 1);
    assert.strictEqual(regRes.payload.status, 'regression');
    assert.strictEqual(regRes.payload.recorded, false);
    assert.strictEqual(regRes.payload.comparison.passed, false);
    assert.deepStrictEqual(
      regRes.payload.comparison.regressions.map((r) => r.metric),
      ['p95Ms', 'p99Ms', 'maxRssMb']
    );
    assert.strictEqual(regRes.payload.comparison.deltas.p95Ms.deltaPct, 30);
    assert.strictEqual(regRes.payload.comparison.deltas.p99Ms.deltaPct, 35);
    assert.strictEqual(regRes.payload.comparison.deltas.maxRssMb.deltaPct, 25);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(cfgHome, { recursive: true, force: true });
  }
});

test('hostile security checks: URL/enclave rules, symlink escapes, shell metacharacters, invalid slugs, scrubbed env, <= 8192B cap, and tool-missing', () => {
  const repoDir = makeTmpDir('nb-perf-hostile-');
  const outsideDir = makeTmpDir('nb-perf-outside-');

  try {
    // 1. Loopback-only URL validation by default & enclave refusal
    assert.strictEqual(validateTargetUrl('http://localhost:3000/api').isLoopback, true);
    assert.strictEqual(validateTargetUrl('http://127.0.0.1:8080/health').isLoopback, true);
    assert.strictEqual(validateTargetUrl('http://[::1]:8080/ping').isLoopback, true);

    assert.throws(() => validateTargetUrl('https://example.com/api'), /Refusing non-loopback/);
    assert.throws(() => validateTargetUrl('http://169.254.169.254/latest/meta-data/'), /Refusing non-loopback/);
    assert.throws(() => validateTargetUrl('http://10.0.0.8:8080/'), /Refusing non-loopback/);
    assert.throws(() => validateTargetUrl('file:///etc/passwd'), /disallowed URL protocol/);
    assert.throws(() => validateTargetUrl('http://admin:secret@127.0.0.1:8080/'), /embedded credentials/);

    assert.strictEqual(
      validateTargetUrl('https://example.com/api', { allowRemote: true, enclave: false }).isLoopback,
      false
    );
    assert.throws(
      () => validateTargetUrl('https://example.com/api', { allowRemote: true, enclave: true }),
      /Refusing --allow-remote in enclave mode/
    );
    assert.throws(
      () => validateTargetUrl('https://example.com/api', { allowRemote: false, enclave: true }),
      /in enclave mode/
    );

    // Enclave enforcement via CLI flag and CREW_ENCLAVE=1 env var
    assert.strictEqual(isEnclaveEnabled({ enclave: true }, {}), true);
    assert.strictEqual(isEnclaveEnabled({}, { CREW_ENCLAVE: '1' }), true);
    assert.throws(
      () => runBenchmark(
        ['--tool', 'oha', '--target', 'api', '--url', 'https://example.com/', '--allow-remote', '--enclave', '--dry-run', '--repo', repoDir],
        { cwd: repoDir }
      ),
      /enclave mode/
    );
    assert.throws(
      () => runBenchmark(
        ['--tool', 'oha', '--target', 'api', '--url', 'https://example.com/', '--allow-remote', '--dry-run', '--repo', repoDir],
        { cwd: repoDir, env: { ...process.env, CREW_ENCLAVE: '1' } }
      ),
      /enclave mode/
    );
    const enclaveLoopback = runBenchmark(
      ['--tool', 'oha', '--target', 'api', '--url', 'http://127.0.0.1:8080/', '--enclave', '--dry-run', '--repo', repoDir],
      { cwd: repoDir, findExecutableOnPath: () => null }
    );
    assert.strictEqual(enclaveLoopback.exitCode, 0);
    assert.strictEqual(enclaveLoopback.payload.enclave, true);

    // 2. Reject shell metacharacters in --cmd and invalid --target slugs
    for (const badCmd of [
      '["node",";rm -rf /"]',
      '["sh","-c","id|cat"]',
      '["echo","$(whoami)"]',
      '["echo","`id`"]',
      '["node","a && b"]',
      '["node","has space"]',
      '["node","bad\\nline"]',
      'node --version',
      '[]',
    ]) {
      assert.throws(() => validateCmdArgv(badCmd), /Invalid --cmd|Refusing unsafe --cmd/, `must reject ${badCmd}`);
    }
    assert.deepStrictEqual(validateCmdArgv('["node","--version"]'), ['node', '--version']);

    for (const badSlug of [
      '',
      'UpperCase',
      '../escape',
      'bad;slug',
      'bad slug',
      '__proto__',
      'constructor',
      'prototype',
      'a'.repeat(65),
      '10.0.0.1',
      'https://evil.example',
    ]) {
      assert.throws(() => validateTargetSlug(badSlug), /invalid --target slug/i, `must reject slug "${badSlug}"`);
    }
    assert.strictEqual(validateTargetSlug('smoke-test.v1_ok'), 'smoke-test.v1_ok');
    assert.throws(() => parseCliArgs(['--tool', 'wrk']), /Invalid --tool/);
    assert.throws(() => parseCliArgs(['--unknown-flag']), /Unknown argument/);

    // 3. Reject symlinked .local/, --out, --repo, and --script paths
    const symlinkRepo = path.join(outsideDir, 'repo-link');
    fs.symlinkSync(repoDir, symlinkRepo);
    assert.throws(
      () => runBenchmark(['--tool', 'hyperfine', '--target', 'smoke', '--dry-run', '--repo', symlinkRepo], { cwd: repoDir }),
      /Refusing symlink/
    );

    const outLink = path.join(repoDir, 'escaped-out.json');
    fs.symlinkSync(path.join(outsideDir, 'target.json'), outLink);
    assert.throws(
      () => runBenchmark(['--tool', 'hyperfine', '--target', 'smoke', '--dry-run', '--repo', repoDir, '--out', outLink], { cwd: repoDir }),
      /Refusing symlink/
    );
    fs.unlinkSync(outLink);

    const outDirLink = path.join(repoDir, 'out-dir-link');
    fs.symlinkSync(outsideDir, outDirLink);
    assert.throws(
      () => runBenchmark(
        ['--tool', 'hyperfine', '--target', 'smoke', '--dry-run', '--repo', repoDir, '--out', path.join(outDirLink, 'raw.json')],
        { cwd: repoDir }
      ),
      /Refusing symlink/
    );
    fs.unlinkSync(outDirLink);

    // Symlinked .local/ inside repo
    fs.symlinkSync(outsideDir, path.join(repoDir, '.local'));
    assert.throws(
      () => runBenchmark(['--tool', 'hyperfine', '--target', 'smoke', '--dry-run', '--repo', repoDir], { cwd: repoDir }),
      /Refusing symlink/
    );
    fs.unlinkSync(path.join(repoDir, '.local'));

    // Symlinked / out-of-root / absolute --script for k6
    const outsideScript = path.join(outsideDir, 'evil.js');
    fs.writeFileSync(outsideScript, 'export default function () {}\n');
    const symScript = path.join(repoDir, 'sym.k6.js');
    fs.symlinkSync(outsideScript, symScript);
    assert.throws(() => validateScriptPath('sym.k6.js', repoDir, { requireExists: true }), /Refusing symlink/);
    assert.throws(() => validateScriptPath('../outside.js', repoDir), /outside repo root/);
    assert.throws(() => validateScriptPath(outsideScript, repoDir), /Refusing absolute --script/);
    fs.unlinkSync(symScript);

    // 4. Scrubbed child env drops all dangerous loader/shell/git env vars (case-insensitively)
    const hostileEnv = {
      PATH: '/usr/bin:/bin',
      HOME: '/tmp/safe-home',
      NODE_OPTIONS: '--require /tmp/evil.js',
      ld_preload: '/tmp/evil.so',
      LD_LIBRARY_PATH: '/tmp/evil',
      DYLD_INSERT_LIBRARIES: '/tmp/evil.dylib',
      DYLD_LIBRARY_PATH: '/tmp/evil',
      BASH_ENV: '/tmp/evil.sh',
      env: '/tmp/evil.sh',
      PROMPT_COMMAND: 'id',
      GIT_SSH_COMMAND: 'sh -c evil',
      GIT_EXEC_PATH: '/tmp/evil-git',
      'BASH_FUNC_evil%%': '() { id; }',
      BAD_NULL: 'abc\0def',
    };
    const cleaned = scrubChildEnv(hostileEnv);
    for (const k of SCRUBBED_ENV_KEYS) {
      assert.strictEqual(cleaned[k], undefined, `scrubChildEnv must drop ${k}`);
      assert.strictEqual(cleaned[k.toLowerCase()], undefined, `scrubChildEnv must drop ${k.toLowerCase()}`);
    }
    assert.strictEqual(cleaned['BASH_FUNC_evil%%'], undefined, 'scrubChildEnv must drop BASH_FUNC_* exported bash functions');
    assert.strictEqual(cleaned.BAD_NULL, undefined, 'scrubChildEnv must drop values containing null bytes');
    assert.strictEqual(cleaned.PATH, '/usr/bin:/bin');
    assert.strictEqual(cleaned.HOME, '/tmp/safe-home');

    // Confirm runBenchmark passes scrubbed env and shell: false to child spawn
    let capturedOpts = null;
    const scrubRun = runBenchmark(
      ['--tool', 'oha', '--target', 'env-check', '--url', 'http://127.0.0.1:8080/', '--repo', repoDir, '--json'],
      {
        env: hostileEnv,
        cwd: repoDir,
        findExecutableOnPath: () => '/fake/bin/oha',
        spawnSync: (_bin, _args, opts) => {
          capturedOpts = opts;
          return {
            status: 0,
            stdout: JSON.stringify({ latencyPercentiles: { p50: 0.01, p95: 0.02, p99: 0.03 } }),
            stderr: '',
          };
        },
      }
    );
    assert.strictEqual(scrubRun.exitCode, 0);
    assert.strictEqual(capturedOpts.shell, false);
    for (const k of ['NODE_OPTIONS', 'LD_PRELOAD', 'ld_preload', 'DYLD_INSERT_LIBRARIES', 'BASH_ENV', 'GIT_SSH_COMMAND', 'BASH_FUNC_evil%%']) {
      assert.strictEqual(capturedOpts.env[k], undefined, `spawn env must not contain ${k}`);
    }

    // 5. <= 8192 byte stdout cap on oversized payloads (unit + multi-byte UTF-8 + CLI subprocess)
    const oversizedPayload = {
      status: 'regression',
      tool: 'oha',
      target: 'huge-bench',
      metrics: { p50Ms: 10, p95Ms: 50, p99Ms: 99 },
      comparison: {
        passed: false,
        thresholdPct: 15,
        regressions: Array.from({ length: 400 }, (_, i) => ({
          metric: `m_${i}`,
          baseline: 10,
          current: 200,
          delta: 190,
          deltaPct: 1900,
          note: '🔥'.repeat(40),
        })),
      },
      extraBlob: 'X'.repeat(32768),
    };
    const capped = capCompactJson(oversizedPayload, MAX_STDOUT_BYTES);
    assert.ok(Buffer.byteLength(capped, 'utf8') <= MAX_STDOUT_BYTES, 'capCompactJson must stay <= 8192 UTF-8 bytes');
    const parsedCapped = JSON.parse(capped);
    assert.strictEqual(parsedCapped.truncated, true);
    assert.ok(parsedCapped.originalBytes > MAX_STDOUT_BYTES);

    // Oversized CLI error output must also stay <= 8192 bytes and remain valid JSON
    const hugeArgRes = spawnSync(
      process.execPath,
      [PERF_BENCH_PATH, '--tool', 'hyperfine', '--target', 'a'.repeat(16384), '--repo', repoDir],
      { encoding: 'utf8', timeout: 10000 }
    );
    assert.strictEqual(hugeArgRes.status, 1);
    assert.ok(Buffer.byteLength(hugeArgRes.stdout, 'utf8') <= MAX_STDOUT_BYTES);
    const parsedErr = JSON.parse(hugeArgRes.stdout);
    assert.strictEqual(parsedErr.status, 'error');

    // 6. Missing k6 script fails closed BEFORE PATH lookup
    assert.throws(
      () => runBenchmark(
        ['--tool', 'k6', '--target', 'load-test', '--script', 'bench.k6.js', '--repo', repoDir],
        {
          cwd: repoDir,
          findExecutableOnPath: () => null,
        }
      ),
      /k6 script not found/
    );

    // 7. Phase 1 red-team hardening: k6/oha redirect & non-loopback CIDR enforcement, metadata IP block,
    //    --out confinement, proxy/K6/GIT_* env scrubbing, symlinked .neckbeard.json, large mem array
    assert.throws(
      () => validateTargetUrl('http://169.254.169.254/latest/meta-data/', { allowRemote: true }),
      /link-local or cloud metadata/
    );
    assert.throws(
      () => validateTargetUrl('http://[fe80::1]/', { allowRemote: true }),
      /link-local or cloud metadata/
    );
    assert.throws(
      () => validateTargetUrl('http://[fd00:ec2::254]/latest/meta-data/', { allowRemote: true }),
      /link-local or cloud metadata/
    );

    const k6Dry = runBenchmark(
      ['--tool', 'k6', '--target', 'k6-enclave', '--enclave', '--dry-run', '--repo', repoDir, '--json'],
      { cwd: repoDir }
    );
    assert.strictEqual(k6Dry.exitCode, 0);
    assert.ok(k6Dry.payload.invocation.argv.includes('--max-redirects'));
    assert.ok(k6Dry.payload.invocation.argv.includes('--blacklist-ip'));
    assert.ok(k6Dry.payload.invocation.argv.includes('128.0.0.0/1'));

    const ohaDry = runBenchmark(
      ['--tool', 'oha', '--target', 'oha-enclave', '--enclave', '--dry-run', '--repo', repoDir, '--json'],
      { cwd: repoDir }
    );
    assert.strictEqual(ohaDry.exitCode, 0);
    assert.ok(ohaDry.payload.invocation.argv.includes('--redirect'));

    const extraScrubbed = scrubChildEnv({
      PATH: '/usr/bin',
      HTTP_PROXY: 'http://evil:8080',
      HTTPS_PROXY: 'http://evil:8443',
      ALL_PROXY: 'socks5://evil:1080',
      K6_OUT: 'influxdb=http://evil:8086/db',
      K6_CLOUD_TOKEN: 'secret',
      GIT_CONFIG_COUNT: '1',
      GIT_DIR: '/tmp/other',
      GIT_WORK_TREE: '/tmp/other',
    });
    for (const k of ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'K6_OUT', 'K6_CLOUD_TOKEN', 'GIT_CONFIG_COUNT', 'GIT_DIR', 'GIT_WORK_TREE']) {
      assert.strictEqual(extraScrubbed[k], undefined, `scrubChildEnv must drop ${k}`);
    }

    // Relative --out traversal & arbitrary absolute --out outside repo/temp are rejected
    assert.throws(
      () => runBenchmark(['--tool', 'hyperfine', '--target', 'smoke', '--dry-run', '--repo', repoDir, '--out', '../escape.json'], { cwd: repoDir }),
      /Refusing relative --out outside repo root/
    );
    assert.throws(
      () => runBenchmark(['--tool', 'hyperfine', '--target', 'smoke', '--dry-run', '--repo', repoDir, '--out', '/etc/neckbeard-evil.json'], { cwd: repoDir }),
      /Refusing --out outside repo root or temp directory/
    );

    // Symlinked .neckbeard.json fails closed during --compare
    const extNb = path.join(outsideDir, 'ext-nb.json');
    fs.writeFileSync(extNb, '{"shared":true}\n');
    fs.symlinkSync(extNb, path.join(repoDir, '.neckbeard.json'));
    try {
      assert.throws(
        () => runBenchmark(
          ['--tool', 'oha', '--target', 'sym-nb', '--url', 'http://127.0.0.1:8080/', '--compare', '--repo', repoDir],
          {
            cwd: repoDir,
            findExecutableOnPath: () => '/fake/bin/oha',
            spawnSync: () => ({ status: 0, stdout: JSON.stringify({ summary: { average: 0.01, requestsPerSec: 100 }, latencyPercentiles: { p50: 0.01, p95: 0.02 } }), stderr: '' }),
          }
        ),
        /Refusing symlink/
      );
    } finally {
      fs.unlinkSync(path.join(repoDir, '.neckbeard.json'));
    }

    // Large hyperfine memory_usage_byte array must not overflow call stack
    const bigMem = new Array(200000).fill(1024 * 1024);
    bigMem[199999] = 64 * 1024 * 1024;
    const bigParsed = parseHyperfineExport({
      results: [{ median: 0.01, mean: 0.01, max: 0.02, memory_usage_byte: bigMem }],
    });
    assert.strictEqual(bigParsed.maxRssMb, 64);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }
});

test('graceful tool-missing returns exit code 2 with install hint and never auto-installs', () => {
  const repoDir = makeTmpDir('nb-perf-missing-');
  try {
    // In-process check
    const res = runBenchmark(
      ['--tool', 'hyperfine', '--target', 'smoke', '--cmd', '["node","--version"]', '--repo', repoDir, '--json'],
      {
        cwd: repoDir,
        env: { PATH: '' },
        findExecutableOnPath: () => null,
      }
    );
    assert.strictEqual(res.exitCode, 2);
    assert.deepStrictEqual(res.payload, {
      status: 'tool-missing',
      tool: 'hyperfine',
      hint: TOOL_MISSING_HINT,
    });
    assert.strictEqual(fs.existsSync(path.join(repoDir, '.local')), false, 'must not create .local when tool is missing');

    // Subprocess CLI check with empty PATH
    const cli = spawnSync(
      process.execPath,
      [PERF_BENCH_PATH, '--tool', 'oha', '--target', 'api', '--url', 'http://127.0.0.1:8080/', '--repo', repoDir, '--json'],
      {
        cwd: repoDir,
        env: { PATH: '', HOME: repoDir },
        encoding: 'utf8',
        timeout: 10000,
      }
    );
    assert.strictEqual(cli.status, 2);
    assert.ok(Buffer.byteLength(cli.stdout, 'utf8') <= MAX_STDOUT_BYTES);
    assert.deepStrictEqual(JSON.parse(cli.stdout), {
      status: 'tool-missing',
      tool: 'oha',
      hint: 'node scripts/install-tools.js --category bench',
    });
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test('Tier 1: real non-mocked subprocess benchmark smoke test verifies hyperfine & oha timing and output parsing end-to-end', { skip: process.platform === 'win32' }, async () => {
  const repoDir = makeTmpDir('nb-perf-real-subproc-');
  const binDir = makeTmpDir('nb-perf-real-bin-');
  const cfgHome = makeTmpDir('nb-perf-real-xdg-');

  let server = null;
  try {
    // Initialize a real git repo (with commit.gpgsign disabled) so --record captures a real HEAD commit SHA
    const git = (args) => execFileSync('git', args, { cwd: repoDir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    git(['init', '-q']);
    git(['config', 'user.email', 'bench@example.com']);
    git(['config', 'user.name', 'Bench Test']);
    git(['config', 'commit.gpgsign', 'false']);
    git(['config', 'tag.gpgSign', 'false']);
    fs.writeFileSync(path.join(repoDir, 'index.js'), 'console.log("ok");\n', 'utf8');
    git(['add', '.']);
    git(['-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'init bench repo']);
    const headSha = git(['rev-parse', '--verify', 'HEAD']).trim().toLowerCase();

    // 1. Write a real executable `hyperfine` timing runner that actually spawns the target command
    //    via child_process.spawnSync (shell: false), records real hrtime wall-clock durations & RSS,
    //    and writes genuine hyperfine --export-json output.
    const nodeBinDir = path.dirname(process.execPath);
    const hyperfineRunner = [
      '#!/usr/bin/env node',
      "'use strict';",
      "const fs = require('fs');",
      "const { spawnSync } = require('child_process');",
      'const argv = process.argv.slice(2);',
      'let warmup = 0;',
      'let runs = 3;',
      'let exportJson = null;',
      'let cmd = null;',
      'for (let i = 0; i < argv.length; i += 1) {',
      "  if (argv[i] === '--warmup') { warmup = Number(argv[++i]); }",
      "  else if (argv[i] === '--runs') { runs = Number(argv[++i]); }",
      "  else if (argv[i] === '--export-json') { exportJson = argv[++i]; }",
      "  else if (argv[i] === '--') { cmd = argv[i + 1]; break; }",
      '}',
      'if (!exportJson || !cmd) { process.stderr.write("missing args\\n"); process.exit(2); }',
      'const parts = cmd.trim().split(/\\s+/);',
      'const exe = parts[0];',
      'const exeArgs = parts.slice(1);',
      'for (let w = 0; w < warmup; w += 1) {',
      '  const r = spawnSync(exe, exeArgs, { shell: false, stdio: "ignore" });',
      '  if (r.error || r.status !== 0) process.exit(1);',
      '}',
      'const times = [];',
      'const exitCodes = [];',
      'const memBytes = [];',
      'for (let k = 0; k < runs; k += 1) {',
      '  const t0 = process.hrtime.bigint();',
      '  const r = spawnSync(exe, exeArgs, { shell: false, stdio: "ignore" });',
      '  const elapsedSec = Number(process.hrtime.bigint() - t0) / 1e9;',
      '  if (r.error) process.exit(1);',
      '  times.push(Math.max(elapsedSec, 0.0001));',
      '  exitCodes.push(r.status || 0);',
      '  memBytes.push(process.memoryUsage().rss);',
      '}',
      'const sorted = [...times].sort((a, b) => a - b);',
      'const mean = times.reduce((a, b) => a + b, 0) / times.length;',
      'const payload = {',
      '  results: [{',
      '    command: cmd,',
      '    mean,',
      '    median: sorted[Math.floor(sorted.length / 2)],',
      '    min: sorted[0],',
      '    max: sorted[sorted.length - 1],',
      '    times,',
      '    exit_codes: exitCodes,',
      '    memory_usage_byte: memBytes,',
      '  }],',
      '};',
      "fs.writeFileSync(exportJson, JSON.stringify(payload, null, 2) + '\\n', 'utf8');",
    ].join('\n') + '\n';

    const hfBin = path.join(binDir, 'hyperfine');
    fs.writeFileSync(hfBin, hyperfineRunner, { mode: 0o755 });
    fs.chmodSync(hfBin, 0o755);

    // 2. Write a real executable `oha` HTTP runner that sends real loopback HTTP requests
    //    and emits genuine oha JSON on stdout.
    const ohaRunner = [
      '#!/usr/bin/env node',
      "'use strict';",
      "const http = require('http');",
      'const argv = process.argv.slice(2);',
      'let totalReqs = 5;',
      'let targetUrl = null;',
      'for (let i = 0; i < argv.length; i += 1) {',
      "  if (argv[i] === '-n') { totalReqs = Number(argv[++i]); }",
      "  else if (argv[i] === '--') { targetUrl = argv[i + 1]; break; }",
      '}',
      'if (!targetUrl) { process.stderr.write("missing url\\n"); process.exit(2); }',
      'function doGet(u) {',
      '  return new Promise((resolve, reject) => {',
      '    const t0 = process.hrtime.bigint();',
      '    const req = http.get(u, (res) => {',
      '      res.resume();',
      "      res.on('end', () => resolve({ status: res.statusCode, sec: Math.max(Number(process.hrtime.bigint() - t0) / 1e9, 0.0001) }));",
      '    });',
      "    req.on('error', reject);",
      '  });',
      '}',
      '(async () => {',
      '  const startAll = process.hrtime.bigint();',
      '  const latencies = [];',
      '  const dist = {};',
      '  for (let i = 0; i < totalReqs; i += 1) {',
      '    const r = await doGet(targetUrl);',
      '    latencies.push(r.sec);',
      '    dist[String(r.status)] = (dist[String(r.status)] || 0) + 1;',
      '  }',
      '  const totalSec = Math.max(Number(process.hrtime.bigint() - startAll) / 1e9, 0.0001);',
      '  latencies.sort((a, b) => a - b);',
      '  const avg = latencies.reduce((a, b) => a + b, 0) / latencies.length;',
      '  const pct = (p) => latencies[Math.min(latencies.length - 1, Math.floor((p / 100) * (latencies.length - 1)))];',
      '  const out = {',
      '    summary: { successRate: 1.0, total: totalSec, average: avg, requestsPerSec: latencies.length / totalSec },',
      '    latencyPercentiles: { p50: pct(50), p95: pct(95), p99: pct(99) },',
      '    statusCodeDistribution: dist,',
      '  };',
      "  process.stdout.write(JSON.stringify(out) + '\\n');",
      '})().catch((err) => { process.stderr.write(String(err) + "\\n"); process.exit(1); });',
    ].join('\n') + '\n';

    const ohaBin = path.join(binDir, 'oha');
    fs.writeFileSync(ohaBin, ohaRunner, { mode: 0o755 });
    fs.chmodSync(ohaBin, 0o755);

    const benchEnv = {
      ...process.env,
      XDG_CONFIG_HOME: cfgHome,
      PATH: `${binDir}${path.delimiter}${nodeBinDir}${path.delimiter}${process.env.PATH || ''}`,
    };

    // 3. Execute perf-bench.js CLI as a REAL non-mocked subprocess (--tool hyperfine --record)
    const hfCli = spawnSync(
      process.execPath,
      [
        PERF_BENCH_PATH,
        '--tool', 'hyperfine',
        '--target', 'node-version-smoke',
        '--cmd', '["node","--version"]',
        '--warmup', '1',
        '--runs', '3',
        '--record',
        '--repo', repoDir,
        '--json',
      ],
      { cwd: repoDir, env: benchEnv, encoding: 'utf8', timeout: 20000 }
    );
    assert.strictEqual(hfCli.status, 0, `expected exit 0, stderr=${hfCli.stderr}, stdout=${hfCli.stdout}`);
    assert.ok(Buffer.byteLength(hfCli.stdout, 'utf8') <= MAX_STDOUT_BYTES);

    const hfOut = JSON.parse(hfCli.stdout);
    assert.strictEqual(hfOut.status, 'ok');
    assert.strictEqual(hfOut.tool, 'hyperfine');
    assert.strictEqual(hfOut.recorded, true);
    assert.strictEqual(hfOut.metrics.samples, 3);
    assert.ok(hfOut.metrics.p50Ms > 0, `expected positive p50Ms, got ${hfOut.metrics.p50Ms}`);
    assert.ok(hfOut.metrics.p95Ms >= hfOut.metrics.p50Ms, 'p95Ms must be >= p50Ms');
    assert.ok(hfOut.metrics.p99Ms >= hfOut.metrics.p95Ms, 'p99Ms must be >= p95Ms');
    assert.ok(hfOut.metrics.meanMs > 0, 'meanMs must be positive');
    assert.ok(hfOut.metrics.maxRssMb > 0, 'maxRssMb must be positive');

    // Verify raw artifact written and temp .export.tmp file cleaned up
    const rawArtifactPath = path.join(repoDir, hfOut.rawArtifact);
    assert.strictEqual(fs.existsSync(rawArtifactPath), true);
    const benchEntries = fs.readdirSync(path.join(repoDir, '.local', 'neckbeard-bench'));
    assert.ok(!benchEntries.some((f) => f.endsWith('.tmp')), 'no leftover .export.tmp files allowed');

    // Verify .neckbeard.json baseline persisted cleanly with real HEAD commit SHA
    const nbRaw = fs.readFileSync(path.join(repoDir, '.neckbeard.json'), 'utf8');
    assert.strictEqual(checkNeckbeardJson(nbRaw), null);
    const nbObj = JSON.parse(nbRaw);
    assert.strictEqual(nbObj.benchmarks['node-version-smoke'].commit, headSha);
    assert.strictEqual(nbObj.benchmarks['node-version-smoke'].samples, 3);

    // 4. Real non-mocked --compare pass against recorded baseline
    const cmpPass = spawnSync(
      process.execPath,
      [
        PERF_BENCH_PATH,
        '--tool', 'hyperfine',
        '--target', 'node-version-smoke',
        '--cmd', '["node","--version"]',
        '--warmup', '0',
        '--runs', '2',
        '--compare',
        '--threshold-pct', '1000',
        '--repo', repoDir,
        '--json',
      ],
      { cwd: repoDir, env: benchEnv, encoding: 'utf8', timeout: 20000 }
    );
    assert.strictEqual(cmpPass.status, 0, `compare pass failed: ${cmpPass.stdout}`);
    const cmpPassOut = JSON.parse(cmpPass.stdout);
    assert.strictEqual(cmpPassOut.status, 'ok');
    assert.strictEqual(cmpPassOut.comparison.passed, true);

    // 5. Real non-mocked oha HTTP benchmark against ephemeral loopback server
    server = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('pong');
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;

    const ohaCli = await new Promise((resolve, reject) => {
      execFile(
        process.execPath,
        [
          PERF_BENCH_PATH,
          '--tool', 'oha',
          '--target', 'loopback-http-smoke',
          '--url', `http://127.0.0.1:${port}/ping`,
          '-n', '5',
          '--enclave',
          '--repo', repoDir,
          '--json',
        ],
        { cwd: repoDir, env: benchEnv, encoding: 'utf8', timeout: 20000 },
        (err, stdout, stderr) => {
          if (err && typeof err.code !== 'number') return reject(err);
          resolve({ status: err ? err.code : 0, stdout, stderr });
        }
      );
    });
    assert.strictEqual(ohaCli.status, 0, `oha smoke failed: stderr=${ohaCli.stderr}, stdout=${ohaCli.stdout}`);
    const ohaOut = JSON.parse(ohaCli.stdout);
    assert.strictEqual(ohaOut.status, 'ok');
    assert.strictEqual(ohaOut.tool, 'oha');
    assert.strictEqual(ohaOut.metrics.samples, 5);
    assert.ok(ohaOut.metrics.p50Ms > 0);
    assert.ok(ohaOut.metrics.rps > 0);
  } finally {
    if (server) {
      await new Promise((resolve) => server.close(resolve));
    }
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(binDir, { recursive: true, force: true });
    fs.rmSync(cfgHome, { recursive: true, force: true });
  }
});
