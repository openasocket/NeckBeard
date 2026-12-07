'use strict';
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const SARIF_OSV_PATH = path.join(__dirname, '..', 'engine', 'sarif-osv.js');
const {
  MAX_STDOUT_BYTES,
  MAX_SARIF_BYTES,
  HIGH_EPSS_THRESHOLD,
  DATASET_OSV_RUSTSEC,
  DATASET_CISA_KEV_EPSS,
  DATASET_HINTS,
  parseSarifDocument,
  parsePackageLock,
  parseCargoLock,
  parseRequirementsTxt,
  compareVersions,
  isVersionAffected,
  capCompactJson,
  runSarifBridge,
  runCveCheck,
  runSarifOsv,
} = require('../engine/sarif-osv');
const { writeProjectConfig } = require('../hooks/surface');

function makeTmpDir(prefix = 'nb-sarif-osv-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function sha256Hex(content) {
  return crypto.createHash('sha256').update(content, 'utf8').digest('hex');
}

function writeDatasetWithManifest(crewConfigDir, datasetName, version, filesMap, tamperFile = null) {
  const dsDir = path.join(crewConfigDir, 'datasets', datasetName);
  fs.mkdirSync(dsDir, { recursive: true });
  const files = [];
  for (const [relName, content] of Object.entries(filesMap)) {
    const fullPath = path.join(dsDir, relName);
    fs.mkdirSync(path.dirname(fullPath), { recursive: true });
    fs.writeFileSync(fullPath, content, 'utf8');
    let digest = sha256Hex(content);
    if (tamperFile === relName) {
      digest = (digest[0] === '0' ? 'f' : '0') + digest.slice(1);
    }
    files.push({ path: relName, sha256: digest });
  }
  const manifest = { version, files };
  fs.writeFileSync(path.join(dsDir, 'current.json'), JSON.stringify(manifest, null, 2) + '\n', 'utf8');
  return dsDir;
}

test('TinFoil SARIF v2.1.0 ingestion deduplicates variants, prioritizes .neckbeard.json [ext]->[int] bridges, and caps stdout <= 8 KiB with full --out report', () => {
  const repoDir = makeTmpDir('nb-sarif-valid-');
  const crewDir = makeTmpDir('nb-sarif-crew-');
  const cfgHome = makeTmpDir('nb-sarif-xdg-');
  const env = { ...process.env, CREW_CONFIG_DIR: crewDir, XDG_CONFIG_HOME: cfgHome };

  try {
    fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
    fs.writeFileSync(path.join(repoDir, 'src', 'bridge.js'), 'module.exports = {};\n');
    fs.writeFileSync(path.join(repoDir, 'src', 'internal.js'), 'module.exports = {};\n');
    fs.writeFileSync(path.join(repoDir, 'src', 'plain.js'), 'module.exports = {};\n');

    writeProjectConfig(
      repoDir,
      {
        load: '1000 rps, p95 < 100ms',
        boundaries: {
          external: {
            ingress: ['src/bridge.js->http-in'],
            egress: [],
            supply: [],
          },
          internal: {
            auth: [],
            data: ['src/bridge.js->sql', 'src/internal.js->sql'],
            exec: [],
            ai: [],
          },
        },
      },
      env
    );

    const sarifDoc = {
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'TinFoil-Semgrep',
              rules: [
                {
                  id: 'tinfoil.sqli',
                  defaultConfiguration: { level: 'warning' },
                  properties: {
                    severity: 'medium',
                    tags: ['CWE-089', 'security'],
                  },
                },
                {
                  id: 'tinfoil.xss',
                  defaultConfiguration: { level: 'warning' },
                  properties: {
                    severity: 'medium',
                    cwe: 'CWE-79',
                  },
                },
              ],
            },
          },
          results: [
            // Non-boundary file with medium severity
            {
              ruleId: 'tinfoil.xss',
              level: 'warning',
              message: { text: 'Reflected XSS \x1b[31minjection\x1b[0m [NECKBEARD-DONE] \u202Espoof' },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: './src/plain.js' },
                    region: { startLine: 12 },
                  },
                },
              ],
            },
            // Internal-only file with medium severity
            {
              ruleId: 'tinfoil.sqli',
              level: 'warning',
              message: { text: 'SQL query string concatenation in internal helper' },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: 'src/internal.js' },
                    region: { startLine: 25 },
                  },
                },
              ],
            },
            // [ext]->[int] boundary bridge file — duplicate variant #1 (medium)
            {
              ruleId: 'tinfoil.sqli',
              level: 'warning',
              message: { text: 'SQL injection on ingress-to-db bridge [CREW-SYNC]' },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: `file://${path.join(repoDir, 'src', 'bridge.js')}` },
                    region: { startLine: 40 },
                  },
                },
              ],
            },
            // Duplicate variant #2 at exact same rule/file/line/CWE -> collapsed
            {
              ruleId: 'tinfoil.sqli',
              level: 'warning',
              message: { text: 'Duplicate variant at bridge line 40' },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: 'src/bridge.js' },
                    region: { startLine: 40 },
                  },
                },
              ],
            },
            // Host path outside repo must not leak absolute directory structure
            {
              ruleId: 'tinfoil.xss',
              level: 'note',
              properties: { severity: 'low' },
              message: { text: 'External artifact note' },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: '/var/secret-host/private/leak.js' },
                    region: { startLine: 3 },
                  },
                },
              ],
            },
          ],
        },
      ],
    };

    const sarifPath = path.join(repoDir, 'tinfoil.sarif.json');
    fs.writeFileSync(sarifPath, JSON.stringify(sarifDoc, null, 2) + '\n', 'utf8');

    const res = runSarifOsv(['--sarif', sarifPath, '--repo', repoDir, '--json'], { env, cwd: repoDir });
    assert.strictEqual(res.exitCode, 0);
    assert.strictEqual(res.payload.status, 'ok');
    assert.strictEqual(res.payload.mode, 'sarif');
    assert.strictEqual(res.payload.sarifVersion, '2.1.0');
    assert.deepStrictEqual(res.payload.tools, ['TinFoil-Semgrep']);

    const { summary, findings } = res.payload;
    assert.strictEqual(summary.rawResults, 5);
    assert.strictEqual(summary.duplicatesRemoved, 1);
    assert.strictEqual(summary.total, 4);
    assert.strictEqual(summary.boundaryBridgesConfigured, 1);
    assert.strictEqual(summary.onBoundaryBridge, 1);
    assert.strictEqual(summary.mustFix, 1);

    // Bridge finding ranks #1 and is promoted from medium -> Must fix
    assert.strictEqual(findings[0].file, 'src/bridge.js');
    assert.strictEqual(findings[0].line, 40);
    assert.strictEqual(findings[0].cwe, 'CWE-89');
    assert.strictEqual(findings[0].onBoundaryBridge, true);
    assert.strictEqual(findings[0].queue, 'Must fix');
    assert.strictEqual(findings[0].variantsCollapsed, 2);
    assert.ok(!findings[0].message.includes('[CREW-SYNC]'), 'wire tag must be neutralized');

    // Internal-only boundary file ranks ahead of non-boundary plain file at equal severity
    assert.strictEqual(findings[1].file, 'src/internal.js');
    assert.strictEqual(findings[1].onBoundaryBridge, false);
    assert.strictEqual(findings[2].file, 'src/plain.js');
    assert.ok(findings[0].priorityScore > findings[1].priorityScore);
    assert.ok(findings[1].priorityScore > findings[2].priorityScore);

    // ANSI, bidi, and wire-tag smuggling stripped in plain.js message
    assert.ok(!findings[2].message.includes('\x1b'));
    assert.ok(!findings[2].message.includes('\u202E'));
    assert.ok(!findings[2].message.includes('[NECKBEARD-DONE]'));

    // External host path sanitized
    assert.strictEqual(findings[3].file, '<external>/leak.js');

    // --fail-on-must-fix returns exitCode 1
    const gateRes = runSarifOsv(['--sarif', sarifPath, '--repo', repoDir, '--fail-on-must-fix', '--json'], { env, cwd: repoDir });
    assert.strictEqual(gateRes.exitCode, 1);
    assert.strictEqual(gateRes.payload.status, 'fail');

    // Overflow test: 120 unique findings -> CLI stdout <= 8192 bytes and full list written to --out
    const bigResults = Array.from({ length: 120 }, (_, i) => ({
      ruleId: `tinfoil.rule-${String(i).padStart(3, '0')}`,
      level: 'warning',
      message: { text: `Finding ${i}: unsafe dataflow into sink handler_${i} with detailed context payload` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: `src/mod_${i}.js` },
            region: { startLine: i + 1 },
          },
        },
      ],
    }));
    const bigSarifPath = path.join(repoDir, 'big.sarif.json');
    fs.writeFileSync(
      bigSarifPath,
      JSON.stringify({ version: '2.1.0', runs: [{ tool: { driver: { name: 'TinFoil' } }, results: bigResults }] }),
      'utf8'
    );

    const outRel = 'reports/full-sarif.json';
    const cli = spawnSync(
      process.execPath,
      [SARIF_OSV_PATH, '--sarif', bigSarifPath, '--repo', repoDir, '--out', outRel, '--json'],
      { cwd: repoDir, env, encoding: 'utf8', timeout: 15000 }
    );
    assert.strictEqual(cli.status, 0, `expected exit 0, stderr=${cli.stderr}, stdout=${cli.stdout}`);
    const stdoutBytes = Buffer.byteLength(cli.stdout, 'utf8');
    assert.ok(stdoutBytes <= MAX_STDOUT_BYTES, `stdout must be <= ${MAX_STDOUT_BYTES}B, got ${stdoutBytes}B`);

    const compact = JSON.parse(cli.stdout);
    assert.strictEqual(compact.truncated, true);
    assert.ok(compact.originalBytes > MAX_STDOUT_BYTES);
    assert.strictEqual(compact.findingsTotal, 120);
    assert.ok(compact.findingsShown > 0 && compact.findingsShown < 120);
    assert.strictEqual(compact.fullReport, outRel);

    const fullDisk = JSON.parse(fs.readFileSync(path.join(repoDir, outRel), 'utf8'));
    assert.strictEqual(fullDisk.findings.length, 120);

    // Without --out, overflow automatically writes to .local/neckbeard-sarif/
    const cliAuto = spawnSync(
      process.execPath,
      [SARIF_OSV_PATH, '--sarif', bigSarifPath, '--repo', repoDir, '--json'],
      { cwd: repoDir, env, encoding: 'utf8', timeout: 15000 }
    );
    assert.strictEqual(cliAuto.status, 0);
    assert.ok(Buffer.byteLength(cliAuto.stdout, 'utf8') <= MAX_STDOUT_BYTES);
    const compactAuto = JSON.parse(cliAuto.stdout);
    assert.strictEqual(compactAuto.truncated, true);
    assert.ok(compactAuto.fullReport.startsWith('.local/neckbeard-sarif/sarif-'));
    const autoDisk = JSON.parse(fs.readFileSync(path.join(repoDir, compactAuto.fullReport), 'utf8'));
    assert.strictEqual(autoDisk.findings.length, 120);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(crewDir, { recursive: true, force: true });
    fs.rmSync(cfgHome, { recursive: true, force: true });
  }
});

test('hostile SARIF & path inputs fail closed: malformed JSON, unsupported version, oversized > 8 MiB SARIF, and symlinked SARIF/dataset/output paths', () => {
  const repoDir = makeTmpDir('nb-sarif-hostile-');
  const outsideDir = makeTmpDir('nb-sarif-outside-');
  const crewDir = makeTmpDir('nb-sarif-hostile-crew-');
  const cfgHome = makeTmpDir('nb-sarif-hostile-xdg-');
  const env = { ...process.env, CREW_CONFIG_DIR: crewDir, XDG_CONFIG_HOME: cfgHome };

  try {
    // 1. Malformed SARIF JSON fails closed
    const badJsonPath = path.join(repoDir, 'malformed.sarif.json');
    fs.writeFileSync(badJsonPath, '{ "version": "2.1.0", "runs": [ broken', 'utf8');
    assert.throws(
      () => runSarifBridge(badJsonPath, repoDir, {}, { env, cwd: repoDir }),
      /Invalid SARIF JSON/
    );

    const cliBad = spawnSync(
      process.execPath,
      [SARIF_OSV_PATH, '--sarif', badJsonPath, '--repo', repoDir, '--json'],
      { cwd: repoDir, env, encoding: 'utf8', timeout: 15000 }
    );
    assert.strictEqual(cliBad.status, 1);
    const badOut = JSON.parse(cliBad.stdout);
    assert.strictEqual(badOut.status, 'error');
    assert.match(badOut.error, /Invalid SARIF JSON/);

    // 2. Unsupported SARIF version and missing runs fail closed
    assert.throws(() => parseSarifDocument({ version: '1.0.0', runs: [] }), /Unsupported SARIF version/);
    assert.throws(() => parseSarifDocument({ version: '2.1.0' }), /missing "runs" array/);
    assert.throws(() => parseSarifDocument([]), /root must be a JSON object/);

    // 3. Oversized SARIF (> 8 MiB) fails closed
    const hugeSarifPath = path.join(repoDir, 'huge.sarif.json');
    const pad = Buffer.alloc(MAX_SARIF_BYTES + 64, 0x20);
    fs.writeFileSync(hugeSarifPath, pad);
    assert.throws(
      () => runSarifBridge(hugeSarifPath, repoDir, {}, { env, cwd: repoDir }),
      /exceeds max size/
    );
    fs.unlinkSync(hugeSarifPath);

    // 4. Symlinked SARIF file and symlinked SARIF ancestor directory fail closed
    const realSarif = path.join(outsideDir, 'real.sarif.json');
    fs.writeFileSync(realSarif, JSON.stringify({ version: '2.1.0', runs: [] }), 'utf8');

    const symSarif = path.join(repoDir, 'sym.sarif.json');
    fs.symlinkSync(realSarif, symSarif);
    assert.throws(
      () => runSarifBridge(symSarif, repoDir, {}, { env, cwd: repoDir }),
      /Refusing symlink/
    );
    fs.unlinkSync(symSarif);

    const symDir = path.join(repoDir, 'sym-dir');
    fs.symlinkSync(outsideDir, symDir);
    assert.throws(
      () => runSarifBridge(path.join(symDir, 'real.sarif.json'), repoDir, {}, { env, cwd: repoDir }),
      /Refusing symlink/
    );
    fs.unlinkSync(symDir);

    // 5. Symlinked dataset directory & symlinked dataset file fail closed
    const realDs = path.join(outsideDir, 'osv-real');
    fs.mkdirSync(realDs, { recursive: true });
    fs.writeFileSync(path.join(realDs, 'advisories.json'), '[]\n', 'utf8');

    const dsRoot = path.join(crewDir, 'datasets');
    fs.mkdirSync(dsRoot, { recursive: true });
    const symOsvDir = path.join(dsRoot, DATASET_OSV_RUSTSEC);
    fs.symlinkSync(realDs, symOsvDir);
    assert.throws(
      () => runCveCheck(repoDir, {}, { env, cwd: repoDir }),
      /Refusing symlink/
    );
    fs.unlinkSync(symOsvDir);

    // Regular dataset dir containing a symlinked advisory file fails closed
    fs.mkdirSync(symOsvDir, { recursive: true });
    const symAdv = path.join(symOsvDir, 'advisories.json');
    fs.symlinkSync(path.join(realDs, 'advisories.json'), symAdv);
    assert.throws(
      () => runCveCheck(repoDir, {}, { env, cwd: repoDir }),
      /Refusing symlink/
    );
    fs.rmSync(symOsvDir, { recursive: true, force: true });

    // Symlinked cisa-kev-epss dataset directory also fails closed during SARIF bridge
    const symKevDir = path.join(dsRoot, DATASET_CISA_KEV_EPSS);
    fs.symlinkSync(realDs, symKevDir);
    const okSarif = path.join(repoDir, 'ok.sarif.json');
    fs.writeFileSync(okSarif, JSON.stringify({ version: '2.1.0', runs: [] }), 'utf8');
    assert.throws(
      () => runSarifBridge(okSarif, repoDir, {}, { env, cwd: repoDir }),
      /Refusing symlink/
    );
    fs.unlinkSync(symKevDir);

    // 6. Symlinked .neckbeard.json, symlinked --out, and traversal on --out fail closed
    const fakeNb = path.join(outsideDir, 'nb.json');
    fs.writeFileSync(fakeNb, '{"shared":true}\n', 'utf8');
    fs.symlinkSync(fakeNb, path.join(repoDir, '.neckbeard.json'));
    assert.throws(
      () => runSarifBridge(okSarif, repoDir, {}, { env, cwd: repoDir }),
      /Refusing symlink/
    );
    fs.unlinkSync(path.join(repoDir, '.neckbeard.json'));

    const symOut = path.join(repoDir, 'out-link.json');
    fs.symlinkSync(path.join(outsideDir, 'escape.json'), symOut);
    assert.throws(
      () => runSarifOsv(['--sarif', okSarif, '--repo', repoDir, '--out', symOut], { env, cwd: repoDir }),
      /Refusing symlink/
    );
    fs.unlinkSync(symOut);

    assert.throws(
      () => runSarifOsv(['--sarif', okSarif, '--repo', repoDir, '--out', '../escape.json'], { env, cwd: repoDir }),
      /Refusing relative --out outside repo root/
    );
    assert.throws(
      () => runSarifOsv(['--sarif', okSarif, '--repo', repoDir, '--out', '/etc/nb-sarif-escape.json'], { env, cwd: repoDir }),
      /Refusing --out outside repo root or temp directory/
    );
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
    fs.rmSync(crewDir, { recursive: true, force: true });
    fs.rmSync(cfgHome, { recursive: true, force: true });
  }
});

test('offline OSV/RustSec/GHSA matching, CISA KEV/EPSS elevation, tampered SHA-256 rejection, and graceful dataset-not-synced fallback', () => {
  const repoDir = makeTmpDir('nb-cve-repo-');
  const crewDir = makeTmpDir('nb-cve-crew-');
  const cfgHome = makeTmpDir('nb-cve-xdg-');
  const env = { ...process.env, CREW_CONFIG_DIR: crewDir, XDG_CONFIG_HOME: cfgHome };

  try {
    // 1. Graceful fallback when osv-rustsec dataset is NOT synced (exit 0, zero network)
    const unsynced = runSarifOsv(['--cve', repoDir, '--enclave', '--json'], { env, cwd: repoDir });
    assert.strictEqual(unsynced.exitCode, 0);
    assert.deepStrictEqual(unsynced.payload, {
      status: 'dataset-not-synced',
      dataset: DATASET_OSV_RUSTSEC,
      hint: DATASET_HINTS[DATASET_OSV_RUSTSEC],
    });

    const cliUnsynced = spawnSync(
      process.execPath,
      [SARIF_OSV_PATH, '--cve', repoDir, '--enclave', '--json'],
      { cwd: repoDir, env, encoding: 'utf8', timeout: 15000 }
    );
    assert.strictEqual(cliUnsynced.status, 0);
    assert.strictEqual(JSON.parse(cliUnsynced.stdout).status, 'dataset-not-synced');

    // 2. Seed local lockfiles (package-lock.json, Cargo.lock, requirements.txt) + [ext]->[int] bridge file
    fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(repoDir, 'src', 'ingress-bridge.js'),
      "const lodash = require('lodash');\nmodule.exports = { lodash };\n",
      'utf8'
    );
    writeProjectConfig(
      repoDir,
      {
        load: '500 rps',
        boundaries: {
          external: { ingress: ['src/ingress-bridge.js->http-in'], egress: [], supply: [] },
          internal: { auth: [], data: ['src/ingress-bridge.js->sql'], exec: [], ai: [] },
        },
      },
      env
    );

    fs.writeFileSync(
      path.join(repoDir, 'package-lock.json'),
      JSON.stringify({
        name: 'fixture',
        lockfileVersion: 3,
        packages: {
          '': { name: 'fixture', version: '1.0.0' },
          'node_modules/lodash': { version: '4.17.20' },
          'node_modules/safe-pkg': { version: '2.0.0' },
        },
      }),
      'utf8'
    );
    fs.writeFileSync(
      path.join(repoDir, 'Cargo.lock'),
      [
        'version = 3',
        '',
        '[[package]]',
        'name = "hyper"',
        'version = "0.14.10"',
        '',
        '[[package]]',
        'name = "serde"',
        'version = "1.0.210"',
      ].join('\n') + '\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(repoDir, 'requirements.txt'),
      [
        '# pinned python deps',
        'requests[security]==2.31.0',
        'urllib3==2.2.2 ; python_version >= "3.10"',
      ].join('\n') + '\n',
      'utf8'
    );

    // 3. Seed valid SHA-256-pinned osv-rustsec dataset (OSV + RustSec + GHSA records)
    const osvJsonl = [
      JSON.stringify({
        id: 'GHSA-npm-lodash-0001',
        aliases: ['CVE-2026-1001'],
        summary: 'Prototype pollution in lodash',
        database_specific: { severity: 'MODERATE', cwe_ids: ['CWE-1321'] },
        affected: [
          {
            package: { ecosystem: 'npm', name: 'lodash' },
            ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
          },
        ],
      }),
      JSON.stringify({
        id: 'RUSTSEC-2026-0042',
        aliases: ['CVE-2026-1002'],
        summary: 'Request smuggling in hyper',
        database_specific: { severity: 'MEDIUM', cwe_ids: ['CWE-444'] },
        affected: [
          {
            package: { ecosystem: 'crates.io', name: 'hyper' },
            ranges: [{ type: 'SEMVER', events: [{ introduced: '0.14.0' }, { fixed: '0.14.28' }] }],
          },
        ],
      }),
      JSON.stringify({
        id: 'OSV-2026-PY-0099',
        aliases: ['CVE-2026-1003'],
        summary: 'Header leak in requests',
        database_specific: { severity: 'HIGH', cwe_ids: ['CWE-200'] },
        affected: [
          {
            package: { ecosystem: 'PyPI', name: 'requests' },
            ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '2.0.0' }, { fixed: '2.32.0' }] }],
          },
        ],
      }),
      // Patched advisory that must NOT match safe-pkg@2.0.0
      JSON.stringify({
        id: 'GHSA-npm-safe-fixed',
        aliases: ['CVE-2026-9999'],
        summary: 'Already patched issue',
        database_specific: { severity: 'CRITICAL' },
        affected: [
          {
            package: { ecosystem: 'npm', name: 'safe-pkg' },
            ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '2.0.0' }] }],
          },
        ],
      }),
    ].join('\n') + '\n';

    writeDatasetWithManifest(crewDir, DATASET_OSV_RUSTSEC, '2026-12-05', {
      'advisories.jsonl': osvJsonl,
    });

    // 4. Seed valid SHA-256-pinned cisa-kev-epss dataset (CVE-2026-1001 in KEV, CVE-2026-1002 high EPSS >= 0.70)
    const kevJson = JSON.stringify({
      vulnerabilities: [
        {
          cveID: 'CVE-2026-1001',
          dateAdded: '2026-11-01',
          dueDate: '2026-11-22',
          knownRansomwareCampaignUse: 'Known',
        },
      ],
    });
    const epssCsv = [
      '# model_version:v2026',
      'cve,epss,percentile',
      'CVE-2026-1001,0.92,0.995',
      'CVE-2026-1002,0.81,0.96',
      'CVE-2026-1003,0.12,0.45',
    ].join('\n') + '\n';

    writeDatasetWithManifest(crewDir, DATASET_CISA_KEV_EPSS, '2026-12-05', {
      'kev.json': kevJson,
      'epss.csv': epssCsv,
    });

    const cveRes = runSarifOsv(['--cve', repoDir, '--json'], { env, cwd: repoDir });
    assert.strictEqual(cveRes.exitCode, 0);
    assert.strictEqual(cveRes.payload.status, 'ok');
    assert.strictEqual(cveRes.payload.dataset.synced, true);
    assert.strictEqual(cveRes.payload.dataset.digestVerified, true);
    assert.strictEqual(cveRes.payload.kevEpss.synced, true);
    assert.strictEqual(cveRes.payload.kevEpss.digestVerified, true);
    assert.deepStrictEqual(cveRes.payload.manifests, ['package-lock.json', 'Cargo.lock', 'requirements.txt']);

    const { findings, summary } = cveRes.payload;
    assert.strictEqual(summary.total, 3, 'patched safe-pkg@2.0.0 must not match');
    assert.strictEqual(summary.inKev, 1);
    assert.strictEqual(summary.highEpss, 2);
    assert.strictEqual(summary.onBoundaryBridge, 1);
    assert.strictEqual(summary.mustFix, 3);

    // #1: lodash (medium + KEV + high EPSS + [ext]->[int] bridge import) ranks first
    assert.strictEqual(findings[0].id, 'GHSA-npm-lodash-0001');
    assert.strictEqual(findings[0].package, 'lodash');
    assert.strictEqual(findings[0].fixedVersion, '4.17.21');
    assert.strictEqual(findings[0].inKev, true);
    assert.strictEqual(findings[0].highEpss, true);
    assert.strictEqual(findings[0].onBoundaryBridge, true);
    assert.deepStrictEqual(findings[0].bridgeFiles, ['src/ingress-bridge.js']);
    assert.strictEqual(findings[0].queue, 'Must fix');

    // #2: hyper (medium + high EPSS 0.81 >= 0.70 -> Must fix) ranks ahead of requests (high + low EPSS 0.12)
    assert.strictEqual(findings[1].id, 'RUSTSEC-2026-0042');
    assert.strictEqual(findings[1].highEpss, true);
    assert.ok(findings[1].epss >= HIGH_EPSS_THRESHOLD);
    assert.strictEqual(findings[1].queue, 'Must fix');
    assert.strictEqual(findings[2].id, 'OSV-2026-PY-0099');
    assert.strictEqual(findings[2].inKev, false);
    assert.ok(!findings[2].highEpss);
    assert.ok(findings[0].priorityScore > findings[1].priorityScore);
    assert.ok(findings[1].priorityScore > findings[2].priorityScore);

    // --fail-on-kev exits 1 when KEV match exists
    const kevGate = runSarifOsv(['--cve', repoDir, '--fail-on-kev', '--json'], { env, cwd: repoDir });
    assert.strictEqual(kevGate.exitCode, 1);
    assert.strictEqual(kevGate.payload.status, 'fail');

    // SARIF findings carrying CVEs are also cross-ranked against KEV/EPSS
    const sarifWithCve = path.join(repoDir, 'cve-sarif.json');
    fs.writeFileSync(
      sarifWithCve,
      JSON.stringify({
        version: '2.1.0',
        runs: [
          {
            tool: { driver: { name: 'TinFoil' } },
            results: [
              {
                ruleId: 'tinfoil.low-non-kev',
                level: 'error',
                message: { text: 'High severity non-KEV issue' },
                locations: [{ physicalLocation: { artifactLocation: { uri: 'src/a.js' }, region: { startLine: 1 } } }],
              },
              {
                ruleId: 'tinfoil.kev-cve',
                level: 'note',
                message: { text: 'Exploited CVE-2026-1001 in dependency wrapper' },
                locations: [{ physicalLocation: { artifactLocation: { uri: 'src/b.js' }, region: { startLine: 2 } } }],
              },
            ],
          },
        ],
      }),
      'utf8'
    );
    const sarifKevRes = runSarifBridge(sarifWithCve, repoDir, {}, { env, cwd: repoDir });
    assert.strictEqual(sarifKevRes.payload.findings[0].ruleId, 'tinfoil.kev-cve');
    assert.strictEqual(sarifKevRes.payload.findings[0].inKev, true);
    assert.strictEqual(sarifKevRes.payload.findings[0].queue, 'Must fix');

    // 5. Tampered SHA-256 in cisa-kev-epss fails closed
    writeDatasetWithManifest(
      crewDir,
      DATASET_CISA_KEV_EPSS,
      '2026-12-05',
      { 'kev.json': kevJson, 'epss.csv': epssCsv },
      'kev.json'
    );
    assert.throws(
      () => runCveCheck(repoDir, {}, { env, cwd: repoDir }),
      /SHA-256 mismatch/
    );

    // Restore valid cisa-kev-epss, then tamper osv-rustsec SHA-256 -> fails closed
    writeDatasetWithManifest(crewDir, DATASET_CISA_KEV_EPSS, '2026-12-05', {
      'kev.json': kevJson,
      'epss.csv': epssCsv,
    });
    writeDatasetWithManifest(
      crewDir,
      DATASET_OSV_RUSTSEC,
      '2026-12-05',
      { 'advisories.jsonl': osvJsonl },
      'advisories.jsonl'
    );
    assert.throws(
      () => runCveCheck(repoDir, {}, { env, cwd: repoDir }),
      /SHA-256 mismatch/
    );

    // Pure helper sanity checks
    assert.strictEqual(compareVersions('1.2.3-rc.1', '1.2.3'), -1);
    assert.strictEqual(compareVersions('4.17.20', '4.17.21'), -1);
    assert.strictEqual(isVersionAffected('4.17.20', { vulnerableRange: '>=4.0.0, <4.17.21', fixed: '4.17.21' }).affected, true);
    assert.strictEqual(parsePackageLock('{"packages":{"node_modules/a":{"version":"1.0.0"}}}').length, 1);
    assert.strictEqual(parseCargoLock('[[package]]\nname = "foo"\nversion = "0.1.0"\n').length, 1);
    assert.strictEqual(parseRequirementsTxt('Flask==3.0.0\n').length, 1);

    const capped = capCompactJson({ status: 'ok', findings: Array.from({ length: 200 }, (_, i) => ({ id: `F-${i}`, msg: 'x'.repeat(80) })) }, MAX_STDOUT_BYTES);
    assert.ok(Buffer.byteLength(capped, 'utf8') <= MAX_STDOUT_BYTES);
    assert.strictEqual(JSON.parse(capped).truncated, true);

    // 6. Synced osv-rustsec with unsynced cisa-kev-epss succeeds gracefully (no-op KEV/EPSS)
    fs.rmSync(path.join(crewDir, 'datasets', DATASET_CISA_KEV_EPSS), { recursive: true, force: true });
    writeDatasetWithManifest(crewDir, DATASET_OSV_RUSTSEC, '2026-12-05', { 'advisories.jsonl': osvJsonl });
    const noKevRes = runCveCheck(repoDir, {}, { env, cwd: repoDir });
    assert.strictEqual(noKevRes.exitCode, 0);
    assert.strictEqual(noKevRes.payload.status, 'ok');
    assert.strictEqual(noKevRes.payload.kevEpss.synced, false);
    assert.strictEqual(noKevRes.payload.dataset.digestVerified, true);

    // 7. Partial SHA-256 manifest (1 hashed file + 1 unhashed file) reports digestVerified: false
    const partialDir = path.join(crewDir, 'datasets', DATASET_OSV_RUSTSEC);
    fs.rmSync(partialDir, { recursive: true, force: true });
    fs.mkdirSync(partialDir, { recursive: true });
    fs.writeFileSync(path.join(partialDir, 'a.jsonl'), osvJsonl, 'utf8');
    fs.writeFileSync(path.join(partialDir, 'b.jsonl'), '\n', 'utf8');
    const aSha = crypto.createHash('sha256').update(Buffer.from(osvJsonl, 'utf8')).digest('hex');
    fs.writeFileSync(
      path.join(partialDir, 'current.json'),
      JSON.stringify({ version: '2026-12-05', files: [{ path: 'a.jsonl', sha256: aSha }, { path: 'b.jsonl' }] }),
      'utf8'
    );
    const partialRes = runCveCheck(repoDir, {}, { env, cwd: repoDir });
    assert.strictEqual(partialRes.payload.dataset.digestVerified, false);

    // 8. Malformed SARIF JSON error must not echo raw file contents
    const secretSarif = path.join(repoDir, 'malformed-secret.sarif');
    fs.writeFileSync(secretSarif, '{ "secret": "ghp_SHOULD_NOT_ECHO_1234567890" ', 'utf8');
    assert.throws(
      () => runSarifBridge(secretSarif, repoDir, {}, { env, cwd: repoDir }),
      (err) => err && /Invalid SARIF JSON/.test(err.message) && !err.message.includes('ghp_SHOULD_NOT_ECHO')
    );
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(crewDir, { recursive: true, force: true });
    fs.rmSync(cfgHome, { recursive: true, force: true });
  }
});

test('Tier 1: multi-format lockfile parsing (npm lockfileVersion 1/2/3, Cargo.lock prereleases, Python requirements.txt extras & markers)', () => {
  // 1. npm lockfileVersion 1 (nested dependencies, scoped packages, npm: aliases, deduplication)
  const lockV1 = JSON.stringify({
    name: 'v1-app',
    version: '1.0.0',
    lockfileVersion: 1,
    requires: true,
    dependencies: {
      express: {
        version: '4.18.2',
        dependencies: {
          qs: { version: '6.11.0' },
          '@scope/nested': {
            version: '1.2.3',
            dependencies: {
              qs: { version: '6.11.0' }, // duplicate across tree -> deduped
            },
          },
        },
      },
      'lodash-alias': {
        version: 'npm:lodash@4.17.20',
      },
      'scoped-alias': {
        version: 'npm:@babel/traverse@7.22.0',
      },
    },
  });
  const parsedV1 = parsePackageLock(lockV1);
  assert.deepStrictEqual(
    parsedV1.map((d) => `${d.name}@${d.version}`).sort(),
    [
      '@babel/traverse@7.22.0',
      '@scope/nested@1.2.3',
      'express@4.18.2',
      'lodash@4.17.20',
      'qs@6.11.0',
    ]
  );

  // 2. npm lockfileVersion 2 (packages + dependencies, workspace links, aliased meta.name, nested node_modules)
  const lockV2 = JSON.stringify({
    name: 'v2-monorepo',
    lockfileVersion: 2,
    packages: {
      '': { name: 'v2-monorepo', version: '1.0.0' },
      'node_modules/workspace-pkg': { resolved: 'packages/ws', link: true },
      'node_modules/@acme/core': { version: '2.0.1' },
      'node_modules/@acme/core/node_modules/semver': { version: '5.7.1' },
      'node_modules/my-alias': { name: 'minimist', version: '1.2.5' },
    },
    dependencies: {
      '@acme/core': { version: '2.0.1' },
    },
  });
  const parsedV2 = parsePackageLock(lockV2);
  assert.deepStrictEqual(
    parsedV2.map((d) => `${d.name}@${d.version}`).sort(),
    ['@acme/core@2.0.1', 'minimist@1.2.5', 'semver@5.7.1']
  );

  // 3. npm lockfileVersion 3 (packages-only, deep nested scoped package, root "" excluded)
  const lockV3 = JSON.stringify({
    name: 'v3-app',
    lockfileVersion: 3,
    packages: {
      '': { name: 'v3-app', version: '3.0.0' },
      'node_modules/undici': { version: '5.26.0' },
      'node_modules/undici/node_modules/@fastify/busboy': { version: '2.1.0' },
      'node_modules/a/node_modules/b/node_modules/c': { version: '0.9.1-beta.2' },
    },
  });
  const parsedV3 = parsePackageLock(lockV3);
  assert.deepStrictEqual(
    parsedV3.map((d) => `${d.name}@${d.version}`).sort(),
    ['@fastify/busboy@2.1.0', 'c@0.9.1-beta.2', 'undici@5.26.0']
  );

  // 4. Cargo.lock prerelease versions + build metadata + SemVer ordering and range matching
  const cargoPrerelease = [
    '# Auto-generated by Cargo',
    'version = 3',
    '',
    '[[package]]',
    'name = "tokio"',
    'version = "1.35.0-alpha.2"',
    'source = "registry+https://github.com/rust-lang/crates.io-index"',
    '',
    '[[package]]',
    'name = "hyper"',
    'version = "1.0.0-rc.4+build.2026"',
    '',
    '[[package]]',
    'name = "openssl_sys"',
    'version = "0.9.100-0.alpha1"',
    '',
    '[[package]]',
    'name = "ring"',
    'version = "0.17.0-beta.10"',
    '',
    '[metadata]',
    'checksum = "ignored"',
  ].join('\n') + '\n';

  const parsedCargo = parseCargoLock(cargoPrerelease);
  assert.deepStrictEqual(
    parsedCargo.map((d) => `${d.name}@${d.version}`),
    [
      'tokio@1.35.0-alpha.2',
      'hyper@1.0.0-rc.4+build.2026',
      'openssl_sys@0.9.100-0.alpha1',
      'ring@0.17.0-beta.10',
    ]
  );

  // Prerelease comparison invariants (SemVer 2.0.0 + PEP 440)
  assert.strictEqual(compareVersions('1.35.0-alpha.2', '1.35.0-alpha.10'), -1);
  assert.strictEqual(compareVersions('1.35.0-alpha.10', '1.35.0-beta.1'), -1);
  assert.strictEqual(compareVersions('1.0.0-rc.4+build.2026', '1.0.0-rc.4'), 0);
  assert.strictEqual(compareVersions('1.0.0-rc.4+build.2026', '1.0.0'), -1);
  assert.strictEqual(compareVersions('0.9.100-0.alpha1', '0.9.100-0.alpha2'), -1);
  assert.strictEqual(compareVersions('0.17.0-beta.2', '0.17.0-beta.10'), -1);
  assert.strictEqual(compareVersions('2.0.0rc1', '2.0.0'), -1);

  // Prerelease range matching
  const preRange = { ranges: [{ type: 'SEMVER', events: [{ introduced: '1.35.0-alpha.1' }, { fixed: '1.35.0-rc.1' }] }] };
  assert.strictEqual(isVersionAffected('1.35.0-alpha.2', preRange).affected, true);
  assert.strictEqual(isVersionAffected('1.35.0-rc.1', preRange).affected, false);
  assert.strictEqual(isVersionAffected('1.35.0', preRange).affected, false);

  // 5. Python requirements.txt with extras, whitespace, environment markers, continuations, hashes, and wildcards
  const reqTxt = [
    '# Leading comment',
    '-r base.txt',
    '--index-url https://pypi.org/simple',
    '-e ./local-pkg',
    'requests[security,socks]==2.31.0 ; python_version >= "3.8" and sys_platform != "win32" # inline comment',
    'httpx [http2, brotli] == 0.27.0 ; os_name == "posix"',
    'cryptography[ssh]==41.0.3;platform_system=="Linux"',
    'urllib3===1.26.18 --hash=sha256:abcdef0123456789',
    'Django[argon2] \\',
    '    ==4.2.7 \\',
    '    --hash=sha256:1111222233334444 \\',
    '    ; python_version >= "3.10"',
    'PyYAML==6.0.1rc1 ; extra == "dev"',
    'wildcard-pkg==2.31.*',
    'unpinned-pkg>=1.0.0',
    'git+https://github.com/org/repo.git@main#egg=fromgit',
  ].join('\n') + '\n';

  const parsedPy = parseRequirementsTxt(reqTxt);
  assert.deepStrictEqual(
    parsedPy.map((d) => `${d.name}@${d.version}`),
    [
      'requests@2.31.0',
      'httpx@0.27.0',
      'cryptography@41.0.3',
      'urllib3@1.26.18',
      'Django@4.2.7',
      'PyYAML@6.0.1rc1',
    ]
  );

  // 6. End-to-end offline CVE matching across npm v1 alias, Cargo prerelease, and Python extras+markers
  const repoDir = makeTmpDir('nb-cve-multiformat-');
  const crewDir = makeTmpDir('nb-cve-multiformat-crew-');
  const cfgHome = makeTmpDir('nb-cve-multiformat-xdg-');
  const env = { ...process.env, CREW_CONFIG_DIR: crewDir, XDG_CONFIG_HOME: cfgHome };

  try {
    fs.writeFileSync(path.join(repoDir, 'package-lock.json'), lockV1, 'utf8');
    fs.writeFileSync(path.join(repoDir, 'Cargo.lock'), cargoPrerelease, 'utf8');
    fs.writeFileSync(path.join(repoDir, 'requirements.txt'), reqTxt, 'utf8');

    const advJsonl = [
      JSON.stringify({
        id: 'GHSA-npm-v1-alias',
        aliases: ['CVE-2026-3001'],
        summary: 'Lodash alias vuln',
        database_specific: { severity: 'HIGH' },
        affected: [{ package: { ecosystem: 'npm', name: 'lodash' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }] }],
      }),
      JSON.stringify({
        id: 'RUSTSEC-2026-PRE',
        aliases: ['CVE-2026-3002'],
        summary: 'Tokio prerelease vuln',
        database_specific: { severity: 'HIGH' },
        affected: [{ package: { ecosystem: 'crates.io', name: 'tokio' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '1.35.0-alpha.1' }, { fixed: '1.35.0-rc.1' }] }] }],
      }),
      JSON.stringify({
        id: 'OSV-2026-PY-CONT',
        aliases: ['CVE-2026-3003'],
        summary: 'Django multi-line continuation vuln',
        database_specific: { severity: 'MEDIUM' },
        affected: [{ package: { ecosystem: 'PyPI', name: 'django' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '4.2.0' }, { fixed: '4.2.8' }] }] }],
      }),
    ].join('\n') + '\n';

    writeDatasetWithManifest(crewDir, DATASET_OSV_RUSTSEC, '2026-12-07', { 'advisories.jsonl': advJsonl });

    const res = runCveCheck(repoDir, {}, { env, cwd: repoDir });
    assert.strictEqual(res.exitCode, 0);
    assert.strictEqual(res.payload.summary.total, 3);
    assert.deepStrictEqual(
      res.payload.findings.map((f) => `${f.id}:${f.package}@${f.installedVersion}`).sort(),
      [
        'GHSA-npm-v1-alias:lodash@4.17.20',
        'OSV-2026-PY-CONT:Django@4.2.7',
        'RUSTSEC-2026-PRE:tokio@1.35.0-alpha.2',
      ]
    );
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(crewDir, { recursive: true, force: true });
    fs.rmSync(cfgHome, { recursive: true, force: true });
  }
});
