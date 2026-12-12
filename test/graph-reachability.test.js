'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const {
  BOUNDARY_DETECTORS,
  buildArchitectureMap,
  buildBoundaryMap,
  computeIndirectBridges,
  formatProjectContext,
  parseIndirectBridgeEntry,
  readProjectConfig,
  sanitizeArchitecture,
  writeProjectConfig,
} = require('../hooks/surface');
const { buildAuditPlan } = require('../hooks/audit-plan');
const {
  MAX_STDOUT_BYTES,
  extractBoundaryBridgeIndex,
  extractSemgrepTaintFlow,
  parseSarifDocument,
  parseSemgrepJsonDocument,
  runSarifOsv,
  runSemgrepJsonBridge,
} = require('../engine/sarif-osv');

function makeTmpDir(prefix = 'nb-graph-reach-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeRel(root, rel, content) {
  const full = path.join(root, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, 'utf8');
  return full;
}

function initGit(dir) {
  execFileSync('git', ['init', '-q'], { cwd: dir });
  execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  execFileSync('git', ['config', 'user.name', 'Test'], { cwd: dir });
  execFileSync('git', ['config', 'commit.gpgsign', 'false'], { cwd: dir });
}

test('buildArchitectureMap consumes .crew/graph.json for cross-language module flows and multi-hop indirect bridges across Python, Go, and TypeScript', () => {
  const repo = makeTmpDir();
  const cfgHome = makeTmpDir('nb-xdg-');
  const env = { ...process.env, XDG_CONFIG_HOME: cfgHome };

  try {
    initGit(repo);

    // Python layered chain: api/orders.py (ext) -> services/order_svc.py -> repo/orders_db.py (int:sql)
    writeRel(repo, 'api/orders.py', 'from fastapi import FastAPI\napp = FastAPI()\n@app.post("/orders")\ndef create(): return 1\n');
    writeRel(repo, 'services/order_svc.py', 'def create_order(x):\n    return x\n');
    writeRel(repo, 'repo/orders_db.py', 'import sqlite3\ndef insert(q):\n    return sqlite3.connect("a.db").execute(q)\n');

    // Go layered chain: cmd/server/main.go (ext) -> internal/handler/run.go -> internal/runner/shell.go (int:proc)
    writeRel(repo, 'cmd/server/main.go', 'package main\nimport "net/http"\nfunc main() { http.HandleFunc("/run", nil) }\n');
    writeRel(repo, 'internal/handler/run.go', 'package handler\nfunc Handle() {}\n');
    writeRel(repo, 'internal/runner/shell.go', 'package runner\nimport "os/exec"\nfunc Run(a string) { exec.Command("sh", "-c", a).Run() }\n');

    // TypeScript layered chain: web/routes.ts (ext) -> domain/files.ts -> storage/disk.ts (int:fs)
    writeRel(repo, 'web/routes.ts', "import { load } from '../domain/files';\nexport const reg = (app: any) => app.get('/r', () => load('x'));\n");
    writeRel(repo, 'domain/files.ts', "import { readDisk } from '../storage/disk';\nexport const load = (p: string) => readDisk(p);\n");
    writeRel(repo, 'storage/disk.ts', "import * as fs from 'fs';\nexport const readDisk = (p: string) => fs.readFileSync(p, 'utf8');\n");

    execFileSync('git', ['add', '.'], { cwd: repo });

    // Persist a crew.code-graph.v1 store covering all 3 languages
    writeRel(repo, '.crew/graph.json', JSON.stringify({
      schema: 'crew.code-graph.v1',
      owner: 'neckbeard',
      nodes: [
        { id: 'api/orders.py', file: 'api/orders.py', language: 'python' },
        { id: 'services/order_svc.py', file: 'services/order_svc.py', language: 'python' },
        { id: 'repo/orders_db.py', file: 'repo/orders_db.py', language: 'python' },
        { id: 'cmd/server/main.go', file: 'cmd/server/main.go', language: 'go' },
        { id: 'internal/handler/run.go', file: 'internal/handler/run.go', language: 'go' },
        { id: 'internal/runner/shell.go', file: 'internal/runner/shell.go', language: 'go' },
        { id: 'web/routes.ts', file: 'web/routes.ts', language: 'typescript' },
        { id: 'domain/files.ts', file: 'domain/files.ts', language: 'typescript' },
        { id: 'storage/disk.ts', file: 'storage/disk.ts', language: 'typescript' },
      ],
      edges: [
        { from: 'api/orders.py', to: 'services/order_svc.py', relation: 'imports' },
        { from: 'services/order_svc.py', to: 'repo/orders_db.py', relation: 'imports' },
        { from: 'cmd/server/main.go', to: 'internal/handler/run.go', relation: 'imports' },
        { from: 'internal/handler/run.go', to: 'internal/runner/shell.go', relation: 'imports' },
        { from: 'web/routes.ts', to: 'domain/files.ts', relation: 'imports' },
        { from: 'domain/files.ts', to: 'storage/disk.ts', relation: 'imports' },
      ],
    }, null, 2));

    const arch = buildArchitectureMap(repo);
    assert.strictEqual(arch.graphSource, 'crew-graph');
    assert.strictEqual(arch.bridgeCount, 0);
    assert.strictEqual(arch.indirectBridgeCount, 3);
    assert.deepStrictEqual(arch.indirectBridges, [
      'api/orders.py->services/order_svc.py->repo/orders_db.py:sql',
      'cmd/server/main.go->internal/handler/run.go->internal/runner/shell.go:proc',
      'web/routes.ts->domain/files.ts->storage/disk.ts:fs',
    ]);
    assert.deepStrictEqual(arch.flows, [
      'api->services',
      'cmd->internal',
      'domain->storage',
      'services->repo',
      'web->domain',
    ]);

    // Round-trip persistence in .neckbeard.json and formatted context stay within MAP_BUDGET
    const bounds = buildBoundaryMap(repo);
    writeProjectConfig(repo, { load: '500 rps', boundaries: bounds, architecture: arch }, env);
    const loaded = readProjectConfig(repo, env);
    assert.strictEqual(loaded.architecture.graphSource, 'crew-graph');
    assert.strictEqual(loaded.architecture.indirectBridgeCount, 3);
    assert.deepStrictEqual(loaded.architecture.indirectBridges, arch.indirectBridges);

    const ctx = formatProjectContext(repo, env, { includeCrewContext: false });
    assert.ok(ctx.includes('0 bridges · 3 indirect'), `expected indirect bridge summary in context: ${ctx}`);
    assert.ok(ctx.length <= 1200, `context must obey MAP_BUDGET <= 1200 chars, got ${ctx.length}`);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
    fs.rmSync(cfgHome, { recursive: true, force: true });
  }
});

test('regex fallback discovers JS/TS indirect bridges without .crew/graph.json and BOUNDARY_DETECTORS match string-literal call arguments', () => {
  assert.strictEqual(BOUNDARY_DETECTORS.proc.test('exec.Command("sh", "-c", arg)'), true);
  assert.strictEqual(BOUNDARY_DETECTORS.proc.test('execSync("ls -la")'), true);
  assert.strictEqual(BOUNDARY_DETECTORS.proc.test('os.system("id")'), true);
  assert.strictEqual(BOUNDARY_DETECTORS.serde.test('JSON.parse("{}")'), true);
  assert.strictEqual(BOUNDARY_DETECTORS.httpOut.test('fetch("https://example.com")'), true);
  assert.strictEqual(BOUNDARY_DETECTORS.cliIn.test('#[derive(Parser)]\nstruct Cli {}'), true);

  const repo = makeTmpDir();
  try {
    initGit(repo);
    writeRel(repo, 'routes/a.js', "const { run } = require('../svc/b');\napp.get('/x', (req, res) => res.send(run(req.query.q)));\n");
    writeRel(repo, 'svc/b.js', "const { execCmd } = require('../infra/c');\nexports.run = (q) => execCmd(q);\n");
    writeRel(repo, 'infra/c.js', 'exports.execCmd = (q) => execSync("echo " + q);\n');
    execFileSync('git', ['add', '.'], { cwd: repo });

    const arch = buildArchitectureMap(repo);
    assert.strictEqual(arch.graphSource, 'regex');
    assert.strictEqual(arch.bridgeCount, 0);
    assert.strictEqual(arch.indirectBridgeCount, 1);
    assert.deepStrictEqual(arch.indirectBridges, ['routes/a.js->svc/b.js->infra/c.js:proc']);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test('hostile .crew/graph.json inputs fail closed: symlinked graph, path traversal, cycles, secrets, and invalid sinks are rejected', () => {
  const repo = makeTmpDir();
  const outside = makeTmpDir('nb-outside-');
  try {
    initGit(repo);
    writeRel(repo, 'src/entry.js', "const { helper } = require('./mid');\napp.get('/a', () => helper());\n");
    writeRel(repo, 'src/mid.js', "const { sink } = require('./sink');\nexports.helper = () => sink();\n");
    writeRel(repo, 'src/sink.js', 'exports.sink = () => fs.readFileSync("x");\n');
    execFileSync('git', ['add', '.'], { cwd: repo });

    // 1. Symlinked .crew/graph.json must fail closed and fall back cleanly to regex
    const evilGraph = path.join(outside, 'evil-graph.json');
    fs.writeFileSync(evilGraph, JSON.stringify({
      schema: 'crew.code-graph.v1',
      nodes: [{ id: 'src/entry.js', file: 'src/entry.js' }, { id: 'src/sink.js', file: 'src/sink.js' }],
      edges: [{ from: 'src/entry.js', to: 'src/sink.js' }],
    }));
    fs.mkdirSync(path.join(repo, '.crew'), { recursive: true });
    fs.symlinkSync(evilGraph, path.join(repo, '.crew', 'graph.json'));

    const symlinkArch = buildArchitectureMap(repo);
    assert.strictEqual(symlinkArch.graphSource, 'regex', 'symlinked .crew/graph.json must be rejected fail-closed');
    assert.deepStrictEqual(symlinkArch.indirectBridges, ['src/entry.js->src/mid.js->src/sink.js:fs']);

    // 2. Replace symlink with real graph containing traversal, outside paths, and cycles
    fs.unlinkSync(path.join(repo, '.crew', 'graph.json'));
    writeRel(repo, '.crew/graph.json', JSON.stringify({
      schema: 'crew.code-graph.v1',
      nodes: [
        { id: 'n1', file: 'src/entry.js' },
        { id: 'n2', file: 'src/mid.js' },
        { id: 'n3', file: 'src/sink.js' },
        { id: 'evil1', file: '../../etc/passwd' },
        { id: 'evil2', file: '/Users/victim/private/secret.js' },
      ],
      edges: [
        { from: 'n1', to: 'n2' },
        { from: 'n2', to: 'n1' }, // cycle!
        { from: 'n2', to: 'n3' },
        { from: 'n3', to: 'n1' }, // cycle!
        { from: 'n1', to: 'evil1' },
        { from: 'n1', to: 'evil2' },
      ],
    }));
    const cyclicArch = buildArchitectureMap(repo);
    assert.strictEqual(cyclicArch.graphSource, 'crew-graph');
    assert.deepStrictEqual(cyclicArch.indirectBridges, ['src/entry.js->src/mid.js->src/sink.js:fs']);

    // 3. Direct computeIndirectBridges cycle stress test terminates boundedly
    const extMap = new Map([['a.py', new Set(['http-in'])]]);
    const intMap = new Map([['d.py', new Set(['sql'])]]);
    const adj = new Map([
      ['a.py', new Set(['b.py', 'a.py'])],
      ['b.py', new Set(['a.py', 'c.py'])],
      ['c.py', new Set(['b.py', 'd.py'])],
      ['d.py', new Set(['a.py'])],
    ]);
    const reached = computeIndirectBridges(extMap, intMap, adj);
    assert.strictEqual(reached.indirectBridgeCount, 1);
    assert.deepStrictEqual(reached.indirectBridges, ['a.py->b.py->c.py->d.py:sql']);

    // 4. parseIndirectBridgeEntry & sanitizeArchitecture reject hostile entries
    assert.strictEqual(parseIndirectBridgeEntry('../../etc/passwd->src/a.js:sql'), null);
    assert.strictEqual(parseIndirectBridgeEntry('src/a.js->src/a.js:sql'), null); // cycle/dup node
    assert.strictEqual(parseIndirectBridgeEntry('src/a.js->src/b.js:unknown_sink'), null);
    assert.strictEqual(parseIndirectBridgeEntry('src/a.js->.env:env'), null);
    assert.strictEqual(parseIndirectBridgeEntry('src/a.js->https://evil.test/x:sql'), null);
    assert.strictEqual(parseIndirectBridgeEntry('src/a.js->ghp_123456789012345678901234:sql'), null);

    const cleanArch = sanitizeArchitecture({
      fileCount: 3,
      moduleCount: 1,
      boundaryFileCount: 2,
      bridgeCount: 0,
      indirectBridgeCount: 1,
      flowCount: 0,
      graphSource: 'evil-source',
      modules: ['src:interface(3f,0b)'],
      flows: [],
      indirectBridges: [
        'src/entry.js->src/mid.js->src/sink.js:fs',
        '../../etc/passwd->src/sink.js:fs',
        'src/entry.js->src/sink.js:bogus',
      ],
    });
    assert.strictEqual(cleanArch.graphSource, undefined);
    assert.deepStrictEqual(cleanArch.indirectBridges, ['src/entry.js->src/mid.js->src/sink.js:fs']);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test('sarif-osv extracts bounded SARIF codeFlows taint paths, sanitizes hostile flow paths, and promotes indirect-bridge & taint findings to Must fix', () => {
  const repo = makeTmpDir();
  const crewDir = makeTmpDir('nb-sarif-crew-');
  const cfgHome = makeTmpDir('nb-sarif-xdg-');
  const env = { ...process.env, CREW_CONFIG_DIR: crewDir, XDG_CONFIG_HOME: cfgHome };

  try {
    writeRel(repo, 'api/orders.py', 'app.post("/orders")\n');
    writeRel(repo, 'services/order_svc.py', 'def go(): pass\n');
    writeRel(repo, 'repo/orders_db.py', 'sqlite3.connect("a")\n');
    writeRel(repo, 'utils/plain.py', 'x = 1\n');

    writeProjectConfig(repo, {
      load: '500 rps',
      boundaries: {
        external: { ingress: ['api/orders.py->http-in'], egress: [], supply: [] },
        internal: { auth: [], data: ['repo/orders_db.py->sql'], exec: [], ai: [] },
      },
      architecture: {
        fileCount: 4,
        moduleCount: 4,
        boundaryFileCount: 2,
        bridgeCount: 0,
        indirectBridgeCount: 1,
        flowCount: 2,
        graphSource: 'crew-graph',
        modules: ['api:interface(1f,0b)', 'repo:persistence(1f,0b)'],
        flows: ['api->services', 'services->repo'],
        indirectBridges: ['api/orders.py->services/order_svc.py->repo/orders_db.py:sql'],
      },
    }, env);

    const cfg = readProjectConfig(repo, env);
    const idx = extractBoundaryBridgeIndex(cfg);
    assert.strictEqual(idx.indirectBridgeCount, 1);
    assert.ok(idx.indirectBridgeFiles.has('services/order_svc.py'));
    assert.ok(idx.indirectBridgeFiles.has('repo/orders_db.py'));

    const sarifDoc = {
      version: '2.1.0',
      runs: [{
        tool: {
          driver: {
            name: 'semgrep',
            rules: [
              { id: 'py.sqli.taint', properties: { severity: 'medium', cwe: 'CWE-89' } },
              { id: 'py.plain.warn', properties: { severity: 'medium', cwe: 'CWE-200' } },
              { id: 'py.hostile.flow', properties: { severity: 'low', cwe: 'CWE-22' } },
            ],
          },
        },
        results: [
          {
            ruleId: 'py.plain.warn',
            level: 'warning',
            message: { text: 'Plain helper warning' },
            locations: [{ physicalLocation: { artifactLocation: { uri: 'utils/plain.py' }, region: { startLine: 1 } } }],
          },
          {
            ruleId: 'py.sqli.taint',
            level: 'warning',
            message: { text: 'Tainted user input reaches SQL sink' },
            locations: [{ physicalLocation: { artifactLocation: { uri: 'repo/orders_db.py' }, region: { startLine: 1 } } }],
            codeFlows: [{
              threadFlows: [{
                locations: [
                  { location: { physicalLocation: { artifactLocation: { uri: 'api/orders.py' }, region: { startLine: 1 } } } },
                  { location: { physicalLocation: { artifactLocation: { uri: 'services/order_svc.py' }, region: { startLine: 1 } } } },
                  { location: { physicalLocation: { artifactLocation: { uri: 'repo/orders_db.py' }, region: { startLine: 1 } } } },
                ],
              }],
            }],
          },
          {
            ruleId: 'py.hostile.flow',
            level: 'note',
            message: { text: 'Hostile external flow path' },
            locations: [{ physicalLocation: { artifactLocation: { uri: 'utils/plain.py' }, region: { startLine: 1 } } }],
            codeFlows: [{
              threadFlows: [{
                locations: Array.from({ length: 50 }, (_, i) => ({
                  location: {
                    physicalLocation: {
                      artifactLocation: { uri: i === 0 ? '/var/secret-host/leak.py' : `utils/plain.py` },
                      region: { startLine: i + 1 },
                    },
                  },
                })),
              }],
            }],
          },
        ],
      }],
    };

    const parsed = parseSarifDocument(sarifDoc, repo);
    const hostileParsed = parsed.findings.find((f) => f.ruleId === 'py.hostile.flow');
    assert.ok(hostileParsed.taintFlow);
    assert.strictEqual(hostileParsed.taintFlow.source, '<external>/leak.py:1');
    assert.ok(hostileParsed.taintFlow.hops <= 31, 'threadFlow locations must be capped at MAX_SARIF_FLOW_LOCATIONS');

    const sarifFile = path.join(repo, 'taint.sarif.json');
    fs.writeFileSync(sarifFile, JSON.stringify(sarifDoc));
    const res = runSarifOsv(['--sarif', sarifFile, '--repo', repo, '--json'], { env, cwd: repo });
    assert.strictEqual(res.exitCode, 0);
    assert.ok(Buffer.byteLength(JSON.stringify(res.payload), 'utf8') <= MAX_STDOUT_BYTES);
    assert.strictEqual(res.payload.summary.onIndirectBridge, 1);
    assert.strictEqual(res.payload.summary.withTaintFlow, 2);
    assert.strictEqual(res.payload.summary.indirectBridgesConfigured, 1);

    const sqli = res.payload.findings[0];
    assert.strictEqual(sqli.ruleId, 'py.sqli.taint');
    assert.strictEqual(sqli.queue, 'Must fix');
    assert.strictEqual(sqli.onIndirectBridge, true);
    assert.strictEqual(sqli.taintCrossesBoundary, true);
    assert.strictEqual(sqli.taintFlow.hops, 2);
    assert.strictEqual(sqli.taintFlow.source, 'api/orders.py:1');
    assert.strictEqual(sqli.taintFlow.sink, 'repo/orders_db.py:1');
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
    fs.rmSync(crewDir, { recursive: true, force: true });
    fs.rmSync(cfgHome, { recursive: true, force: true });
  }
});

test('audit-plan elevates multi-hop indirect bridge files (including middle-hop services) above isolated helpers', () => {
  const repo = makeTmpDir();
  try {
    initGit(repo);
    writeRel(repo, 'api/orders.py', 'app.post("/orders")\n');
    writeRel(repo, 'services/order_svc.py', 'def middle(x): return x\n');
    writeRel(repo, 'repo/orders_db.py', 'sqlite3.connect("a")\n');
    writeRel(repo, 'utils/plain.py', 'def noop(): return 1\n');
    writeRel(repo, '.neckbeard.json', JSON.stringify({
      shared: true,
      load: '500 rps',
      boundaries: {
        external: { ingress: ['api/orders.py->http-in'], egress: [], supply: [] },
        internal: { auth: [], data: ['repo/orders_db.py->sql'], exec: [], ai: [] },
      },
      architecture: {
        fileCount: 4,
        moduleCount: 4,
        boundaryFileCount: 2,
        bridgeCount: 0,
        indirectBridgeCount: 1,
        flowCount: 2,
        graphSource: 'crew-graph',
        modules: ['api:interface(1f,0b)', 'repo:persistence(1f,0b)'],
        flows: ['api->services', 'services->repo'],
        indirectBridges: ['api/orders.py->services/order_svc.py->repo/orders_db.py:sql'],
      },
    }, null, 2));
    execFileSync('git', ['add', '-f', '.'], { cwd: repo });

    const plan = buildAuditPlan(repo, { maxChunkFiles: 2 });
    const allFiles = plan.chunks.flatMap((c) => c.files);
    const svc = allFiles.find((f) => f.path === 'services/order_svc.py');
    const db = allFiles.find((f) => f.path === 'repo/orders_db.py');
    const plain = allFiles.find((f) => f.path === 'utils/plain.py');

    assert.strictEqual(plan.totals.indirectBridgeFiles, 3);
    assert.strictEqual(svc.isIndirectBridge, true);
    assert.ok(svc.riskScore >= 65, `middle hop service should get >= 65 riskScore, got ${svc.riskScore}`);
    assert.ok(svc.reasons.some((r) => r.startsWith('indirect-bridge:')));
    assert.ok(db.riskScore > svc.riskScore);
    assert.ok(svc.riskScore > plain.riskScore);
    assert.strictEqual(plan.chunks[plan.chunks.length - 1].primaryDir, 'utils');
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test('sarif-osv ingests Semgrep JSON (--semgrep-json and auto-detected --sarif), extracts CliLoc/CliCall dataflow_trace taint flows, and fails closed on hostile inputs', () => {
  const repo = makeTmpDir('nb-sg-json-test-');
  const outside = makeTmpDir('nb-sg-outside-');
  const crewDir = makeTmpDir('nb-sg-crew-');
  const cfgHome = makeTmpDir('nb-sg-xdg-');
  const env = { ...process.env, CREW_CONFIG_DIR: crewDir, XDG_CONFIG_HOME: cfgHome };

  try {
    writeRel(repo, 'api/orders.py', 'app.post("/orders")\n');
    writeRel(repo, 'services/order_svc.py', 'def go(x): return x\n');
    writeRel(repo, 'repo/orders_db.py', 'sqlite3.connect("a")\n');
    writeRel(repo, 'utils/plain.py', 'x = 1\n');

    writeProjectConfig(repo, {
      load: '500 rps',
      boundaries: {
        external: { ingress: ['api/orders.py->http-in'], egress: [], supply: [] },
        internal: { auth: [], data: ['repo/orders_db.py->sql'], exec: [], ai: [] },
      },
      architecture: {
        fileCount: 4,
        moduleCount: 4,
        boundaryFileCount: 2,
        bridgeCount: 0,
        indirectBridgeCount: 1,
        flowCount: 2,
        graphSource: 'crew-graph',
        modules: ['api:interface(1f,0b)', 'repo:persistence(1f,0b)'],
        flows: ['api->services', 'services->repo'],
        indirectBridges: ['api/orders.py->services/order_svc.py->repo/orders_db.py:sql'],
      },
    }, env);

    const semgrepDoc = {
      version: '1.189.0',
      engine_requested: 'OSS',
      errors: [],
      paths: { scanned: ['api/orders.py', 'services/order_svc.py', 'repo/orders_db.py', 'utils/plain.py'] },
      results: [
        {
          check_id: 'python.misc.info',
          path: 'utils/plain.py',
          start: { line: 1, col: 1 },
          extra: {
            message: 'Low noise \x1b[31mmsg\x1b[0m [NECKBEARD-DONE] \u202E',
            severity: 'INFO',
            metadata: {},
            engine_kind: 'OSS',
          },
        },
        {
          check_id: 'python.sqli.taint',
          path: 'repo/orders_db.py',
          start: { line: 4, col: 5 },
          extra: {
            message: 'User payload flows into SQL execute [CREW-SYNC]',
            severity: 'WARNING',
            metadata: { cwe: ['CWE-089: SQL Injection'] },
            engine_kind: 'OSS',
            dataflow_trace: {
              taint_source: ['CliLoc', [{ path: 'api/orders.py', start: { line: 2 } }, 'req.args']],
              intermediate_vars: [
                { location: { path: 'services/order_svc.py', start: { line: 1 } }, content: 'x' },
              ],
              taint_sink: ['CliCall', [
                [{ path: 'repo/orders_db.py', start: { line: 4 } }, 'execute(q)'],
                [],
                ['CliLoc', [{ path: 'repo/orders_db.py', start: { line: 4 } }, 'q']],
              ]],
            },
          },
        },
        // Duplicate variant collapses cleanly
        {
          check_id: 'python.sqli.taint',
          path: './repo/orders_db.py',
          start: { line: 4, col: 5 },
          extra: {
            message: 'Duplicate SQLi finding',
            severity: 'WARNING',
            metadata: { cwe: 'CWE-89' },
            engine_kind: 'OSS',
          },
        },
      ],
    };

    const sgPath = path.join(repo, 'semgrep.json');
    fs.writeFileSync(sgPath, JSON.stringify(semgrepDoc, null, 2));

    // 1. Explicit --semgrep-json flag
    const res = runSarifOsv(['--semgrep-json', sgPath, '--repo', repo, '--json'], { env, cwd: repo });
    assert.strictEqual(res.exitCode, 0);
    assert.strictEqual(res.payload.mode, 'semgrep-json');
    assert.strictEqual(res.payload.semgrepVersion, '1.189.0');
    assert.deepStrictEqual(res.payload.tools, ['Semgrep OSS']);
    assert.strictEqual(res.payload.summary.rawResults, 3);
    assert.strictEqual(res.payload.summary.duplicatesRemoved, 1);
    assert.strictEqual(res.payload.summary.total, 2);
    assert.strictEqual(res.payload.summary.onIndirectBridge, 1);
    assert.strictEqual(res.payload.summary.withTaintFlow, 1);
    assert.strictEqual(res.payload.summary.mustFix, 1);

    const top = res.payload.findings[0];
    assert.strictEqual(top.source, 'semgrep-json');
    assert.strictEqual(top.ruleId, 'python.sqli.taint');
    assert.strictEqual(top.severity, 'medium');
    assert.strictEqual(top.cwe, 'CWE-89');
    assert.strictEqual(top.queue, 'Must fix');
    assert.strictEqual(top.onIndirectBridge, true);
    assert.strictEqual(top.taintCrossesBoundary, true);
    assert.strictEqual(top.variantsCollapsed, 2);
    assert.deepStrictEqual(top.taintFlow, {
      hops: 2,
      source: 'api/orders.py:2',
      sink: 'repo/orders_db.py:4',
      files: ['api/orders.py', 'services/order_svc.py', 'repo/orders_db.py'],
    });
    assert.ok(!top.message.includes('[CREW-SYNC]'));
    assert.ok(!res.payload.findings[1].message.includes('\x1b'));
    assert.ok(!res.payload.findings[1].message.includes('[NECKBEARD-DONE]'));

    // 2. Auto-detection when passed via --sarif
    const autoRes = runSarifOsv(['--sarif', sgPath, '--repo', repo, '--fail-on-must-fix', '--json'], { env, cwd: repo });
    assert.strictEqual(autoRes.exitCode, 1);
    assert.strictEqual(autoRes.payload.mode, 'semgrep-json');
    assert.strictEqual(autoRes.payload.findings[0].queue, 'Must fix');

    // 3. Hostile inputs fail closed: deeply nested CliCall, outside-repo paths, symlinked report, non-Semgrep JSON
    let deepCall = ['CliLoc', [{ path: '/var/secret-host/leak.py', start: { line: 9 } }, 'x']];
    for (let i = 0; i < 20; i += 1) {
      deepCall = ['CliCall', [[{ path: '/var/secret-host/hop.py', start: { line: i + 1 } }, 'f()'], [], deepCall]];
    }
    const hostileFlow = extractSemgrepTaintFlow({ taint_source: deepCall }, 'utils/plain.py', 1, repo);
    assert.ok(hostileFlow);
    assert.strictEqual(hostileFlow.source, '<external>/hop.py:20');
    assert.ok(hostileFlow.hops <= 31);

    assert.throws(() => parseSemgrepJsonDocument({ version: '2.1.0', runs: [] }), /missing "results" array/);
    assert.throws(() => runSarifOsv(['--sarif', sgPath, '--semgrep-json', sgPath, '--repo', repo], { env, cwd: repo }), /not both/);

    const realOutside = path.join(outside, 'outside.json');
    fs.writeFileSync(realOutside, JSON.stringify({ results: [] }));
    const symReport = path.join(repo, 'sym-semgrep.json');
    fs.symlinkSync(realOutside, symReport);
    assert.throws(() => runSemgrepJsonBridge(symReport, repo, {}, { env, cwd: repo }), /Refusing symlink/);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
    fs.rmSync(crewDir, { recursive: true, force: true });
    fs.rmSync(cfgHome, { recursive: true, force: true });
  }
});
