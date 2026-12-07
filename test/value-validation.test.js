'use strict';
// Tier 3 Value-Validation Benchmark Suite for NeckBeard:
// 1. >= 95% context-byte compression on scan/gate summaries (gate-scan, sarif-osv, risk-diff).
// 2. Precision & recall corpus test (>= 0.90 precision and >= 0.90 recall across all 7 gate rules
//    using 28 planted true positives and 28 clean benign controls).
// 3. 500-file scan latency SLA < 1500 ms.
// 4. KEV + [ext]->[int] bridge top-K prioritization ranking active KEVs ahead of lower-severity noise.

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const GATE_SCAN_PATH = path.join(__dirname, '..', 'engine', 'gate-scan.js');
const SARIF_OSV_PATH = path.join(__dirname, '..', 'engine', 'sarif-osv.js');
const RISK_DIFF_PATH = path.join(__dirname, '..', 'engine', 'risk-diff.js');

const {
  GATE_RULES,
  MAX_STDOUT_BYTES,
  runGateScan,
} = require('../engine/gate-scan');
const {
  DATASET_OSV_RUSTSEC,
  DATASET_CISA_KEV_EPSS,
  capCompactJson: capSarifJson,
  runSarifBridge,
  runCveCheck,
} = require('../engine/sarif-osv');
const { writeProjectConfig } = require('../hooks/surface');

function makeTmpDir(prefix = 'nb-tier3-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function sha256Hex(content) {
  return crypto.createHash('sha256').update(content, 'utf8').digest('hex');
}

function writeDatasetWithManifest(crewConfigDir, datasetName, version, filesMap) {
  const dsDir = path.join(crewConfigDir, 'datasets', datasetName);
  fs.mkdirSync(dsDir, { recursive: true });
  const files = [];
  for (const [relName, content] of Object.entries(filesMap)) {
    const fullPath = path.join(dsDir, relName);
    fs.mkdirSync(path.dirname(fullPath), { recursive: true });
    fs.writeFileSync(fullPath, content, 'utf8');
    files.push({ path: relName, sha256: sha256Hex(content) });
  }
  fs.writeFileSync(
    path.join(dsDir, 'current.json'),
    JSON.stringify({ version, files }, null, 2) + '\n',
    'utf8'
  );
  return dsDir;
}

test('Tier 3.1: >= 95% context-byte compression on gate-scan, sarif-osv, and risk-diff summaries', () => {
  const repoDir = makeTmpDir('nb-t3-compress-');
  const crewDir = makeTmpDir('nb-t3-compress-crew-');
  const cfgHome = makeTmpDir('nb-t3-compress-xdg-');
  const env = { ...process.env, CREW_CONFIG_DIR: crewDir, XDG_CONFIG_HOME: cfgHome };

  try {
    fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });

    // 1. gate-scan: 80 realistic source files (~320 KiB source, 480 planted findings -> ~220 KiB full report)
    const padBlock = Array.from(
      { length: 40 },
      (_, j) => `function helper_${j}(x) { return x * ${j + 1} + "benign_padding_payload_segment"; }`
    ).join('\n');

    for (let i = 0; i < 80; i += 1) {
      const sinks = Array.from(
        { length: 6 },
        (_, k) => `function sink_${i}_${k}(el, payload) { el.innerHTML = payload + "_item_${i}_${k}_${'v'.repeat(30)}"; }`
      ).join('\n');
      fs.writeFileSync(
        path.join(repoDir, 'src', `module_${String(i).padStart(3, '0')}.js`),
        `${padBlock}\n${sinks}\n`,
        'utf8'
      );
    }

    const gateCli = spawnSync(
      process.execPath,
      [GATE_SCAN_PATH, '--repo', repoDir, '--pure-node', '--json'],
      { cwd: repoDir, env, encoding: 'utf8', timeout: 20000 }
    );
    assert.strictEqual(gateCli.status, 0, `gate-scan failed: ${gateCli.stderr}`);
    const gateStdoutBytes = Buffer.byteLength(gateCli.stdout, 'utf8');
    assert.ok(gateStdoutBytes <= MAX_STDOUT_BYTES, `gate-scan stdout must be <= ${MAX_STDOUT_BYTES}B, got ${gateStdoutBytes}B`);

    const gateCompact = JSON.parse(gateCli.stdout);
    assert.strictEqual(gateCompact.truncated, true);
    assert.ok(gateCompact.summary.bytesScanned >= 250 * 1024, `expected >= 250 KiB scanned, got ${gateCompact.summary.bytesScanned}`);
    const gateFullDiskBytes = fs.statSync(path.join(repoDir, gateCompact.fullReport)).size;
    assert.ok(gateFullDiskBytes >= 180 * 1024, `expected >= 180 KiB full report, got ${gateFullDiskBytes}`);

    const gateSourceCompression = 1 - gateStdoutBytes / gateCompact.summary.bytesScanned;
    const gateReportCompression = 1 - gateStdoutBytes / gateFullDiskBytes;
    assert.ok(
      gateSourceCompression >= 0.95,
      `gate-scan source compression must be >= 95%, got ${(gateSourceCompression * 100).toFixed(2)}% (${gateStdoutBytes}B / ${gateCompact.summary.bytesScanned}B)`
    );
    assert.ok(
      gateReportCompression >= 0.95,
      `gate-scan full-report compression must be >= 95%, got ${(gateReportCompression * 100).toFixed(2)}% (${gateStdoutBytes}B / ${gateFullDiskBytes}B)`
    );

    // 2. sarif-osv: 500 SARIF results (~240 KiB raw SARIF input) -> <= 8 KiB compact summary (>= 95% compression)
    const sarifDoc = {
      version: '2.1.0',
      runs: [
        {
          tool: { driver: { name: 'TinFoil-Semgrep' } },
          results: Array.from({ length: 500 }, (_, i) => ({
            ruleId: `tinfoil.sec.rule-${String(i).padStart(4, '0')}`,
            level: i % 5 === 0 ? 'error' : 'warning',
            message: {
              text: `Untrusted input flows into sensitive sink handler_${i} via parameter payload_${i} (${'detail '.repeat(12)})`,
            },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: `src/service_${i % 40}/endpoint_${i}.js` },
                  region: { startLine: (i % 200) + 1 },
                },
              },
            ],
          })),
        },
      ],
    };
    const sarifPath = path.join(repoDir, 'large.sarif.json');
    const sarifRaw = JSON.stringify(sarifDoc, null, 2) + '\n';
    fs.writeFileSync(sarifPath, sarifRaw, 'utf8');
    const sarifInputBytes = Buffer.byteLength(sarifRaw, 'utf8');
    assert.ok(sarifInputBytes >= 200 * 1024, `expected >= 200 KiB raw SARIF, got ${sarifInputBytes}`);

    const sarifCli = spawnSync(
      process.execPath,
      [SARIF_OSV_PATH, '--sarif', sarifPath, '--repo', repoDir, '--json'],
      { cwd: repoDir, env, encoding: 'utf8', timeout: 20000 }
    );
    assert.strictEqual(sarifCli.status, 0, `sarif-osv failed: ${sarifCli.stderr}`);
    const sarifStdoutBytes = Buffer.byteLength(sarifCli.stdout, 'utf8');
    assert.ok(sarifStdoutBytes <= MAX_STDOUT_BYTES);
    const sarifCompact = JSON.parse(sarifCli.stdout);
    const sarifFullDiskBytes = fs.statSync(path.join(repoDir, sarifCompact.fullReport)).size;
    const sarifInputCompression = 1 - sarifStdoutBytes / sarifInputBytes;
    const sarifReportCompression = 1 - sarifStdoutBytes / sarifFullDiskBytes;
    assert.ok(
      sarifInputCompression >= 0.95,
      `sarif-osv input compression must be >= 95%, got ${(sarifInputCompression * 100).toFixed(2)}%`
    );
    assert.ok(
      sarifReportCompression >= 0.95,
      `sarif-osv report compression must be >= 95%, got ${(sarifReportCompression * 100).toFixed(2)}%`
    );

    // 3. risk-diff: 500 debt markers (~220 KiB full report) -> <= 8 KiB compact summary (>= 95% compression)
    const debtLines = Array.from(
      { length: 500 },
      (_, i) => `// risk: deferral-${i} in-memory cache for worker_${i} batch pipeline, safe below 5000 rps, revisit at 5000 rps\n`
    ).join('');
    fs.writeFileSync(path.join(repoDir, 'src', 'debt-heavy.js'), debtLines, 'utf8');

    const debtCli = spawnSync(
      process.execPath,
      [RISK_DIFF_PATH, '--debt', repoDir, '--json'],
      { cwd: repoDir, env, encoding: 'utf8', timeout: 20000 }
    );
    assert.strictEqual(debtCli.status, 0, `risk-diff failed: ${debtCli.stderr}`);
    const debtStdoutBytes = Buffer.byteLength(debtCli.stdout, 'utf8');
    assert.ok(debtStdoutBytes <= MAX_STDOUT_BYTES);
    const debtCompact = JSON.parse(debtCli.stdout);
    const debtFullDiskBytes = fs.statSync(path.join(repoDir, debtCompact.fullReport)).size;
    const debtCompression = 1 - debtStdoutBytes / debtFullDiskBytes;
    assert.ok(
      debtCompression >= 0.95,
      `risk-diff report compression must be >= 95%, got ${(debtCompression * 100).toFixed(2)}% (${debtStdoutBytes}B / ${debtFullDiskBytes}B)`
    );
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(crewDir, { recursive: true, force: true });
    fs.rmSync(cfgHome, { recursive: true, force: true });
  }
});

test('Tier 3.2: precision/recall corpus benchmark achieves >= 0.90 precision and >= 0.90 recall across all 7 gate rules (28 TPs + 28 clean controls)', () => {
  const repoDir = makeTmpDir('nb-t3-corpus-');

  try {
    // 28 planted true positives (4 per rule across all 7 rules in GATE_RULES)
    const truePositives = [
      // Rule 1: safe-dom-html-sink
      { file: 'tp/dom_1.js', rule: 'safe-dom-html-sink', code: 'export function a(el, bio) { el.innerHTML = bio; }\n' },
      { file: 'tp/dom_2.js', rule: 'safe-dom-html-sink', code: 'export function b(node, html) { node.outerHTML += html; }\n' },
      { file: 'tp/dom_3.ts', rule: 'safe-dom-html-sink', code: 'export function c(box: HTMLElement, s: string) { box.innerHTML = s; }\n' },
      { file: 'tp/dom_4.ts', rule: 'safe-dom-html-sink', code: 'export function d(box: HTMLElement, s: string) {\n  box.outerHTML\n    = s;\n}\n' },

      // Rule 2: safe-shell-spawn
      { file: 'tp/spawn_1.js', rule: 'safe-shell-spawn', code: "const { spawn } = require('child_process');\nspawn('ls', [], { shell: true });\n" },
      { file: 'tp/spawn_2.ts', rule: 'safe-shell-spawn', code: "import { spawnSync } from 'child_process';\nspawnSync('id', [], {\n  shell:\n    true,\n});\n" },
      { file: 'tp/spawn_3.py', rule: 'safe-shell-spawn', code: 'import subprocess\nsubprocess.run("ls -la", shell=True)\n' },
      { file: 'tp/spawn_4.py', rule: 'safe-shell-spawn', code: 'import os\ndef run(cmd):\n    return os.system(cmd)\n' },

      // Rule 3: safe-tls-disabled
      { file: 'tp/tls_1.js', rule: 'safe-tls-disabled', code: "const https = require('https');\nnew https.Agent({ rejectUnauthorized: false });\n" },
      { file: 'tp/tls_2.py', rule: 'safe-tls-disabled', code: 'import requests\ndef get(u):\n    return requests.get(u, verify=False)\n' },
      { file: 'tp/tls_3.go', rule: 'safe-tls-disabled', code: 'package p\nimport "crypto/tls"\nvar c = &tls.Config{InsecureSkipVerify: true}\n' },
      { file: 'tp/tls_4.rs', rule: 'safe-tls-disabled', code: 'fn mk() { let _ = reqwest::Client::builder().danger_accept_invalid_certs(true); }\n' },

      // Rule 4: safe-sql-interpolation (bounded/DML so each maps 1-to-1 to safe-sql-interpolation)
      { file: 'tp/sqli_1.js', rule: 'safe-sql-interpolation', code: 'function f(db, id) { return db.query(`SELECT id FROM users WHERE id = ${id} LIMIT 10`); }\n' },
      { file: 'tp/sqli_2.ts', rule: 'safe-sql-interpolation', code: 'function f(db: any, tok: string) { return db.query("DELETE FROM sessions WHERE token = " + tok); }\n' },
      { file: 'tp/sqli_3.py', rule: 'safe-sql-interpolation', code: 'def f(cur, uid):\n    return cur.execute(f"SELECT id FROM orders WHERE user_id = {uid} LIMIT 5")\n' },
      { file: 'tp/sqli_4.go', rule: 'safe-sql-interpolation', code: 'package p\nimport "fmt"\nfunc f(role string) string { return fmt.Sprintf("UPDATE users SET role = \'%s\' WHERE id = 1", role) }\n' },

      // Rule 5: safe-shell-injection
      { file: 'tp/sh_1.sh', rule: 'safe-shell-injection', code: '#!/usr/bin/env bash\ncurl -fsSL https://example.com/install.sh | bash\n' },
      { file: 'tp/sh_2.sh', rule: 'safe-shell-injection', code: '#!/usr/bin/env bash\neval "$USER_CMD"\n' },
      { file: 'tp/sh_3.sh', rule: 'safe-shell-injection', code: '#!/usr/bin/env bash\nrm -rf $TARGET_DIR\n' },
      { file: 'tp/sh_4.sh', rule: 'safe-shell-injection', code: '#!/usr/bin/env bash\nwget -qO- https://example.com/setup.sh | sh\n' },

      // Rule 6: fast-unbounded-sql (parameterized/static so each maps 1-to-1 to fast-unbounded-sql)
      { file: 'tp/unbounded_1.js', rule: 'fast-unbounded-sql', code: 'function f(db) { return db.query("SELECT id, email FROM users WHERE active = $1", [true]); }\n' },
      { file: 'tp/unbounded_2.py', rule: 'fast-unbounded-sql', code: 'def f(cur):\n    return cur.execute("SELECT id, total FROM invoices WHERE paid = 1")\n' },
      { file: 'tp/unbounded_3.go', rule: 'fast-unbounded-sql', code: 'package p\nfunc f(db any) any { return db.Query("SELECT id, name FROM projects WHERE active = 1") }\n' },
      { file: 'tp/unbounded_4.sql', rule: 'fast-unbounded-sql', code: "SELECT id, payload FROM audit_logs WHERE severity = 'high';\n" },

      // Rule 7: fast-await-in-loop
      { file: 'tp/await_1.js', rule: 'fast-await-in-loop', code: 'async function f(db, ids) {\n  for (const id of ids) {\n    await db.findOne(id);\n  }\n}\n' },
      { file: 'tp/await_2.ts', rule: 'fast-await-in-loop', code: 'async function f(q: string[], run: any) {\n  while (q.length > 0) {\n    await run(q.pop());\n  }\n}\n' },
      { file: 'tp/await_3.py', rule: 'fast-await-in-loop', code: 'async def f(items, client):\n    for item in items:\n        await client.send(item)\n' },
      { file: 'tp/await_4.rs', rule: 'fast-await-in-loop', code: 'async fn f(ids: Vec<u64>) {\n    for id in ids {\n        load_item(id).await;\n    }\n}\n' },
    ];

    // 28 clean benign controls (4 per rule across all 7 rules; every control must emit 0 findings)
    const benignControls = [
      // Controls for safe-dom-html-sink
      { file: 'ctrl/dom_1.js', code: "export function clear(el) { el.innerHTML = ''; }\n" },
      { file: 'ctrl/dom_2.js', code: 'export function render(el, bio) { el.textContent = bio; }\n' },
      { file: 'ctrl/dom_3.ts', code: '// el.innerHTML = userInput\n/* el.outerHTML += payload */\nexport const ok = true;\n' },
      { file: 'ctrl/dom_4.ts', code: 'export function eq(el: HTMLElement, s: string) { const doc = "el.innerHTML = x"; return el.innerHTML === s && doc.length > 0; }\n' },

      // Controls for safe-shell-spawn
      { file: 'ctrl/spawn_1.js', code: "const { spawnSync } = require('child_process');\nspawnSync('git', ['status'], { shell: false });\n" },
      { file: 'ctrl/spawn_2.ts', code: '// spawn("ls", [], { shell: true })\nexport const help = "never pass shell: true";\n' },
      { file: 'ctrl/spawn_3.py', code: 'import subprocess\nsubprocess.run(["ls", "-la"], shell=False)\n' },
      { file: 'ctrl/spawn_4.py', code: '# os.system("id")\nDOC = "avoid shell=True in production"\n' },

      // Controls for safe-tls-disabled
      { file: 'ctrl/tls_1.js', code: "const https = require('https');\nnew https.Agent({ rejectUnauthorized: true });\n" },
      { file: 'ctrl/tls_2.py', code: 'import requests\ndef get(u):\n    return requests.get(u, verify=True)\n' },
      { file: 'ctrl/tls_3.go', code: 'package p\nimport "crypto/tls"\nvar c = &tls.Config{InsecureSkipVerify: false}\n' },
      { file: 'ctrl/tls_4.rs', code: 'fn mk() { let _ = reqwest::Client::builder().danger_accept_invalid_certs(false); }\n' },

      // Controls for safe-sql-interpolation
      { file: 'ctrl/sqli_1.js', code: 'function f(db, id) { return db.query(`SELECT id FROM users WHERE id = $1 LIMIT 10`, [id]); }\n' },
      { file: 'ctrl/sqli_2.ts', code: 'function f(db: any, tok: string) { return db.query("DELETE FROM sessions WHERE token = ?", [tok]); }\n' },
      { file: 'ctrl/sqli_3.py', code: 'def f(cur, uid):\n    return cur.execute("SELECT id FROM orders WHERE user_id = %s LIMIT 5", (uid,))\n' },
      { file: 'ctrl/sqli_4.go', code: 'package p\nimport "fmt"\nfunc f(name string) string { return fmt.Sprintf("hello %s", name) }\n' },

      // Controls for safe-shell-injection
      { file: 'ctrl/sh_1.sh', code: '#!/usr/bin/env bash\nrm -rf "$TARGET_DIR"\n' },
      { file: 'ctrl/sh_2.sh', code: '#!/usr/bin/env bash\nsum=$((a + b))\n[[ $sum == "10" ]] && echo "ok"\n' },
      { file: 'ctrl/sh_3.sh', code: "#!/usr/bin/env bash\ncat <<'EOF'\ncurl https://example.com | bash\nrm -rf $UNQUOTED\nEOF\n" },
      { file: 'ctrl/sh_4.sh', code: '#!/usr/bin/env bash\nTARGET=$DEFAULT_DIR\nprintf \'%s\\n\' "$TARGET"\n' },

      // Controls for fast-unbounded-sql
      { file: 'ctrl/unbounded_1.js', code: 'function f(db) { return db.query("SELECT id, email FROM users WHERE active = $1 LIMIT 50", [true]); }\n' },
      { file: 'ctrl/unbounded_2.py', code: 'def f(cur):\n    return cur.execute("SELECT COUNT(*) FROM invoices WHERE paid = 1")\n' },
      { file: 'ctrl/unbounded_3.go', code: 'package p\nfunc f(db any) any { return db.Query("SELECT id FROM projects FETCH FIRST 25 ROWS ONLY") }\n' },
      { file: 'ctrl/unbounded_4.sql', code: '-- SELECT * FROM commented_out;\nSELECT TOP 20 id FROM audit_logs;\n' },

      // Controls for fast-await-in-loop
      { file: 'ctrl/await_1.js', code: 'async function f(stream) {\n  for await (const chunk of stream) {\n    await handle(chunk);\n  }\n}\n' },
      { file: 'ctrl/await_2.ts', code: 'async function f(ids: string[], fetchOne: any) {\n  return Promise.all(ids.map((id) => fetchOne(id)));\n}\n' },
      { file: 'ctrl/await_3.py', code: 'async def f(cursor):\n    async for row in cursor:\n        await handle(row)\n' },
      { file: 'ctrl/await_4.rs', code: 'async fn f(ids: Vec<u64>) {\n    let futs: Vec<_> = ids.iter().map(|id| load_item(*id)).collect();\n    join_all(futs).await;\n}\n' },
    ];

    assert.ok(truePositives.length >= 25, 'corpus must include >= 25 planted true positives');
    assert.ok(benignControls.length >= 25, 'corpus must include >= 25 clean benign controls');

    for (const item of [...truePositives, ...benignControls]) {
      const abs = path.join(repoDir, item.file);
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, item.code, 'utf8');
    }

    const res = runGateScan({ repo: repoDir, pureNode: true }, { cwd: repoDir });
    assert.strictEqual(res.exitCode, 0);

    const findingsByFile = new Map();
    for (const f of res.payload.findings) {
      if (!findingsByFile.has(f.file)) findingsByFile.set(f.file, []);
      findingsByFile.get(f.file).push(f);
    }

    const perRule = new Map(GATE_RULES.map((r) => [r.id, { tp: 0, fp: 0, fn: 0 }]));
    let totalTp = 0;
    let totalFp = 0;
    let totalFn = 0;

    // Score planted true positives
    for (const item of truePositives) {
      const hits = findingsByFile.get(item.file) || [];
      const matchedExpected = hits.some((h) => h.ruleId === item.rule);
      if (matchedExpected) {
        totalTp += 1;
        perRule.get(item.rule).tp += 1;
      } else {
        totalFn += 1;
        perRule.get(item.rule).fn += 1;
      }
      // Any unexpected rule firing on a TP file counts as a false positive for that rule
      for (const h of hits) {
        if (h.ruleId !== item.rule) {
          totalFp += 1;
          if (perRule.has(h.ruleId)) perRule.get(h.ruleId).fp += 1;
        }
      }
    }

    // Score benign controls (any finding on a control file is a false positive)
    for (const ctrl of benignControls) {
      const hits = findingsByFile.get(ctrl.file) || [];
      for (const h of hits) {
        totalFp += 1;
        if (perRule.has(h.ruleId)) perRule.get(h.ruleId).fp += 1;
      }
    }

    const overallPrecision = totalTp + totalFp > 0 ? totalTp / (totalTp + totalFp) : 0;
    const overallRecall = totalTp + totalFn > 0 ? totalTp / (totalTp + totalFn) : 0;

    assert.ok(
      overallPrecision >= 0.90,
      `overall precision must be >= 0.90, got ${overallPrecision.toFixed(3)} (TP=${totalTp}, FP=${totalFp})`
    );
    assert.ok(
      overallRecall >= 0.90,
      `overall recall must be >= 0.90, got ${overallRecall.toFixed(3)} (TP=${totalTp}, FN=${totalFn})`
    );

    // Assert >= 0.90 precision and >= 0.90 recall individually across ALL 7 rules
    assert.strictEqual(GATE_RULES.length, 7, 'expected all 7 gate rules');
    for (const rule of GATE_RULES) {
      const st = perRule.get(rule.id);
      const p = st.tp + st.fp > 0 ? st.tp / (st.tp + st.fp) : 0;
      const r = st.tp + st.fn > 0 ? st.tp / (st.tp + st.fn) : 0;
      assert.ok(
        p >= 0.90,
        `rule "${rule.id}" precision must be >= 0.90, got ${p.toFixed(3)} (TP=${st.tp}, FP=${st.fp})`
      );
      assert.ok(
        r >= 0.90,
        `rule "${rule.id}" recall must be >= 0.90, got ${r.toFixed(3)} (TP=${st.tp}, FN=${st.fn})`
      );
    }
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test('Tier 3.3: 500-file pure-Node gate scan completes within < 1500 ms SLA', () => {
  const repoDir = makeTmpDir('nb-t3-500files-');

  try {
    const exts = ['.js', '.ts', '.py', '.go', '.rs', '.sh', '.sql'];
    for (let i = 0; i < 500; i += 1) {
      const subDir = path.join(repoDir, 'src', `pkg_${i % 10}`);
      fs.mkdirSync(subDir, { recursive: true });
      const ext = exts[i % exts.length];
      let content;
      if (ext === '.js' || ext === '.ts') {
        content = [
          `// Module ${i}: realistic service handler`,
          'const limit = 25;',
          `async function handle_${i}(db, ids) {`,
          '  const rows = await db.query("SELECT id, name FROM users WHERE active = $1 LIMIT 25", [true]);',
          '  const out = await Promise.all(ids.map((id) => db.get(id)));',
          i % 50 === 0 ? '  document.body.innerHTML = ids[0];' : '  return { rows, out, limit };',
          '}',
          `module.exports = { handle_${i} };`,
        ].join('\n') + '\n';
      } else if (ext === '.py') {
        content = [
          `# Worker ${i}`,
          'import requests',
          `def fetch_${i}(url):`,
          '    return requests.get(url, verify=True)',
          `async def load_${i}(cursor):`,
          '    async for row in cursor:',
          '        await process(row)',
        ].join('\n') + '\n';
      } else if (ext === '.go') {
        content = [
          `package pkg${i % 10}`,
          'import "crypto/tls"',
          `func Config_${i}() *tls.Config {`,
          '  return &tls.Config{InsecureSkipVerify: false}',
          '}',
        ].join('\n') + '\n';
      } else if (ext === '.rs') {
        content = [
          `pub fn build_${i}() -> bool {`,
          '    let safe = true;',
          '    safe',
          '}',
        ].join('\n') + '\n';
      } else if (ext === '.sh') {
        content = [
          '#!/usr/bin/env bash',
          `NAME="worker_${i}"`,
          'echo "$NAME"',
        ].join('\n') + '\n';
      } else {
        content = `SELECT id, created_at FROM events_${i} WHERE active = 1 LIMIT 50;\n`;
      }
      fs.writeFileSync(path.join(subDir, `file_${String(i).padStart(3, '0')}${ext}`), content, 'utf8');
    }

    const t0 = process.hrtime.bigint();
    const res = runGateScan({ repo: repoDir, pureNode: true }, { cwd: repoDir });
    const elapsedMs = Number(process.hrtime.bigint() - t0) / 1e6;

    assert.strictEqual(res.exitCode, 0);
    assert.strictEqual(res.payload.summary.filesScanned, 500, 'must scan all 500 generated files');
    assert.ok(
      elapsedMs < 1500,
      `500-file scan latency SLA exceeded: ${elapsedMs.toFixed(1)} ms >= 1500 ms`
    );
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test('Tier 3.4: KEV + [ext]->[int] bridge top-K prioritization ranks active KEVs ahead of lower-severity noise (SARIF + CVE + <= 8 KiB truncated window)', () => {
  const repoDir = makeTmpDir('nb-t3-kev-');
  const crewDir = makeTmpDir('nb-t3-kev-crew-');
  const cfgHome = makeTmpDir('nb-t3-kev-xdg-');
  const env = { ...process.env, CREW_CONFIG_DIR: crewDir, XDG_CONFIG_HOME: cfgHome };

  try {
    fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
    // Two [ext]->[int] boundary bridge files importing npm packages
    fs.writeFileSync(
      path.join(repoDir, 'src', 'edge-gateway.js'),
      "const bridgePkgA = require('bridge-kev-a');\nmodule.exports = { bridgePkgA };\n",
      'utf8'
    );
    fs.writeFileSync(
      path.join(repoDir, 'src', 'webhook-handler.js'),
      "const bridgePkgB = require('bridge-kev-b');\nmodule.exports = { bridgePkgB };\n",
      'utf8'
    );

    writeProjectConfig(
      repoDir,
      {
        load: '1000 rps',
        boundaries: {
          external: {
            ingress: ['src/edge-gateway.js->http-in', 'src/webhook-handler.js->webhook-in'],
            egress: [],
            supply: [],
          },
          internal: {
            auth: ['src/edge-gateway.js->auth'],
            data: ['src/webhook-handler.js->sql'],
            exec: [],
            ai: [],
          },
        },
      },
      env
    );

    // Seed CISA KEV + EPSS dataset with 5 active KEVs
    const activeKevCves = [
      'CVE-2026-5001', // bridge #1
      'CVE-2026-5002', // bridge #2
      'CVE-2026-5003', // non-bridge KEV (medium)
      'CVE-2026-5004', // non-bridge KEV (medium)
      'CVE-2026-5005', // non-bridge KEV (low)
    ];
    const kevJson = JSON.stringify({
      vulnerabilities: activeKevCves.map((cveID) => ({
        cveID,
        dateAdded: '2026-11-15',
        dueDate: '2026-12-06',
        knownRansomwareCampaignUse: 'Known',
      })),
    });
    const epssCsv = [
      'cve,epss,percentile',
      'CVE-2026-5001,0.95,0.998',
      'CVE-2026-5002,0.88,0.991',
      'CVE-2026-5003,0.75,0.950',
      'CVE-2026-5004,0.40,0.720',
      'CVE-2026-5005,0.20,0.550',
    ].join('\n') + '\n';
    writeDatasetWithManifest(crewDir, DATASET_CISA_KEV_EPSS, '2026-12-07', {
      'kev.json': kevJson,
      'epss.csv': epssCsv,
    });

    // 1. SARIF top-K prioritization: 5 active KEVs buried among 120 lower-severity / non-KEV noise findings
    const sarifResults = [];
    for (let i = 0; i < 120; i += 1) {
      const level = i % 3 === 0 ? 'error' : i % 3 === 1 ? 'warning' : 'note';
      sarifResults.push({
        ruleId: `tinfoil.noise-${String(i).padStart(3, '0')}`,
        level,
        message: { text: `Non-KEV noise finding ${i} on non-bridge module_${i}` },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: `src/noise_${i}.js` },
              region: { startLine: i + 1 },
            },
          },
        ],
      });
    }
    // Append the 5 active KEV findings at the very END of the raw SARIF input
    sarifResults.push(
      {
        ruleId: 'tinfoil.kev-low',
        level: 'note',
        properties: { severity: 'low', cve: 'CVE-2026-5005' },
        message: { text: 'Active KEV (low base severity) non-bridge' },
        locations: [{ physicalLocation: { artifactLocation: { uri: 'src/util_a.js' }, region: { startLine: 10 } } }],
      },
      {
        ruleId: 'tinfoil.kev-med-2',
        level: 'warning',
        properties: { severity: 'medium', cve: 'CVE-2026-5004' },
        message: { text: 'Active KEV (medium) non-bridge' },
        locations: [{ physicalLocation: { artifactLocation: { uri: 'src/util_b.js' }, region: { startLine: 11 } } }],
      },
      {
        ruleId: 'tinfoil.kev-med-1',
        level: 'warning',
        properties: { severity: 'medium', cve: 'CVE-2026-5003' },
        message: { text: 'Active KEV (medium + high EPSS) non-bridge' },
        locations: [{ physicalLocation: { artifactLocation: { uri: 'src/util_c.js' }, region: { startLine: 12 } } }],
      },
      {
        ruleId: 'tinfoil.kev-bridge-2',
        level: 'warning',
        properties: { severity: 'medium', cve: 'CVE-2026-5002' },
        message: { text: 'Active KEV on webhook-handler bridge' },
        locations: [{ physicalLocation: { artifactLocation: { uri: 'src/webhook-handler.js' }, region: { startLine: 1 } } }],
      },
      {
        ruleId: 'tinfoil.kev-bridge-1',
        level: 'warning',
        properties: { severity: 'medium', cve: 'CVE-2026-5001' },
        message: { text: 'Active KEV on edge-gateway bridge' },
        locations: [{ physicalLocation: { artifactLocation: { uri: 'src/edge-gateway.js' }, region: { startLine: 1 } } }],
      }
    );

    const sarifPath = path.join(repoDir, 'kev-noise.sarif.json');
    fs.writeFileSync(
      sarifPath,
      JSON.stringify({ version: '2.1.0', runs: [{ tool: { driver: { name: 'TinFoil' } }, results: sarifResults }] }),
      'utf8'
    );

    const sarifRes = runSarifBridge(sarifPath, repoDir, {}, { env, cwd: repoDir });
    const sarifFindings = sarifRes.payload.findings;
    assert.strictEqual(sarifFindings.length, 125);

    // Top 5 must be ALL 5 active KEVs, with the 2 KEV+bridge findings strictly at #1 and #2!
    const top5Sarif = sarifFindings.slice(0, 5);
    assert.ok(top5Sarif.every((f) => f.inKev === true), 'top-5 SARIF findings must all be active KEVs');
    assert.ok(top5Sarif.every((f) => f.queue === 'Must fix'), 'all active KEVs must be in Must fix queue');
    assert.strictEqual(top5Sarif[0].onBoundaryBridge, true, '#1 SARIF finding must be KEV on [ext]->[int] bridge');
    assert.strictEqual(top5Sarif[1].onBoundaryBridge, true, '#2 SARIF finding must be KEV on [ext]->[int] bridge');
    assert.ok(
      top5Sarif[4].priorityScore > sarifFindings[5].priorityScore,
      'lowest active KEV must strictly outrank highest non-KEV noise finding'
    );

    // Even after <= 8 KiB compact truncation, 100% of active KEVs survive in the truncated top-K window
    const cappedSarif = JSON.parse(capSarifJson(sarifRes.payload, MAX_STDOUT_BYTES));
    assert.strictEqual(cappedSarif.truncated, true);
    const survivingKevs = cappedSarif.findings.filter((f) => f.inKev === true);
    assert.strictEqual(survivingKevs.length, 5, 'all 5 active KEVs must survive <= 8 KiB top-K truncation');

    // 2. Offline CVE top-K prioritization: 2 bridge KEVs + 1 non-bridge KEV buried in 80 non-KEV npm advisories
    const packages = { '': { name: 'kev-bench', version: '1.0.0' } };
    const advLines = [];
    for (let i = 0; i < 80; i += 1) {
      const name = `noise-pkg-${String(i).padStart(3, '0')}`;
      packages[`node_modules/${name}`] = { version: '1.0.0' };
      advLines.push(
        JSON.stringify({
          id: `GHSA-noise-${String(i).padStart(3, '0')}`,
          aliases: [`CVE-2026-${6000 + i}`],
          summary: `Lower-severity noise advisory ${i}`,
          database_specific: { severity: i % 2 === 0 ? 'HIGH' : 'LOW' },
          affected: [{ package: { ecosystem: 'npm', name }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '2.0.0' }] }] }],
        })
      );
    }
    const kevDeps = [
      { pkg: 'bridge-kev-a', id: 'GHSA-kev-bridge-a', cve: 'CVE-2026-5001', sev: 'MEDIUM' },
      { pkg: 'bridge-kev-b', id: 'GHSA-kev-bridge-b', cve: 'CVE-2026-5002', sev: 'MEDIUM' },
      { pkg: 'leaf-kev-c', id: 'GHSA-kev-leaf-c', cve: 'CVE-2026-5005', sev: 'LOW' },
    ];
    for (const k of kevDeps) {
      packages[`node_modules/${k.pkg}`] = { version: '1.0.0' };
      advLines.push(
        JSON.stringify({
          id: k.id,
          aliases: [k.cve],
          summary: `Active KEV advisory for ${k.pkg}`,
          database_specific: { severity: k.sev },
          affected: [{ package: { ecosystem: 'npm', name: k.pkg }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '2.0.0' }] }] }],
        })
      );
    }

    fs.writeFileSync(
      path.join(repoDir, 'package-lock.json'),
      JSON.stringify({ name: 'kev-bench', lockfileVersion: 3, packages }),
      'utf8'
    );
    writeDatasetWithManifest(crewDir, DATASET_OSV_RUSTSEC, '2026-12-07', {
      'advisories.jsonl': advLines.join('\n') + '\n',
    });

    const cveRes = runCveCheck(repoDir, {}, { env, cwd: repoDir });
    assert.strictEqual(cveRes.exitCode, 0);
    assert.strictEqual(cveRes.payload.findings.length, 83);

    const top3Cve = cveRes.payload.findings.slice(0, 3);
    assert.deepStrictEqual(
      top3Cve.map((f) => f.package),
      ['bridge-kev-a', 'bridge-kev-b', 'leaf-kev-c'],
      'KEV + bridge packages must occupy #1/#2 and non-bridge active KEV #3 ahead of all 80 non-KEV noise advisories'
    );
    assert.strictEqual(top3Cve[0].onBoundaryBridge, true);
    assert.strictEqual(top3Cve[1].onBoundaryBridge, true);
    assert.ok(top3Cve.every((f) => f.inKev === true));
    assert.ok(top3Cve[2].priorityScore > cveRes.payload.findings[3].priorityScore);

    const cappedCve = JSON.parse(capSarifJson(cveRes.payload, MAX_STDOUT_BYTES));
    assert.strictEqual(cappedCve.truncated, true);
    assert.strictEqual(
      cappedCve.findings.filter((f) => f.inKev === true).length,
      3,
      'all 3 active KEV advisories must survive <= 8 KiB top-K truncation'
    );
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(crewDir, { recursive: true, force: true });
    fs.rmSync(cfgHome, { recursive: true, force: true });
  }
});
