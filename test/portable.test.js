'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { execFileSync, spawnSync } = require('child_process');

const ROOT = path.join(__dirname, '..');
const PITCH = 'Smallest change that is correct, safe at the boundary it crosses, fast and scalable at a named load, simple for the end user, and finished.';

function p(rel) {
  return path.join(ROOT, rel);
}

function readText(rel) {
  return fs.readFileSync(p(rel), 'utf8');
}

function readJson(rel) {
  return JSON.parse(readText(rel));
}

test('hook file split and host adapter manifests', () => {
  assert.strictEqual(fs.existsSync(p('hooks/hooks.json')), false);
  assert.strictEqual(fs.existsSync(p('hooks/claude-hooks.json')), true);

  const claudePlugin = readJson('.claude-plugin/plugin.json');
  const codexPlugin = readJson('.codex-plugin/plugin.json');
  const pkg = readJson('package.json');
  assert.ok(Array.isArray(claudePlugin.hooks) && claudePlugin.hooks.some((h) => h.includes('hooks/claude-hooks.json')));
  assert.strictEqual(
    claudePlugin.hooks.some((h) => h.includes('claude-band.json')),
    false,
    '.claude-plugin/plugin.json must not register competing claude-band.json AbovePrompt HUD (handed off to CrewFlashMob)'
  );
  const claudeBand = readJson('hooks/claude-band.json');
  assert.deepStrictEqual(claudeBand.modules, [], 'deprecated hooks/claude-band.json must register zero competing modules');
  assert.strictEqual('hooks' in codexPlugin, false, '.codex-plugin/plugin.json must not declare dead hooks field');
  assert.strictEqual(fs.existsSync(p('skills/plugin.json')), false, 'stray skills/plugin.json must not exist');

  for (const manifest of ['plugin.json', '.github/plugin/plugin.json']) {
    assert.strictEqual('hooks' in readJson(manifest), false, `${manifest} must not have a hooks key`);
  }

  const rootPlugin = readJson('plugin.json');
  assert.strictEqual(rootPlugin.version, pkg.version);
  assert.strictEqual(rootPlugin.skills, './skills');
  assert.strictEqual(rootPlugin.agents, './agents');

  const grokMarketplace = readJson('.grok-plugin/marketplace.json');
  assert.strictEqual(grokMarketplace.plugins[0].source, './');

  const geminiExt = readJson('gemini-extension.json');
  assert.strictEqual(geminiExt.contextFileName, 'AGENTS.md');
});

test('skill directory layout', () => {
  for (const removed of ['skills/neckbeard-threat', 'skills/neckbeard-deps']) {
    assert.strictEqual(fs.existsSync(p(removed)), false, `${removed} must not exist`);
  }
  for (const required of [
    'crew-persona.json',
    'SPEC.md',
    '.crew/sparks.example.yaml',
    'skills/neckbeard/SKILL.md',
    'skills/neckbeard-review/SKILL.md',
    'skills/neckbeard-audit/SKILL.md',
    'skills/neckbeard-rerun/SKILL.md',
    'skills/neckbeard-debt/SKILL.md',
    'skills/neckbeard-gain/SKILL.md',
    'skills/neckbeard-map/SKILL.md',
    'skills/neckbeard-memory/SKILL.md',
    'agents/neckbeard.md',
    'agents/neckbeard-reviewer.md',
    'docs/crew-protocol.md',
    'hooks/claude-band.json',
    'hooks/band/register.tsx',
    'hooks/band/analyzer.ts',
    'hooks/band/dashboard.ts',
    'hooks/band-import.js',
    'hooks/wins.js',
    'hooks/audit-plan.js',
    'hooks/rerun-plan.js',
    'hooks/memory.js',
    'hooks/vibes.js',
    'engine/perf-bench.js',
    'engine/risk-diff.js',
    'engine/sarif-osv.js',
    'engine/foundry-bridge.js',
    'engine/mcp-adapter.js',
    'engine/gate-scan.js',
    'scripts/install-all.js',
    'scripts/install-tools.js',
    'scripts/build-assets.py',
    'pi-extension/index.js',
    '.opencode/plugins/neckbeard.mjs',
    'assets/badge.svg',
    'assets/badge.png',
    'assets/seal.svg',
    'assets/seal.png',
    'assets/seal-dark.svg',
    'assets/seal-dark.png',
    'assets/seal-light.svg',
    'assets/seal-light.png',
    'AGENTS.md',
  ]) {
    assert.strictEqual(fs.existsSync(p(required)), true, `${required} must exist`);
  }
});

test('crew-persona.json matches §4.5 locked schema, skills directory, and package.json version', () => {
  const pkg = readJson('package.json');
  const persona = readJson('crew-persona.json');
  const { validatePersonaDescriptor } = require('../hooks/ensemble');

  const validated = validatePersonaDescriptor(persona);
  assert.strictEqual(validated.valid, true, validated.reason);
  assert.strictEqual(persona.schemaVersion, 1);
  assert.strictEqual(persona.id, 'neckbeard');
  assert.strictEqual(persona.handle, 'NeckBeard');
  assert.strictEqual(persona.version, pkg.version);
  assert.strictEqual(persona.kind, 'universal');
  assert.strictEqual(persona.squad, 'build');
  assert.strictEqual(persona.pipelinePriority, 40);
  assert.strictEqual(persona.storeFile, '.neckbeard.json');
  assert.strictEqual(persona.wireEnvelope, '[NECKBEARD-DONE]');
  assert.deepStrictEqual(persona.alterEgos, [
    { id: 'larry', name: 'Ashy Larry' },
    { id: 'lari', name: 'Ashy Lari' },
  ]);
  assert.strictEqual(persona.themePosture, 'dark-only');
  assert.deepStrictEqual(persona.gates, ['Safe', 'Fast@Load', 'Done']);
  assert.strictEqual(
    persona.pushbackDomain,
    'Unvalidated trust boundaries, O(n^2) / unbounded memory bottlenecks at named load, unfinished error paths'
  );
  assert.strictEqual(persona.memoryNamespace, 'memory/agents/neckbeard');
  assert.strictEqual(persona.enclaveAware, true);
  assert.strictEqual(persona.installerScript, 'scripts/install-all.js');
  const { SUPPORTED_HARNESSES } = require('../scripts/install-all');
  assert.deepStrictEqual(persona.installerTargets, {
    schemaVersion: 1,
    flag: '--harness',
    format: 'csv',
    harnesses: ['claude', 'codex', 'copilot', 'cursor', 'grok', 'antigravity', 'gemini', 'pi', 'opencode'],
  });
  assert.deepStrictEqual(
    [...persona.installerTargets.harnesses].sort(),
    [...SUPPORTED_HARNESSES].sort(),
    'crew-persona.json installerTargets.harnesses must have exact parity with SUPPORTED_HARNESSES'
  );

  const expectedTooling = {
    engine: [
      'engine/perf-bench.js',
      'engine/risk-diff.js',
      'engine/sarif-osv.js',
      'engine/foundry-bridge.js',
      'engine/mcp-adapter.js',
      'engine/gate-scan.js',
    ],
    toolInstaller: 'scripts/install-tools.js',
    datasets: ['osv-rustsec', 'cisa-kev-epss'],
    foundryBuiltins: ['ast-grep', 'hyperfine', 'oha', 'shellcheck', 'gitleaks', 'semgrep'],
  };
  assert.deepStrictEqual(persona.tooling, expectedTooling);
  assert.deepStrictEqual(validated.descriptor.tooling, expectedTooling);
  for (const relPath of [...validated.descriptor.tooling.engine, validated.descriptor.tooling.toolInstaller]) {
    assert.strictEqual(fs.existsSync(p(relPath)), true, `tooling path ${relPath} must exist in repo`);
  }

  // Optional tooling omitted remains valid and does not fabricate a tooling field
  const withoutTooling = { ...persona };
  delete withoutTooling.tooling;
  const validatedWithout = validatePersonaDescriptor(withoutTooling);
  assert.strictEqual(validatedWithout.valid, true, validatedWithout.reason);
  assert.strictEqual('tooling' in validatedWithout.descriptor, false);

  // Hostile tooling paths, URLs, control chars, invalid slugs, oversized arrays, and unknown keys must fail closed
  const hostilePaths = [
    '../etc/passwd',
    'engine/../secret.js',
    '/etc/passwd',
    '/opt/evil/tool.js',
    'C:\\Windows\\System32\\cmd.exe',
    'C:/evil/tool.js',
    'https://evil.example/install.js',
    'file:///etc/passwd',
    '~/evil.js',
    'engine/evil\x00.js',
    'engine/evil\n.js',
    './engine/perf-bench.js',
    'engine\\perf-bench.js',
  ];
  for (const badPath of hostilePaths) {
    const badEngine = validatePersonaDescriptor({
      ...persona,
      tooling: { ...expectedTooling, engine: [badPath] },
    });
    assert.strictEqual(badEngine.valid, false, `tooling.engine must reject hostile path "${badPath}"`);

    const badInstaller = validatePersonaDescriptor({
      ...persona,
      tooling: { ...expectedTooling, toolInstaller: badPath },
    });
    assert.strictEqual(badInstaller.valid, false, `tooling.toolInstaller must reject hostile path "${badPath}"`);
  }

  for (const badTooling of [
    null,
    [],
    'scripts/install-tools.js',
    { ...expectedTooling, extraKey: 'nope' },
    { ...expectedTooling, datasets: ['UpperCase'] },
    { ...expectedTooling, datasets: ['../escape'] },
    { ...expectedTooling, foundryBuiltins: ['trailing-'] },
    { ...expectedTooling, foundryBuiltins: Array.from({ length: 33 }, (_, i) => `tool-${i}`) },
    { ...expectedTooling, engine: Array.from({ length: 33 }, (_, i) => `engine/m-${i}.js`) },
  ]) {
    const res = validatePersonaDescriptor({ ...persona, tooling: badTooling });
    assert.strictEqual(res.valid, false, `validatePersonaDescriptor must reject malformed tooling: ${JSON.stringify(badTooling)}`);
  }

  const protoPoisonJson = JSON.stringify(withoutTooling).replace(
    /\}$/,
    ',"tooling":{"__proto__":{"polluted":true}}}'
  );
  assert.strictEqual(
    validatePersonaDescriptor(protoPoisonJson, { fromRegistry: true }).valid,
    false,
    'validatePersonaDescriptor must reject __proto__ key inside tooling JSON'
  );

  const actualSkills = fs
    .readdirSync(p('skills'), { withFileTypes: true })
    .filter((d) => d.isDirectory() && fs.existsSync(path.join(p('skills'), d.name, 'SKILL.md')))
    .map((d) => d.name)
    .sort();
  assert.deepStrictEqual([...persona.skills].sort(), actualSkills);

  const sparks = readText('.crew/sparks.example.yaml');
  assert.ok(sparks.includes('engine: crew-spark'));
  assert.ok(!/Crew Cue/i.test(sparks), 'Never brand Crew Spark as Crew Cue');
  for (const doc of ['SPEC.md', '.crew/sparks.example.yaml', 'skills/neckbeard-memory/SKILL.md']) {
    const content = readText(doc);
    assert.ok(!/\/(?:Users|home)\//.test(content), `${doc} must not contain local home directory paths`);
    assert.ok(!content.includes('dev-' + 'shit'), `${doc} must not contain local workspace paths`);
  }
});

test('core ruleset parity, line limits, required sentences, and forbidden terms', () => {
  const skillRaw = readText('skills/neckbeard/SKILL.md');
  const skillBody = skillRaw.replace(/^---[\s\S]*?---\s*/, '');
  const agents = readText('AGENTS.md');

  assert.ok(skillBody.trimEnd().split('\n').length <= 150, 'skill body after frontmatter must be <= 150 lines');
  assert.ok(agents.trimEnd().split('\n').length <= 110, 'AGENTS.md must be <= 110 lines');
  assert.strictEqual(skillBody.trim(), agents.trim(), 'skill body after frontmatter and AGENTS.md must not drift');

  const verbatim = [
    'A change that crosses no trust boundary, writes no shared state, and cannot grow with input skips the gates.',
    'Name the trust boundary this change crosses, or say that it crosses none.',
    'Name the load as a number. Design for that number, not for 100 times it.',
    'Authorize the object on the server, every time. Logged in is not allowed.',
    'Hide necessary complexity inside the module; keep the user experience and caller interface simple with safe defaults.',
    'A risk: comment may defer a cache or a queue. It may not defer a trust check or a write that can lose data.',
    'Apply a Fast rule only when breaking it misses the named load.',
    'Unbounded input gets a limit.',
    'A write that can be retried is idempotent.',
    'No check-then-write race, no query per item, and no list that only grows.',
    'No quadratic work, no blocking work on the request or UI thread, and no unindexed filter.',
    'Canonicalise a path and reject a symlink escape before the root check.',
    'Lean is this ladder, not a fourth gate.',
  ];

  for (const line of verbatim) {
    assert.ok(skillRaw.includes(line), `skills/neckbeard/SKILL.md missing: ${line}`);
    assert.ok(agents.includes(line), `AGENTS.md missing: ${line}`);
  }

  // Crew Fleet Standard — Anti-Sycophancy & Grounded Candor Contract
  for (const token of [
    'Grounded Candor (Anti-Sycophancy)',
    'No filler praise or validation openers',
    'verifiable evidence',
    '3 Gates',
    'compliment sandwiches',
    'social pressure',
    'logged override',
  ]) {
    assert.ok(agents.includes(token), `AGENTS.md missing grounded candor token: ${token}`);
    assert.ok(skillRaw.includes(token), `skills/neckbeard/SKILL.md missing grounded candor token: ${token}`);
  }

  // Crew Operational Upgrade contracts (Verbatim Output Proof, INV-LLM-06, INV-LLM-07)
  for (const token of [
    '[NECKBEARD-DONE]',
    'verbatim',
    'exit code',
    'prose summaries alone fail',
    'INV-LLM-06',
    'CREW_PORT_BASE',
    'CREW_DB_PATH',
    'CREW_TMP_DIR',
    '[PROPELLERHEAD-SPEC]',
    'filesOutOfScope',
    'INV-LLM-07',
    'neckbeard-reviewer',
    'EdgeLord',
    '>= 2',
    'max 3 rounds',
  ]) {
    assert.ok(agents.includes(token), `AGENTS.md missing operational contract token: ${token}`);
    assert.ok(skillRaw.includes(token), `skills/neckbeard/SKILL.md missing operational contract token: ${token}`);
  }

  for (const agentDoc of ['agents/neckbeard.md', 'agents/neckbeard-reviewer.md', 'docs/crew-protocol.md']) {
    const text = readText(agentDoc);
    for (const token of [
      '[NECKBEARD-DONE',
      'verbatim',
      'exit code',
      'INV-LLM-06',
      'CREW_PORT_BASE',
      'CREW_DB_PATH',
      'CREW_TMP_DIR',
      'filesOutOfScope',
      'INV-LLM-07',
      'max 3 rounds',
    ]) {
      assert.ok(text.includes(token), `${agentDoc} missing operational contract token: ${token}`);
    }
  }

  // Crew Fleet Policy — Mandatory Git Commit Trailer, Structured Commit Notes & Explicit Release Notes
  for (const policyDoc of [
    'AGENTS.md',
    'skills/neckbeard/SKILL.md',
    'agents/neckbeard.md',
    'rules/neckbeard.mdc',
    '.github/copilot-instructions.md',
    'docs/crew-protocol.md',
    'SPEC.md',
  ]) {
    const text = readText(policyDoc);
    for (const token of [
      'Crew:',
      'https://thecrewis.here/neckbeard',
      'plan.gitTrailer',
      'CREW_GIT_TRAILERS=0',
      '"gitTrailers": false',
      'bulleted body',
      '--notes',
      "## What's Changed",
      '**Full Changelog**',
      '--generate-notes',
    ]) {
      assert.ok(text.includes(token), `${policyDoc} missing commit/release policy token: ${token}`);
    }
  }

  // Verify every skill frontmatter keeps disable-model-invocation: true and description <= 140 UTF-8 bytes
  for (const dir of fs.readdirSync(p('skills'), { withFileTypes: true })) {
    if (!dir.isDirectory()) continue;
    const rel = path.join('skills', dir.name, 'SKILL.md');
    const raw = readText(rel);
    const fmMatch = raw.match(/^---\n([\s\S]*?)\n---/);
    assert.ok(fmMatch, `${rel} must start with YAML frontmatter`);
    assert.match(fmMatch[1], /^disable-model-invocation:\s*true$/m, `${rel} must set disable-model-invocation: true`);
    const descMatch = fmMatch[1].match(/^description:\s*"?(.+?)"?\s*$/m);
    assert.ok(descMatch, `${rel} must declare description`);
    const descBytes = Buffer.byteLength(descMatch[1], 'utf8');
    assert.ok(descBytes <= 140, `${rel} description must be <= 140 UTF-8 bytes, got ${descBytes}`);
  }

  const forbidden = [
    'the guard',
    'CLAUDE_PLUGIN_ROOT',
    'hookSpecificOutput',
    'CWE',
    'STRIDE',
    'neckbeard-threat',
    'neckbeard-deps',
    'make illegal states unrepresentable',
  ];

  for (const file of [
    'skills/neckbeard/SKILL.md',
    'AGENTS.md',
    'skills/neckbeard-review/SKILL.md',
    'skills/neckbeard-audit/SKILL.md',
    'skills/neckbeard-rerun/SKILL.md',
  ]) {
    const content = readText(file);
    for (const term of forbidden) {
      assert.ok(!content.includes(term), `${file} must not contain "${term}"`);
    }
  }
});

test('review, audit, and copilot instructions content', () => {
  const review = readText('skills/neckbeard-review/SKILL.md');
  assert.ok(review.trimEnd().split('\n').length <= 90, 'neckbeard-review must be <= 90 lines');
  assert.match(review, /variant search/i);
  assert.match(review, /Must[- ]fix/);
  assert.ok(review.includes('--ci'));
  assert.ok(review.includes('.ai-audit/'));
  assert.match(review, /print the findings/i);
  assert.match(review, /does not set the process exit code/i);
  assert.ok(!review.includes('skip conversational prose'));
  for (const token of [
    'Pasted, Not Summarized',
    '[NECKBEARD-DONE]',
    'verbatim',
    'exit code',
    'INV-LLM-06',
    'CREW_PORT_BASE',
    'CREW_DB_PATH',
    'CREW_TMP_DIR',
    'filesOutOfScope',
    'INV-LLM-07',
    'neckbeard-reviewer',
    'EdgeLord',
    '>= 2',
    'max 3 rounds',
    '[CREW-PUSHBACK]',
  ]) {
    assert.ok(review.includes(token), `skills/neckbeard-review/SKILL.md missing: ${token}`);
  }

  const audit = readText('skills/neckbeard-audit/SKILL.md');
  assert.ok(audit.trimEnd().split('\n').length <= 90, 'neckbeard-audit must be <= 90 lines');
  assert.match(audit, /Modes:\s*`lite`\s*\(default\)\s*vs\.\s*`complete`/);
  assert.match(audit, /every single tracked code, configuration, script, workflow, and documentation file/i);
  assert.match(audit, /long time, consume a large number of tokens, and require many tool calls/i);
  assert.match(audit, /variant search/i);
  assert.match(audit, /Never cap or hide findings/i);
  assert.match(audit, /explicitly prompt the user/i);
  assert.match(audit, /exceedingly rare/i);
  assert.match(audit, /E_patch/);
  assert.match(audit, /E_rewrite/);
  assert.ok(!audit.includes('at most 20 findings'), 'neckbeard-audit must not cap findings at 20');
  assert.ok(!audit.includes('Do not search past the findings in this report'), 'neckbeard-audit must not forbid searching past 20 findings');
  assert.match(audit, /doc promises/i);
  assert.ok(audit.includes('AGENTS.md'));
  assert.ok(audit.includes('CLAUDE.md'));
  assert.ok(audit.includes('.ai-audit/'));
  assert.match(audit, /draft `SPEC.md`/);
  assert.ok(!audit.includes('approved `SPEC.md`'));
  assert.ok(audit.includes('.maestro/playbooks/'));
  assert.ok(audit.includes('audit-plan.js'));
  assert.ok(audit.includes('--check-coverage'));
  assert.ok(audit.includes('--emit-playbook'));
  assert.ok(audit.includes('--uncapped'));
  assert.match(audit, /Small \(`<= 80`/);
  assert.match(audit, /Medium \(`81/);
  assert.match(audit, /Massive \(`> 500`/);
  assert.match(audit, /chunk guardrail/i);
  assert.match(audit, /\/neckbeard-rerun/);
  assert.match(audit, /Not a rerun/);
  assert.ok(audit.includes('Audit commit:'));
  assert.ok(audit.includes('Audit tree:'));
  assert.ok(audit.includes('Audit dirty:'));

  const rerun = readText('skills/neckbeard-rerun/SKILL.md');
  assert.ok(rerun.trimEnd().split('\n').length <= 90, 'neckbeard-rerun must be <= 90 lines');
  assert.ok(rerun.includes('skills/neckbeard/SKILL.md'));
  assert.ok(rerun.includes('hooks/rerun-plan.js'));
  assert.ok(rerun.includes('not a complete audit') || rerun.includes('not `/neckbeard-audit complete`'));
  assert.match(rerun, /Coverage/);
  assert.match(rerun, /Compliance/);
  assert.ok(rerun.includes('unproven'));
  assert.ok(rerun.includes('Must fix'));
  assert.ok(rerun.includes('Should fix'));
  assert.ok(rerun.includes('doc-papered'));
  assert.match(rerun, /Do not recompute `E_patch`/);

  const mapSkill = readText('skills/neckbeard-map/SKILL.md');
  assert.ok(mapSkill.includes('20,000'));
  assert.ok(mapSkill.includes('--uncapped'));

  const debt = readText('skills/neckbeard-debt/SKILL.md');
  assert.ok(debt.trimEnd().split('\n').length <= 45, 'neckbeard-debt must be <= 45 lines');
  assert.ok(debt.includes('unrecorded-decision'));
  assert.ok(debt.includes('.ai-audit/manifest.json'));

  const copilot = readText('.github/copilot-instructions.md');
  assert.ok(copilot.includes('AGENTS.md'));
  assert.ok(!copilot.includes('Authorize the object on the server'));
  assert.ok(!copilot.includes('Apply a Fast rule only when breaking it misses the named load.'));
});

test('shared description pitch across manifests, README, and hooks/lib.js', () => {
  assert.strictEqual(readJson('package.json').description, PITCH);
  assert.strictEqual(readJson('.claude-plugin/plugin.json').description, PITCH);
  const claudeMarketplace = readJson('.claude-plugin/marketplace.json');
  assert.strictEqual(claudeMarketplace.description, PITCH);
  assert.strictEqual(claudeMarketplace.plugins[0].description, PITCH);
  assert.strictEqual(readJson('.codex-plugin/plugin.json').description, PITCH);
  assert.strictEqual(readJson('.github/plugin/plugin.json').description, PITCH);
  assert.strictEqual(readJson('plugin.json').description, PITCH);
  assert.strictEqual(readJson('gemini-extension.json').description, PITCH);
  assert.strictEqual(readJson('.grok-plugin/marketplace.json').plugins[0].description, PITCH);

  const readme = readText('README.md');
  for (const s of [
    PITCH,
    'claude plugin marketplace add openasocket/NeckBeard',
    'claude plugin install neckbeard@neckbeard',
    'codex plugin marketplace add openasocket/NeckBeard',
    'codex plugin add neckbeard@neckbeard',
    'copilot plugin marketplace add openasocket/NeckBeard',
    'copilot plugin install neckbeard@neckbeard',
    'grok plugin install openasocket/NeckBeard --trust',
    'agy plugin install https://github.com/openasocket/NeckBeard',
    'gemini extensions install https://github.com/openasocket/NeckBeard',
    'AGENTS.md',
    'NECKBEARD_SURFACE=1',
  ]) {
    assert.ok(readme.includes(s), `README.md missing: ${s}`);
  }
  for (const doc of ['README.md', 'INSTALL.md', 'docs/agent-portability.md']) {
    const text = readText(doc);
    assert.ok(text.includes('scripts/install-all.js'), `${doc} must document scripts/install-all.js`);
    assert.ok(!/\/(?:Users|home)\//.test(text), `${doc} must not contain local home directory paths`);
    assert.ok(!text.includes('dev-' + 'shit'), `${doc} must not contain local workspace paths`);
  }

  const lib = readText('hooks/lib.js');
  assert.ok(lib.includes('Switch with /neckbeard, $neckbeard, or @neckbeard, then lite, full, paranoid, or off.'));
});

const MAX_PRIMARY_SKILL_BYTES = 5120;
const MAX_MICROSPARK_HOOK_BYTES = 480;
const MAX_SKILL_DESCRIPTION_BYTES = 140;

const REQUIRED_MICROSPARK_TOKENS = [
  // (a) gate & zero-bloat skip conditions
  'CREW_MICROSPARK!=off/0',
  'CREW_MICROSPARK_STANDALONE!=0',
  '$CREW_CONFIG_DIR/microspark.json',
  'skip cleanly if off/absent/trivial',
  // (b) NeckBeard standalone triggers (WHEN to use)
  'When (Wave 1/2):',
  'negative-control tests',
  'stalled retry',
  'concurrency/parsing',
  // (c) SPARK_HYPOTHESIS | format & toggle command (HOW to use)
  'crew-flashmob microspark persona-contract|toggle --persona neckbeard',
  'How: 0-tool check',
  'partial fail/replay/concurrency/empty',
  '1-3 SPARK_HYPOTHESIS | id=SPK-## | breaks=A#|none | target=<m> | hypothesis=<h> | check=<c>',
  'on real gaps',
  // (d) Wave 1 & 2 eligibility
  'Wave 1/2',
];

function validateMicroSparkHook(content, label) {
  const msLines = String(content || '')
    .split('\n')
    .filter((line) => /Micro-Spark|CREW_MICROSPARK|SPARK_HYPOTHESIS/.test(line));
  assert.ok(msLines.length >= 1 && msLines.length <= 2, `${label} Micro-Spark hook must be 1..2 lines, got ${msLines.length}`);
  const msText = msLines.join('\n');
  const msBytes = Buffer.byteLength(msText + '\n', 'utf8');
  assert.ok(msBytes <= MAX_MICROSPARK_HOOK_BYTES, `${label} Micro-Spark hook must be <= ${MAX_MICROSPARK_HOOK_BYTES} UTF-8 bytes, got ${msBytes}`);
  for (const token of REQUIRED_MICROSPARK_TOKENS) {
    assert.ok(msText.includes(token), `${label} Micro-Spark hook missing required token: ${token}`);
  }
  assert.match(msText, /\bWave\s+1\/2\b/, `${label} Micro-Spark hook must declare Wave 1/2 eligibility`);
  assert.doesNotMatch(msText, /\bWave\s*3\b/i, `${label} Micro-Spark hook must not claim Wave 3 eligibility`);
  assert.match(msText, /skip cleanly\s+if\s+off\/absent\/trivial/i, `${label} Micro-Spark hook must explicitly skip cleanly when off/absent/trivial`);
  return { msText, msBytes };
}

function validatePrimarySkillBudgetAndFrontmatter(raw, label) {
  const skillBytes = Buffer.byteLength(String(raw || ''), 'utf8');
  assert.ok(skillBytes <= MAX_PRIMARY_SKILL_BYTES, `${label} must stay <= ${MAX_PRIMARY_SKILL_BYTES} UTF-8 bytes, got ${skillBytes}`);
  const fmMatch = String(raw || '').match(/^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/);
  assert.ok(fmMatch, `${label} must start with YAML frontmatter`);
  assert.match(fmMatch[1], /^disable-model-invocation:\s*true$/m, `${label} must set disable-model-invocation: true`);
  const descMatch = fmMatch[1].match(/^description:\s*"?(.+?)"?\s*$/m);
  assert.ok(descMatch, `${label} must declare single-line description`);
  const descBytes = Buffer.byteLength(descMatch[1], 'utf8');
  assert.ok(descBytes <= MAX_SKILL_DESCRIPTION_BYTES, `${label} description must be <= ${MAX_SKILL_DESCRIPTION_BYTES} UTF-8 bytes, got ${descBytes}`);
  return { skillBytes, descBytes };
}

test('standalone Micro-Spark hook regression contract: gate/zero-bloat skip, triggers, format/toggle, Wave 1/2, and SKILL.md budget/frontmatter', () => {
  const agents = readText('AGENTS.md');
  const skill = readText('skills/neckbeard/SKILL.md');

  const agentsHook = validateMicroSparkHook(agents, 'AGENTS.md');
  const skillHook = validateMicroSparkHook(skill, 'skills/neckbeard/SKILL.md');
  assert.strictEqual(skillHook.msText, agentsHook.msText, 'skills/neckbeard/SKILL.md and AGENTS.md Micro-Spark hooks must match byte-for-byte');
  validatePrimarySkillBudgetAndFrontmatter(skill, 'skills/neckbeard/SKILL.md');

  // Zero-bloat: secondary skills must not duplicate the standalone Micro-Spark hook
  const subSkills = fs
    .readdirSync(p('skills'), { withFileTypes: true })
    .filter((d) => d.isDirectory() && d.name !== 'neckbeard')
    .map((d) => `skills/${d.name}/SKILL.md`)
    .sort();
  assert.ok(subSkills.length >= 7, `expected >= 7 secondary skills, got ${subSkills.length}`);
  for (const rel of subSkills) {
    assert.strictEqual(/CREW_MICROSPARK|SPARK_HYPOTHESIS/.test(readText(rel)), false, `${rel} must not duplicate Micro-Spark hook`);
  }

  // Hostile-input self-checks: validator must fail closed on every regression class
  const validHook = skillHook.msText + '\n';
  assert.throws(() => validateMicroSparkHook('- **Micro-Spark:** ' + 'x'.repeat(470) + '\n', 'hostile-oversized'), /<= 480 UTF-8 bytes/);
  assert.throws(() => validateMicroSparkHook(validHook.replace('CREW_MICROSPARK!=off/0', 'CREW_MICROSPARK'), 'hostile-env-gate'), /missing required token: CREW_MICROSPARK!=off\/0/);
  assert.throws(() => validateMicroSparkHook(validHook.replace('CREW_MICROSPARK_STANDALONE!=0', 'STANDALONE'), 'hostile-gate'), /missing required token: CREW_MICROSPARK_STANDALONE!=0/);
  assert.throws(() => validateMicroSparkHook(validHook.replace('$CREW_CONFIG_DIR/microspark.json', 'config.json'), 'hostile-config'), /missing required token: \$CREW_CONFIG_DIR\/microspark\.json/);
  assert.throws(() => validateMicroSparkHook(validHook.replace('skip cleanly if off/absent/trivial', 'always run'), 'hostile-skip'), /missing required token: skip cleanly if off\/absent\/trivial/);
  assert.throws(() => validateMicroSparkHook(validHook.replace('stalled retry', 'generic bug'), 'hostile-trigger'), /missing required token: stalled retry/);
  assert.throws(() => validateMicroSparkHook(validHook.replace('persona-contract|toggle', 'status'), 'hostile-toggle'), /missing required token: crew-flashmob microspark persona-contract\|toggle --persona neckbeard/);
  assert.throws(() => validateMicroSparkHook(validHook.replace('SPARK_HYPOTHESIS | id=SPK-##', 'HYPOTHESIS'), 'hostile-format'), /missing required token: 1-3 SPARK_HYPOTHESIS/);
  assert.throws(() => validateMicroSparkHook(validHook.replace('Wave 1/2', 'Wave 3'), 'hostile-wave'), /missing required token/);
  assert.throws(() => validateMicroSparkHook(validHook.replace('assumption failing ', 'Wave 3 '), 'hostile-wave3'), /must not claim Wave 3 eligibility/);
  assert.throws(() => validatePrimarySkillBudgetAndFrontmatter(skill + 'x'.repeat(MAX_PRIMARY_SKILL_BYTES), 'hostile-skill-size'), /<= 5120 UTF-8 bytes/);
  assert.throws(() => validatePrimarySkillBudgetAndFrontmatter(skill.replace('disable-model-invocation: true', 'disable-model-invocation: false'), 'hostile-auto-invoke'), /disable-model-invocation: true/);
  assert.throws(() => validatePrimarySkillBudgetAndFrontmatter(`---\nname: neckbeard\ndescription: "${'a'.repeat(141)}"\ndisable-model-invocation: true\n---\nbody\n`, 'hostile-desc'), /<= 140 UTF-8 bytes/);
});

test('standalone sloptimize & graph-navigation lazy-load contract, zero prompt bloat, no hardcoded local paths, and .gitignore protection', () => {
  const agents = readText('AGENTS.md');
  const skill = readText('skills/neckbeard/SKILL.md');

  // (a) Standalone instructions include the compact (<= 4 lines each) validate-environment-first lazy-load contracts
  const requiredGraphTokens = [
    'command -v st crew-graph',
    'test -f .crew/graph.json',
    'st graph stats',
    '--owner neckbeard --respect-owner',
    'crew-flashmob graph refresh',
    'graph-navigation.md',
    '$CREW_GRAPH_NAVIGATION_PROMPT',
    'executiveModel.graphNavigationPromptPath',
    '$CREW_CONFIG_DIR/registry.json',
  ];
  const requiredSloptimizeTokens = [
    'CREW_SLOPTIMIZE_MODE',
    'ST_DISABLED',
    'command -v st',
    'sloptimize.md',
    '$CREW_SLOPTIMIZE_PROMPT',
    'executiveModel.sloptimizePromptPath',
    '$CREW_CONFIG_DIR/registry.json',
  ];

  for (const [label, content] of [['AGENTS.md', agents], ['skills/neckbeard/SKILL.md', skill]]) {
    const pointerLines = content
      .split('\n')
      .filter((line) => /Graph nav|graph-navigation\.md|CREW_GRAPH_NAVIGATION_PROMPT/.test(line));
    assert.ok(pointerLines.length >= 1 && pointerLines.length <= 4, `${label} graph-nav pointer must be 1..4 lines, got ${pointerLines.length}`);

    const pointerText = pointerLines.join('\n');
    for (const token of requiredGraphTokens) {
      assert.ok(pointerText.includes(token), `${label} graph-nav pointer missing required token: ${token}`);
    }
    assert.match(pointerText, /non-code/i, `${label} graph-nav pointer must explicitly skip non-code work`);
    assert.match(pointerText, /unconfigured/i, `${label} graph-nav pointer must explicitly skip unconfigured repos`);
    assert.match(pointerText, /skip cleanly/i, `${label} graph-nav pointer must explicitly skip cleanly when inactive`);

    const stLines = content
      .split('\n')
      .filter((line) => /SlopTimize|sloptimize\.md|CREW_SLOPTIMIZE_PROMPT/.test(line));
    assert.ok(stLines.length >= 1 && stLines.length <= 4, `${label} sloptimize pointer must be 1..4 lines, got ${stLines.length}`);

    const stText = stLines.join('\n');
    for (const token of requiredSloptimizeTokens) {
      assert.ok(stText.includes(token), `${label} sloptimize pointer missing required token: ${token}`);
    }
    assert.match(stText, /disabled/i, `${label} sloptimize pointer must honor disabled opt-out`);
    assert.match(stText, /ordinary/i, `${label} sloptimize pointer must fall back to ordinary commands when inactive`);
  }

  // (b) Zero eager full-guide prompt bloat and zero hardcoded local user paths in committed files
  const eagerBloatPatterns = [
    /##\s*2\.\s*Tool Routing/i,
    /##\s*2\.\s*Everyday Usage/i,
    /st rustygraphify query --graph/i,
    /st rustygraphify explain --graph/i,
    /st rustygraphify scan --update/i,
    /st tee --key/i,
    /--budget\s+600/,
    /ST_GRAPH_BENCHMARK_SAMPLE/,
  ];

  const instructionFiles = [
    'AGENTS.md',
    'skills/neckbeard/SKILL.md',
    'skills/neckbeard-review/SKILL.md',
    'skills/neckbeard-audit/SKILL.md',
    'skills/neckbeard-rerun/SKILL.md',
    'skills/neckbeard-debt/SKILL.md',
    'skills/neckbeard-gain/SKILL.md',
    'skills/neckbeard-map/SKILL.md',
    'skills/neckbeard-memory/SKILL.md',
    'agents/neckbeard.md',
    'agents/neckbeard-reviewer.md',
    'rules/neckbeard.mdc',
    '.github/copilot-instructions.md',
  ];
  const strictLocalHomeRe = /\/(?:Users|home)\/|[A-Za-z]:\\{1,2}Users\\{1,2}/i;
  const concreteUserPathRe = /\/(?:Users|home)\/[A-Za-z0-9._-]+\/|[A-Za-z]:\\{1,2}Users\\{1,2}[A-Za-z0-9._-]+\\{1,2}/i;

  for (const rel of instructionFiles) {
    const text = readText(rel);
    for (const bloatRe of eagerBloatPatterns) {
      assert.ok(!bloatRe.test(text), `${rel} must not inline eager full graph-navigation guide (${bloatRe})`);
    }
    assert.ok(!strictLocalHomeRe.test(text), `${rel} must not contain hardcoded local home paths`);
    assert.ok(!text.includes('dev-' + 'shit'), `${rel} must not contain local workspace paths`);
  }

  // Hostile-input self-check: verify detectors fail closed on eager guide bloat and local user paths
  const hostileEagerBloat = 'st rustygraphify query --graph "$graph" --budget 600 SYMBOL';
  const hostileLocalPath = `${'/' + 'Users'}/alice/Crew/prompts/graph-navigation.md`;
  assert.ok(eagerBloatPatterns.some((re) => re.test(hostileEagerBloat)), 'bloat detector must catch eager guide snippets');
  assert.ok(strictLocalHomeRe.test(hostileLocalPath), 'strict path detector must catch local home paths');
  assert.ok(concreteUserPathRe.test(hostileLocalPath), 'concrete path detector must catch local user paths');
  assert.ok(
    concreteUserPathRe.test('const p = "C:\\\\Users\\\\alice\\\\project";'),
    'concrete path detector must catch JS double-escaped Windows user paths'
  );

  // Verify all tracked non-test, non-binary committed files have zero hardcoded local user paths
  const tracked = execFileSync('git', ['ls-files'], { cwd: ROOT, encoding: 'utf8' })
    .split('\n')
    .map((s) => s.trim())
    .filter((f) => f && !f.startsWith('test/') && !/\.(png|jpg|jpeg|gif|svg|ico|webp|pdf)$/i.test(f));
  for (const rel of tracked) {
    const abs = p(rel);
    if (!fs.existsSync(abs)) continue;
    const text = fs.readFileSync(abs, 'utf8');
    assert.ok(!concreteUserPathRe.test(text), `${rel} must not contain hardcoded local user paths`);
    assert.ok(!text.includes('dev-' + 'shit'), `${rel} must not contain local workspace paths`);
    assert.ok(!/github\.com\/openasocket\/rustygraphify/i.test(text), `${rel} must not reference private openasocket/rustygraphify URL`);
  }

  // (c) .gitignore protects local tool/scratch artifacts
  const gitignoreLines = readText('.gitignore')
    .split(/\r?\n/)
    .map((l) => l.trim());
  assert.ok(gitignoreLines.includes('/.crew/graph.json'), '.gitignore must include /.crew/graph.json');
  assert.ok(gitignoreLines.includes('/.propellerhead-graph/'), '.gitignore must include /.propellerhead-graph/');
  assert.ok(gitignoreLines.includes('/rustygraphify-out/'), '.gitignore must include /rustygraphify-out/');
  assert.ok(gitignoreLines.includes('.crew/flashmob/'), '.gitignore must include .crew/flashmob/');
  assert.ok(gitignoreLines.includes('/CLAUDE.md'), '.gitignore must include /CLAUDE.md');

  for (const samplePath of ['.crew/graph.json', '.propellerhead-graph/graph.json', 'rustygraphify-out/graph.json', '.crew/flashmob/run.json', 'CLAUDE.md']) {
    const ignored = execFileSync('git', ['check-ignore', '--no-index', samplePath], {
      cwd: ROOT,
      encoding: 'utf8',
    }).trim();
    assert.strictEqual(ignored, samplePath);
  }
});

test('ephemeral git commits in test/*.test.js disable commit.gpgsign so global GPG/SSH signing never hangs tests', () => {
  const unsafeCommitLineRe = /\b(?:execFileSync|spawnSync|git)\s*\([^;\n]*\[\s*['"]commit['"]/;
  const testDir = p('test');
  const testFiles = fs
    .readdirSync(testDir)
    .filter((f) => f.endsWith('.test.js') && f !== 'portable.test.js')
    .sort();

  for (const file of testFiles) {
    const lines = readText(path.join('test', file)).split(/\r?\n/);
    lines.forEach((line, idx) => {
      if (unsafeCommitLineRe.test(line)) {
        assert.fail(
          `test/${file}:${idx + 1} invokes git commit without -c commit.gpgsign=false (hangs under global commit.gpgsign=true): ${line.trim()}`
        );
      }
    });
  }

  // Hostile-input self-check: detector must catch raw ['commit', ...] calls
  assert.ok(
    unsafeCommitLineRe.test("execFileSync('git', ['commit', '-q', '-m', msg], { cwd: repo });"),
    'detector must catch unsigned-unprotected execFileSync git commit'
  );
  assert.ok(
    unsafeCommitLineRe.test("git(seedRepo, ['commit', '-m', 'init v1']);"),
    'detector must catch unsigned-unprotected git helper commit'
  );
  assert.strictEqual(
    unsafeCommitLineRe.test("git(seedRepo, ['-c', 'commit.gpgsign=false', 'commit', '-m', 'init v1']);"),
    false,
    'detector must accept -c commit.gpgsign=false git commit'
  );
});

function assertWellFormedSvgXml(svgText, label) {
  const trimmed = svgText.replace(/^\uFEFF/, '').trim();
  const withoutXmlDecl = trimmed.replace(/^<\?xml\s+[\s\S]*?\?>\s*/, '');
  assert.match(
    withoutXmlDecl,
    /^<svg\b[^>]*\bxmlns="http:\/\/www\.w3\.org\/2000\/svg"[^>]*>/,
    `${label} must start with <svg ... xmlns="http://www.w3.org/2000/svg">`
  );
  assert.ok(withoutXmlDecl.endsWith('</svg>'), `${label} must close with </svg>`);

  // Check XML comments for illegal '--' inside comment body or trailing '-'
  const commentRe = /<!--([\s\S]*?)-->/g;
  let cm;
  while ((cm = commentRe.exec(withoutXmlDecl)) !== null) {
    assert.ok(!cm[1].includes('--'), `${label} contains illegal "--" inside XML comment`);
    assert.ok(!cm[1].endsWith('-'), `${label} contains illegal trailing "-" inside XML comment`);
  }

  // Strip CDATA sections before checking for unescaped '&'
  const withoutCdata = withoutXmlDecl.replace(/<!\[CDATA\[[\s\S]*?\]\]>/g, '');
  const unescapedAmp = /&(?!amp;|lt;|gt;|quot;|apos;|#\d+;|#x[0-9a-fA-F]+;)/;
  assert.ok(!unescapedAmp.test(withoutCdata), `${label} contains unescaped "&"`);

  // Verify balanced XML tags (ignoring comments, CDATA, processing instructions, DOCTYPE)
  const stripped = withoutCdata
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/<\?[\s\S]*?\?>/g, '')
    .replace(/<!DOCTYPE[\s\S]*?>/gi, '');
  const tagRe = /<(\/?)([A-Za-z_][\w.:-]*)((?:"[^"]*"|'[^']*'|[^>"'])*?)(\/?)>/g;
  assert.ok(
    !/[<>]/.test(stripped.replace(tagRe, '')),
    `${label} contains stray unescaped "<" or ">" in XML text`
  );
  const stack = [];
  let rootCount = 0;
  let m;
  while ((m = tagRe.exec(stripped)) !== null) {
    const isClosing = m[1] === '/';
    const tagName = m[2];
    const isSelfClosing = m[4] === '/';
    assert.ok(!(isClosing && isSelfClosing), `${label} has malformed closing self-closed tag </${tagName}/>`);
    if (isClosing) {
      assert.ok(stack.length > 0, `${label} has unmatched closing tag </${tagName}>`);
      const expected = stack.pop();
      assert.strictEqual(tagName, expected, `${label} mismatched closing tag </${tagName}>, expected </${expected}>`);
    } else {
      if (stack.length === 0) rootCount += 1;
      if (!isSelfClosing) stack.push(tagName);
    }
  }
  assert.strictEqual(stack.length, 0, `${label} has unclosed XML tag(s): ${stack.join(', ')}`);
  assert.strictEqual(rootCount, 1, `${label} must have exactly one root <svg> element`);
}

test('all assets/*.svg files are valid UTF-8 and well-formed XML', () => {
  const assetsDir = p('assets');
  const svgFiles = fs
    .readdirSync(assetsDir)
    .filter((name) => name.endsWith('.svg'))
    .sort();
  assert.ok(svgFiles.length >= 4, `expected at least 4 SVG files in assets/, found ${svgFiles.length}`);
  assert.ok(svgFiles.includes('badge.svg'), 'assets/badge.svg must exist');
  assert.ok(svgFiles.includes('seal.svg'), 'assets/seal.svg must exist');
  assert.ok(svgFiles.includes('seal-dark.svg'), 'assets/seal-dark.svg must exist');
  assert.ok(svgFiles.includes('seal-light.svg'), 'assets/seal-light.svg must exist');

  const decoder = new TextDecoder('utf-8', { fatal: true });
  for (const name of svgFiles) {
    const rel = path.join('assets', name);
    const abs = p(rel);
    const rawBuf = fs.readFileSync(abs);
    let text;
    assert.doesNotThrow(() => {
      text = decoder.decode(rawBuf);
    }, `${rel} must be valid UTF-8`);

    assertWellFormedSvgXml(text, rel);

    const pyRes = spawnSync(
      'python3',
      ['-c', 'import sys, xml.etree.ElementTree as ET; ET.parse(sys.argv[1])', abs],
      { encoding: 'utf8', timeout: 10000 }
    );
    if (!pyRes.error || pyRes.error.code !== 'ENOENT') {
      assert.strictEqual(pyRes.status, 0, `python3 XML parse failed for ${rel}: ${pyRes.stderr}`);
    }

    const lintRes = spawnSync('xmllint', ['--noout', abs], { encoding: 'utf8', timeout: 10000 });
    if (!lintRes.error || lintRes.error.code !== 'ENOENT') {
      assert.strictEqual(lintRes.status, 0, `xmllint failed for ${rel}: ${lintRes.stderr}`);
    }
  }

  // Hostile-input self-checks: validator must fail closed on malformed SVGs
  assert.throws(
    () => assertWellFormedSvgXml('<svg xmlns="http://www.w3.org/2000/svg"><title>A & B</title></svg>', 'hostile-amp'),
    /unescaped "&"/
  );
  assert.throws(
    () => assertWellFormedSvgXml('<svg xmlns="http://www.w3.org/2000/svg"><!-- bad -- comment --></svg>', 'hostile-comment'),
    /illegal "--"/
  );
  assert.throws(
    () => assertWellFormedSvgXml('<svg xmlns="http://www.w3.org/2000/svg"><g><title>x</g></svg>', 'hostile-balance'),
    /mismatched closing tag/
  );
  assert.throws(
    () => assertWellFormedSvgXml('<svg width="10" height="10"></svg>', 'hostile-xmlns'),
    /xmlns="http:\/\/www\.w3\.org\/2000\/svg"/
  );
  assert.throws(
    () => assertWellFormedSvgXml('<svg xmlns="http://www.w3.org/2000/svg"><title>1 < 2</title></svg>', 'hostile-lt'),
    /stray unescaped "<" or ">"/
  );
  assert.throws(
    () => assertWellFormedSvgXml('<svg xmlns="http://www.w3.org/2000/svg"><title>2 > 1</title></svg>', 'hostile-gt'),
    /stray unescaped "<" or ">"/
  );
});

test('verification seals enforce 512x512 RGBA transparent canvas, dark-default polarity, and exact PNG/SVG parity', () => {
  const zlib = require('zlib');
  const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

  function inspectPng512Rgba(rel) {
    const buf = fs.readFileSync(p(rel));
    assert.ok(buf.length > 33 && buf.subarray(0, 8).equals(PNG_SIG), `${rel} must have valid PNG signature`);
    assert.strictEqual(buf.subarray(12, 16).toString('ascii'), 'IHDR', `${rel} must start with IHDR`);
    const width = buf.readUInt32BE(16);
    const height = buf.readUInt32BE(20);
    const bitDepth = buf[24];
    const colorType = buf[25];
    assert.strictEqual(width, 512, `${rel} width must be 512`);
    assert.strictEqual(height, 512, `${rel} height must be 512`);
    assert.strictEqual(bitDepth, 8, `${rel} bit depth must be 8`);
    assert.strictEqual(colorType, 6, `${rel} color type must be 6 (RGBA)`);

    // Extract IDAT chunks and verify top-left corner pixel (0,0) is transparent outside the serrated rosette
    const idatParts = [];
    let offset = 8;
    while (offset + 12 <= buf.length) {
      const len = buf.readUInt32BE(offset);
      const type = buf.subarray(offset + 4, offset + 8).toString('ascii');
      if (type === 'IDAT') {
        idatParts.push(buf.subarray(offset + 8, offset + 8 + len));
      }
      offset += 12 + len;
    }
    const raw = zlib.inflateSync(Buffer.concat(idatParts));
    const stride = 1 + width * 4;
    assert.strictEqual(raw.length, stride * height, `${rel} inflated RGBA buffer size mismatch`);
    // Pixel (0,0) on scanline 0 (after filter byte): any PNG filter (None/Sub/Up/Avg/Paeth) leaves first pixel raw
    const alphaTopLeft = raw[4];
    assert.strictEqual(alphaTopLeft, 0, `${rel} outer corner (0,0) must be transparent (alpha=0), got ${alphaTopLeft}`);
    return buf;
  }

  const pairs = [
    ['assets/seal.png', 'assets/seal.svg'],
    ['assets/seal-dark.png', 'assets/seal-dark.svg'],
    ['assets/seal-light.png', 'assets/seal-light.svg'],
  ];

  const pngByPath = {};
  const svgByPath = {};
  for (const [pngRel, svgRel] of pairs) {
    const pngBuf = inspectPng512Rgba(pngRel);
    const svgText = readText(svgRel);
    assert.match(svgText, /\bwidth="512"/, `${svgRel} must declare width="512"`);
    assert.match(svgText, /\bheight="512"/, `${svgRel} must declare height="512"`);
    assert.match(svgText, /\bviewBox="0 0 512 512"/, `${svgRel} must declare viewBox="0 0 512 512"`);
    const m = svgText.match(/href="data:image\/png;base64,([A-Za-z0-9+/=]+)"/);
    assert.ok(m, `${svgRel} must embed lossless PNG data URI`);
    const embedded = Buffer.from(m[1], 'base64');
    assert.strictEqual(
      embedded.equals(pngBuf),
      true,
      `${svgRel} embedded PNG must match ${pngRel} byte-for-byte`
    );
    pngByPath[pngRel] = pngBuf;
    svgByPath[svgRel] = svgText;
  }

  // Dark-identity polarity contract: default seal.{png,svg} === seal-dark.{png,svg} !== seal-light.{png,svg}
  assert.strictEqual(
    pngByPath['assets/seal.png'].equals(pngByPath['assets/seal-dark.png']),
    true,
    'Dark-identity persona: assets/seal.png must match assets/seal-dark.png'
  );
  assert.strictEqual(
    svgByPath['assets/seal.svg'],
    svgByPath['assets/seal-dark.svg'],
    'Dark-identity persona: assets/seal.svg must match assets/seal-dark.svg'
  );
  assert.strictEqual(
    pngByPath['assets/seal-dark.png'].equals(pngByPath['assets/seal-light.png']),
    false,
    'assets/seal-dark.png and assets/seal-light.png must be distinct themes'
  );

  // README must render the square medallion with prefers-color-scheme <picture> switching
  const readme = readText('README.md');
  assert.match(readme, /srcset="assets\/seal-dark\.png"/, 'README.md must reference assets/seal-dark.png');
  assert.match(readme, /srcset="assets\/seal-light\.png"/, 'README.md must reference assets/seal-light.png');
  assert.match(readme, /src="assets\/seal\.png"\s+width="210"/, 'README.md must render square seal at width="210"');
});

test('package.json files allowlist and .github/workflows/ci.yml hygiene', () => {
  const pkg = readJson('package.json');
  assert.ok(Array.isArray(pkg.files) && pkg.files.length > 0, 'package.json must declare a non-empty files allowlist');

  for (const required of [
    'AGENTS.md',
    'INSTALL.md',
    'LICENSE',
    'README.md',
    'SPEC.md',
    'crew-persona.json',
    'plugin.json',
    'gemini-extension.json',
    '.claude-plugin/',
    '.codex-plugin/',
    '.cursor-plugin/',
    '.grok-plugin/',
    '.github/plugin/',
    '.github/copilot-instructions.md',
    '.opencode/',
    '.crew/sparks.example.yaml',
    'agents/',
    'assets/*.svg',
    'docs/',
    'engine/',
    'hooks/',
    'lib/',
    'pi-extension/',
    'rules/',
    'scripts/',
    'skills/',
  ]) {
    assert.ok(pkg.files.includes(required), `package.json files allowlist missing "${required}"`);
  }

  const normalizeEntry = (entry) =>
    String(entry || '')
      .replace(/^\.\//, '')
      .replace(/\/+$/, '');
  const normalizedFiles = pkg.files.map(normalizeEntry);

  const excludedExact = new Set([
    'assets',
    'assets/*',
    'assets/**',
    'test',
    '.neckbeard.json',
    '.crew',
    '.crew/graph.json',
    '.crew/flashmob',
    'CLAUDE.md',
    '.github',
    '.github/workflows',
    '.iconset',
    '.maestro',
    '.DS_Store',
    '.propellerhead-graph',
    'rustygraphify-out',
  ]);
  const excludedPrefixes = [
    'test/',
    '.crew/flashmob/',
    '.github/workflows/',
    '.iconset/',
    '.maestro/',
    '.propellerhead-graph/',
    'rustygraphify-out/',
  ];
  for (const entry of normalizedFiles) {
    assert.ok(!excludedExact.has(entry), `package.json files allowlist must exclude "${entry}"`);
    assert.ok(!/\.png$/i.test(entry), `package.json files allowlist must exclude PNG entry "${entry}"`);
    assert.ok(!/(?:^|\/)\.DS_Store$/.test(entry), `package.json files allowlist must exclude .DS_Store entry "${entry}"`);
    for (const prefix of excludedPrefixes) {
      assert.ok(!entry.startsWith(prefix), `package.json files allowlist must exclude "${entry}" (matches "${prefix}")`);
    }
  }

  assert.strictEqual(fs.existsSync(p('.github/workflows/ci.yml')), true, '.github/workflows/ci.yml must exist');
  const ciYml = readText('.github/workflows/ci.yml');
  assert.match(ciYml, /contents:\s*read/, 'ci.yml must declare read-only contents permission');
  assert.match(ciYml, /persist-credentials:\s*false/, 'ci.yml checkout must set persist-credentials: false');
  assert.match(ciYml, /timeout-minutes:\s*10/, 'ci.yml must set timeout-minutes: 10');
  assert.ok(ciYml.includes('npm test'), 'ci.yml must run npm test');
  assert.ok(ciYml.includes('npm pack --dry-run'), 'ci.yml must verify npm pack --dry-run');
  assert.match(ciYml, /'20'/, 'ci.yml matrix must include Node 20');
  assert.match(ciYml, /'22'/, 'ci.yml matrix must include Node 22');

  const usesLines = ciYml.match(/^\s*-?\s*uses:\s*\S+/gm) || [];
  assert.ok(usesLines.length >= 2, 'ci.yml must pin checkout and setup-node actions');
  for (const line of usesLines) {
    assert.match(
      line,
      /uses:\s+[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+@[0-9a-f]{40}\b/,
      `ci.yml action must be SHA-pinned: ${line.trim()}`
    );
  }
});

test('agents/*.md turn caps align with CrewFlashMob v0.8.8 floors and skills/agents have no soft tool-call caps', () => {
  const CREW_FLASHMOB_HARD_MAX = 500;
  const CREW_FLASHMOB_READONLY_FLOOR = 350;
  const SOFT_TOOL_CALL_CAP_RE = /\b(?:at most|no more than|max(?:imum)?|cap(?:ped)? at|limit(?:ed)? to)\s+\d+\s+(?:tool[\s-]*calls?|turns?)\b/i;

  function parseAgentTurnCaps(raw, label) {
    const fmMatch = raw.match(/^---\r?\n([\s\S]*?)\r?\n---/);
    assert.ok(fmMatch, `${label} must start with YAML frontmatter`);
    const fm = fmMatch[1];
    const matches = [...fm.matchAll(/^(maxTurns|max_turns)\s*:\s*(.+?)\s*$/gm)];
    assert.ok(matches.length >= 1, `${label} must declare maxTurns in YAML frontmatter`);
    return matches.map((m) => {
      const key = m[1];
      const rawVal = m[2];
      assert.match(rawVal, /^\d+$/, `${label} ${key} must be a positive integer, got "${rawVal}"`);
      return { key, value: Number(rawVal) };
    });
  }

  function validateAgentTurnFloor(raw, label, { isReadOnlyReviewer = false } = {}) {
    const caps = parseAgentTurnCaps(raw, label);
    const floor = isReadOnlyReviewer ? CREW_FLASHMOB_READONLY_FLOOR : CREW_FLASHMOB_HARD_MAX;
    for (const { key, value } of caps) {
      assert.ok(
        value >= floor,
        `${label} ${key}=${value} is below CrewFlashMob v0.8.8 floor (${floor})`
      );
    }
    return caps;
  }

  const agentFiles = fs
    .readdirSync(p('agents'), { withFileTypes: true })
    .filter((d) => d.isFile() && d.name.endsWith('.md'))
    .map((d) => `agents/${d.name}`)
    .sort();
  assert.ok(agentFiles.length >= 2, `expected >= 2 agent definitions in agents/, got ${agentFiles.length}`);

  const capsByAgent = Object.create(null);
  for (const rel of agentFiles) {
    const raw = readText(rel);
    const caps = validateAgentTurnFloor(raw, rel, { isReadOnlyReviewer: false });
    capsByAgent[rel] = caps[0].value;
    assert.strictEqual(
      SOFT_TOOL_CALL_CAP_RE.test(raw),
      false,
      `${rel} must not contain a soft tool-call or turn cap`
    );
  }
  assert.strictEqual(capsByAgent['agents/neckbeard.md'], 500);
  assert.strictEqual(capsByAgent['agents/neckbeard-reviewer.md'], 500);

  const skillFiles = fs
    .readdirSync(p('skills'), { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => `skills/${d.name}/SKILL.md`)
    .sort();
  assert.ok(skillFiles.length >= 8, `expected >= 8 skills, got ${skillFiles.length}`);
  for (const rel of skillFiles) {
    const raw = readText(rel);
    assert.strictEqual(
      SOFT_TOOL_CALL_CAP_RE.test(raw),
      false,
      `${rel} must not contain a soft tool-call or turn cap`
    );
    assert.strictEqual(
      /^(?:maxTurns|max_turns)\s*:/m.test(raw),
      false,
      `${rel} must not hardcode a low turn cap`
    );
  }

  // Hostile-input checks: low caps and soft tool-call caps must be rejected
  assert.throws(
    () => validateAgentTurnFloor('---\nname: x\nmaxTurns: 30\n---\nbody\n', 'hostile-worker'),
    /below CrewFlashMob v0\.8\.8 floor \(500\)/
  );
  assert.throws(
    () => validateAgentTurnFloor('---\nname: x\nmaxTurns: 499\n---\nbody\n', 'hostile-worker-edge'),
    /below CrewFlashMob v0\.8\.8 floor \(500\)/
  );
  assert.throws(
    () => validateAgentTurnFloor('---\nname: x\nmax_turns: 20\n---\nbody\n', 'hostile-reviewer', { isReadOnlyReviewer: true }),
    /below CrewFlashMob v0\.8\.8 floor \(350\)/
  );
  assert.throws(
    () => validateAgentTurnFloor('---\nname: x\nmaxTurns: 349\n---\nbody\n', 'hostile-reviewer-edge', { isReadOnlyReviewer: true }),
    /below CrewFlashMob v0\.8\.8 floor \(350\)/
  );
  assert.strictEqual(SOFT_TOOL_CALL_CAP_RE.test('Use at most 20 tool calls for this audit.'), true);
  assert.strictEqual(SOFT_TOOL_CALL_CAP_RE.test('Limit to 25 tool-calls per worker.'), true);
});
