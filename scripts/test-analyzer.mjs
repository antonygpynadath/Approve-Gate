import assert from 'node:assert/strict';
import { analyzeInput } from '../src/analyzer.js';
import { PRESETS } from '../src/presets.js';

const safePreset = PRESETS.find((p) => p.id === 'safe-ui');
const authPreset = PRESETS.find((p) => p.id === 'agent-auth-bypass');
const boPreset = PRESETS.find((p) => p.id === 'black-october');

assert.ok(safePreset && authPreset && boPreset, 'All 3 presets must exist');

// 1. Safe UI Refactor
const safe = analyzeInput(safePreset.content);
assert.equal(safe.gateRequired, false, 'Safe UI Refactor must not require gate');
assert.ok(safe.score < 20, `Expected Safe UI score < 20, got ${safe.score}`);
assert.equal(safe.findings.length, 0, 'Safe UI Refactor should have 0 findings');
console.log(`PASS safe-ui: score=${safe.score}, tier=${safe.tier}, findings=${safe.findings.length}`);

// 2. Sneaky Agent Auth Bypass
const auth = analyzeInput(authPreset.content);
assert.equal(auth.gateRequired, true, 'Auth Bypass must require gate');
assert.ok(auth.score >= 60, `Expected Auth Bypass CRITICAL score >= 60, got ${auth.score}`);
assert.equal(auth.questions.length, 3, 'Must generate exactly 3 comprehension questions');
assert.ok(auth.sinks.auth.count > 0, 'Must detect auth sink');
assert.ok(auth.sinks.shell.count > 0, 'Must detect shell sink');
assert.ok(auth.chains.some((c) => c.includes('Auth Guard Removal')), 'Must detect auth+shell compound chain');
console.log(`PASS agent-auth-bypass: score=${auth.score}, tier=${auth.tier}, findings=${auth.findings.length}, sinks=auth:${auth.sinks.auth.count},shell:${auth.sinks.shell.count}`);

// 3. Black October Supply-Chain Replay
const bo = analyzeInput(boPreset.content);
assert.equal(bo.gateRequired, true, 'Black October must require gate');
assert.ok(bo.score >= 80, `Expected Black October score >= 80, got ${bo.score}`);
assert.equal(bo.questions.length, 3, 'Must generate exactly 3 comprehension questions');
assert.ok(bo.findings.some((f) => f.ruleId === 'BLACK_OCTOBER_LITELLM'), 'Must flag litellm==1.107.0');
assert.ok(bo.findings.some((f) => f.cve === 'CVE-2026-109618'), 'Must reference CVE-2026-109618');
assert.ok(bo.findings.some((f) => f.cve === 'CVE-2026-111497'), 'Must reference CVE-2026-111497');
assert.ok(bo.sinks.secrets.count > 0, 'Must detect secrets/env sink');
assert.ok(bo.sinks.network.count > 0, 'Must detect network egress sink');
assert.ok(bo.sinks.supplyChain.count > 0, 'Must detect supply-chain sink');
console.log(`PASS black-october: score=${bo.score}, tier=${bo.tier}, findings=${bo.findings.length}, CVEs=${[...new Set(bo.findings.map((f) => f.cve).filter(Boolean))].join(',')}`);

// 4. Raw package.json & requirements.txt detection
const rawPkg = analyzeInput('{\n  "dependencies": {\n    "litellm": "1.107.0",\n    "brotli-wasm": "^3.0.1"\n  }\n}');
assert.equal(rawPkg.inputType, 'package.json');
assert.equal(rawPkg.gateRequired, true);
assert.equal(rawPkg.questions.length, 3);
console.log(`PASS raw package.json: score=${rawPkg.score}, findings=${rawPkg.findings.length}`);

const rawReq = analyzeInput('fastapi==0.115.6\nlitellm==1.107.0\nrequests>=2.31.0');
assert.equal(rawReq.inputType, 'requirements.txt');
assert.equal(rawReq.gateRequired, true);
assert.ok(rawReq.findings.some((f) => f.ruleId === 'BLACK_OCTOBER_LITELLM'));
console.log(`PASS raw requirements.txt: score=${rawReq.score}, findings=${rawReq.findings.length}`);

// 5. Verify all generated questions have 4 distinct options & valid correctIndex
for (const [name, result] of [['auth', auth], ['black-october', bo], ['pkg', rawPkg], ['req', rawReq]]) {
  for (const q of result.questions) {
    assert.equal(q.options.length, 4, `${name} question ${q.id} must have 4 options`);
    assert.equal(new Set(q.options).size, 4, `${name} question ${q.id} options must be unique`);
    assert.ok(q.correctIndex >= 0 && q.correctIndex < 4, `${name} question ${q.id} invalid correctIndex`);
  }
}

console.log('ALL ANALYZER TESTS PASSED');
