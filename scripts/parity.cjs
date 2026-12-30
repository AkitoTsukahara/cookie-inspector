const { inspect } = require('../target/js/cookie_inspector_wasm.js');
const { readFileSync } = require('node:fs');
const { execFileSync } = require('node:child_process');
const assert = require('node:assert/strict');

const input = readFileSync('fixtures/response.txt', 'utf8');
const policy = readFileSync('fixtures/policy.toml', 'utf8');
const url = 'https://app.example.org/login';
for (const options of [[], [url], [url, policy]]) {
  const args = ['inspect', '--format', 'json'];
  if (options.length) args.push('--url', url);
  if (options.length === 2) args.push('--policy', 'fixtures/policy.toml');
  const native = execFileSync('target/debug/cookie-inspector', args, {input, encoding:'utf8'});
  const wasm = inspect(input, ...options);
  assert(!native.includes('fixture-secret') && !wasm.includes('fixture-secret'));
  assert.deepEqual(JSON.parse(wasm), JSON.parse(native));
}
assert.throws(() => inspect('id=fixture-secret\0'), e => !String(e).includes('fixture-secret'));
console.log('CLI and WebAssembly outputs match for all fixture cases.');

const {compare} = require('../target/js/cookie_inspector_wasm.js');
const {mkdtempSync, writeFileSync, rmSync} = require('node:fs');
const {join} = require('node:path');
const {tmpdir} = require('node:os');
const contract = require('../fixtures/contract.json');
const dir = mkdtempSync(join(tmpdir(), 'cookie-fixture-'));
try {
  const policyPath = join(dir, 'policy.toml');
  writeFileSync(policyPath, contract.policy);
  const snapshots = contract.cases.map(({field, rules, deletion}, index) => {
    const cli = (options) => execFileSync('target/debug/cookie-inspector',
      ['inspect', ...options], {input:field, encoding:'utf8'});
    const report = inspect(field, undefined, contract.policy);
    const native = cli(['--format', 'json', '--policy',policyPath]);
    assert(!report.includes('fixture-secret') && !native.includes('fixture-secret'));
    assert.deepEqual(JSON.parse(report), JSON.parse(native));
    const {findings,cookies} = JSON.parse(report);
    for (const rule of rules) assert(findings.some(f=>f.rule===rule), rule);
    if (!rules.length) assert.equal(findings.length,0);
    assert.equal(cookies[0].metadata.is_deletion,deletion);
    const data = cli(['--url',url,'--format','snapshot']);
    assert(!data.includes('fixture-secret'));
    writeFileSync(join(dir,String(index)), data);
    return data;
  });
  const inconsistent = JSON.parse(execFileSync('target/debug/cookie-inspector',
    ['inspect','--url',url,'--format','snapshot'], {input:'sid=fixture-secret; Path=/',encoding:'utf8'}));
  inconsistent.cookies[0].key.path = '/elsewhere';
  const broken = JSON.stringify(inconsistent);
  const badPath = join(dir,'broken');
  writeFileSync(badPath,broken);
  assert.throws(() => compare(snapshots[0],broken), /invalid or unsupported snapshot/);
  assert.throws(() => compare(broken,snapshots[0]), /invalid or unsupported snapshot/);
  for (const args of [['inspect','--saved',badPath],['diff',join(dir,'0'),badPath]]) {
    const result = require('node:child_process').spawnSync('target/debug/cookie-inspector',args,{encoding:'utf8'});
    assert.equal(result.status,2);
    assert.equal(result.stdout,'');
    assert.equal(result.stderr.trim(),'cookie-inspector: invalid or unsupported snapshot');
  }
  const diff = JSON.parse(compare(snapshots[0],snapshots[1]));
  const native = execFileSync('target/debug/cookie-inspector',
    ['diff',join(dir,'0'),join(dir,'1'),'--format','json'], {encoding:'utf8'});
  assert.deepEqual(diff,JSON.parse(native));
  assert(diff.changes.some(c=>c.change==='weakened' && c.subject==='secure'));
  console.log('Attribute, deletion, policy and diff fixtures passed.');
} finally { rmSync(dir,{recursive:true,force:true}); }
