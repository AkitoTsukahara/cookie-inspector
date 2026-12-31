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
  const {inspectWithOptions} = require('../target/js/cookie_inspector_wasm.js');
  const {spawnSync} = require('node:child_process');
  const timed = 'sid=fixture-secret; HttpOnly; SameSite=Lax; Expires=Thu, 01 Jan 1970 00:00:10 GMT';
  const config = "version=1\n[[suppress]]\nrule='secure-missing'\ncookie='sid'\nreason='fixture-secret'\nexpires='1970-01-02'";
  writeFileSync(policyPath,config);
  assert.equal(inspect(timed,url),inspectWithOptions(timed,url));
  for (const evidence of ['static','issued']) {
    for (const [now,deletion,status] of [[undefined,null,'time_unknown'],[0,false,'active'],[10,true,'active'],[86400,true,'expired']]) {
      const args = ['inspect','--format','json','--url',url,'--policy',policyPath,'--evidence',evidence];
      if (now !== undefined) args.push('--now',String(now));
      const native = execFileSync('target/debug/cookie-inspector',args,{input:timed,encoding:'utf8'});
      const js = inspectWithOptions(timed,url,config,now,evidence);
      assert(!(native+js).includes('fixture-secret'));
      const result = JSON.parse(js);
      assert.deepEqual(result,JSON.parse(native));
      assert.equal(result.evidence,evidence);
      assert.equal(result.cookies[0].metadata.is_deletion,deletion);
      assert.equal(result.findings.find(f=>f.rule==='secure-missing')?.exception_status,deletion ? undefined : status);
      const activeCookie = timed.split('; Expires')[0];
      const activeReport = JSON.parse(inspectWithOptions(activeCookie,url,config,now,evidence));
      assert.equal(activeReport.findings.find(f=>f.rule==='secure-missing').exception_status,status);
      assert.deepEqual(activeReport, JSON.parse(execFileSync('target/debug/cookie-inspector',args,{input:activeCookie})));
    }
  }
  for (const time of [NaN, Infinity, 1.5, 2**53]) assert.throws(()=>inspectWithOptions(timed,url,config,time));
  assert.throws(()=>inspectWithOptions(timed,url,config,0,'stored'));
  const file = join(dir,'limits.txt');
  const line = 'sid=fixture-secret; Secure; HttpOnly; SameSite=Lax';
  for (const boundary of [
    'sid=fixture-secret'+'é'.repeat((16384-18)/2),
    Array(256).fill(line).join('\n'),
    line.padEnd(16383)+'\n'+(' '.repeat(16383)+'\n').repeat(63),
  ]) {
    for (const extra of ['',boundary.includes('\n')?'\n'+line:'x']) {
      const data = boundary+extra;
      writeFileSync(file,data);
      const cli = spawnSync('target/debug/cookie-inspector',['inspect',file,'--format','json'],
        {encoding:'utf8',maxBuffer:4194304});
      assert(!(cli.stdout+cli.stderr).includes('fixture-secret'));
      assert.equal(cli.status,extra?2:0);
      if (extra) assert.throws(()=>inspect(data),e=>!String(e).includes('fixture-secret'));
      else assert.deepEqual(JSON.parse(inspect(data)),JSON.parse(cli.stdout));
    }
  }
  const invalid = line+'\nAuthorization: Bearer fixture-secret\0';
  const partial = inspect(invalid);
  assert(!partial.includes('fixture-secret'));
  assert.equal(JSON.parse(partial).complete,false);
  assert.equal(JSON.parse(partial).cookies[1],null);
  const failure = spawnSync('target/debug/cookie-inspector',['inspect','--format','snapshot'],{encoding:'utf8',input:invalid});
  assert.equal(failure.status,2);
  assert.equal(failure.stdout,'');
  assert(!failure.stderr.includes('fixture-secret'));
  const life = "version=1\n[[cookie]]\nmatch='tenant:sid'\npurpose='session'\n[cookie.require]\nmax_lifetime='1h'";
  writeFileSync(policyPath,life);
  for (const [suffix,verdict,reason] of [
    ['',undefined,null],['; Max-Age=3600',undefined,null],['; Max-Age=3601','violation',null],
    ['; Max-Age=bad','unknown','invalid_expiry'],['; Expires=01 Jan 70 00:00:10 GMT','unknown','time_unknown']
  ]) {
    const data = 'tenant:sid=fixture-secret; Path=/a:b@x=y'+suffix;
    const js = inspectWithOptions(data,url,life,undefined,'static');
    const native = execFileSync('target/debug/cookie-inspector',
      ['inspect','--format','json','--policy',policyPath,'--url',url,'--evidence','static'],{input:data,encoding:'utf8'});
    assert(!(native+js).includes('fixture-secret'));
    const doc = JSON.parse(js);
    assert.deepEqual(doc,JSON.parse(native));
    assert.equal(doc.cookies[0].key.path,'/a:b@x=y');
    const cap = doc.findings.find(f=>f.rule==='policy-lifetime');
    assert.equal(cap?.verdict,verdict);
    assert.equal(cap?.reason ?? null,reason);
    assert(doc.findings.every(f=>f.claim!=='observed'));
  }
  const mixed = line+'\r\n\r\nCookie:sid=fixture-secret\r\nx=fixture-secret; SameSite=None';
  const nativeMixed = execFileSync('target/debug/cookie-inspector',['inspect','--format','json'],{input:mixed,encoding:'utf8'});
  const wasmMixed = inspect(mixed);
  assert(!(nativeMixed+wasmMixed).includes('fixture-secret'));
  assert.deepEqual(JSON.parse(nativeMixed),JSON.parse(wasmMixed));
  assert(JSON.parse(wasmMixed).findings.some(f=>f.line===4 && f.field_index===3 && f.claim==='predicted'));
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
  const diagnose = (field, address, config) => {
    const args = ['inspect','--url',address,'--format','json'];
    if (config) {
      writeFileSync(policyPath,config);
      args.push('--policy',policyPath);
    }
    const native = execFileSync('target/debug/cookie-inspector',args,{input:field,encoding:'utf8'});
    assert(!native.includes('fixture-secret'));
    assert.deepEqual(JSON.parse(inspect(field,address,config)),JSON.parse(native));
    return JSON.parse(native);
  };
  for (const [address,origin,domain,path] of [
    ['https://APP.example.org:443/a/../b','https://app.example.org','app.example.org','/'],
    ['https://bücher.example/a/%2e%2e/b/c','https://xn--bcher-kva.example','xn--bcher-kva.example','/b'],
    ['http://[0:0:0:0:0:0:0:1]:80/a/login','http://[::1]','[::1]','/a'],
    ['https://app.example.org:8443/a%2Fb/c','https://app.example.org:8443','app.example.org','/a%2Fb'],
  ]) {
    const config = "version=1\n[[cookie]]\nmatch='sid'\npurpose='session'\norigin='"+origin+"'";
    const report = diagnose('sid=fixture-secret',address,config);
    assert.equal(report.cookies[0].key.domain,domain);
    assert.equal(report.cookies[0].key.path,path);
    assert(!report.findings.some(f=>f.rule==='undeclared-cookie' || f.rule==='policy-origin'));
  }
  for (const bad of ['https://fixture-secret@example.org','https://example.org/?fixture-secret','https://example.org/#fixture-secret']) {
    assert.throws(()=>inspect('sid=demo',bad),e=>!String(e).includes('fixture-secret'));
    const result = require('node:child_process').spawnSync('target/debug/cookie-inspector',
      ['inspect','--url',bad],{input:'sid=demo',encoding:'utf8'});
    assert.equal(result.status,2);
    assert(!(result.stdout+result.stderr).includes('fixture-secret'));
  }
  assert(diagnose('sid=fixture-secret; Domain=org',url).findings.some(f=>
    f.rule==='domain-public-suffix' && f.claim==='predicted'));
  for (const test of require('./boundaries.cjs')) {
    const report = diagnose(test.field,'https://app.example.org/account/login');
    const cookie = report.cookies[0];
    assert.equal(cookie.key?.path ?? null,test.path,test.id);
    assert.equal(cookie.metadata.is_deletion,test.deletion,test.id);
    assert.deepEqual(report.findings.filter(f=>f.verdict==='unknown').map(f=>f.reason),test.unknown,test.id);
  }
  const snapshot = field => execFileSync('target/debug/cookie-inspector',
    ['inspect','--url',url,'--format','snapshot'],{input:field,encoding:'utf8'});
  const insecure = snapshot('sid=fixture-secret; SameSite=None; HttpOnly');
  const secure = snapshot('sid=fixture-secret; SameSite=None; HttpOnly; Secure');
  for (const [before,after,expected] of [
    [insecure,secure,'resolved_violation'],[secure,insecure,'new_violation'],
    [insecure,snapshot('sid=demo; Secure; HttpOnly'),'unknown'],
    [insecure,snapshot('other=demo; Secure'),'unobserved'],
  ]) {
    const paths = ['before','after'].map(name=>join(dir,name));
    writeFileSync(paths[0],before);
    writeFileSync(paths[1],after);
    const native = JSON.parse(execFileSync('target/debug/cookie-inspector',
      ['diff',...paths,'--format','json'],{encoding:'utf8'}));
    assert.deepEqual(JSON.parse(compare(before,after)),native);
    const relevant = native.changes.filter(c=>c.subject==='samesite-none-insecure');
    if (expected==='unobserved') {
      assert(native.changes.some(c=>c.change==='unobserved'));
      assert.equal(relevant.length,0);
    } else assert.deepEqual(relevant.map(c=>c.change),[expected]);
  }
  console.log('URL, policy, suffix, boundary and bidirectional diff checks passed.');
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

const {lifecycle} = require('../target/js/cookie_inspector_wasm.js');
const flow = require('../fixtures/lifecycle.json');
function verifyFlow(change, expect) {
  const copy = structuredClone(flow);
  change(copy);
  const input = JSON.stringify(copy);
  const native = execFileSync('target/debug/cookie-inspector', ['lifecycle'], {input,encoding:'utf8'});
  const result = JSON.parse(lifecycle(input));
  assert.deepEqual(result,JSON.parse(native));
  assert(result.records.some(r => r.kind === expect || r.reason === expect));
  assert.equal(result.server_revocation, 'unknown');
  assert(!native.includes('FutureCode'));
}
verifyFlow(()=>{},'storage_blocked');
verifyFlow(()=>{},'deletion_issued');
verifyFlow(f=>{ f.coverage='partial'; f.events.pop(); },'incomplete_flow');
verifyFlow(f=>f.events.reverse(),'sequence_unknown');
verifyFlow(f=>{delete f.events[1].sequence;},'sequence_unknown');
verifyFlow(f=>{f.events.at(-1).key={...f.target,path:'/other'};},'possible_deletion_scope_mismatch');
verifyFlow(f=>{f.events[0].key={unresolved:'sid'};},'key_incomplete');
for(const bad of [{...flow,schema_version:2},{...flow,value:'fixture-secret'},
    {...flow,events:Array(257).fill(flow.events[0])}]){
  assert.throws(()=>lifecycle(JSON.stringify(bad)),e=>!String(e).includes('fixture-secret'));
}
console.log('Lifecycle CLI and Wasm reports match.');

{
  const {spawnSync} = require('node:child_process');
  const api = require('../target/js/cookie_inspector_wasm.js');
  function rejectFlow(data) {
    const input = JSON.stringify(data);
    const p = spawnSync('target/debug/cookie-inspector',['lifecycle'],{input,encoding:'utf8'});
    assert.equal(p.status,2);
    assert(!(p.stdout+p.stderr).includes('fixture-secret'));
    assert.throws(()=>api.lifecycle(input), e=>!String(e).includes('fixture-secret'));
  }
  for (const domain of ['127.0.0.1','[::1]','xn--bcher-kva.example']) {
    verifyFlow(f=>{
      Object.assign(f.target,{domain,name:'s:id',partition:{Key:'top-a'}});
      f.events[0].key={unresolved:'s:id'};
      f.events[1].key={...f.target};
    },'key_incomplete');
  }
  for (const domain of ['fixture-secret..test','127.1','[0:0:0:0:0:0:0:1]','Example.org','-bad.test']) {
    const f=structuredClone(flow);
    rejectFlow({...f,target:{...f.target,domain}});
    f.events[1].key={...f.target,domain};
    rejectFlow(f);
  }
  for (const key of [{unresolved:'fixture-secret,b'}, {...flow.target,name:'a,b'},
                     {...flow.target,partition:{Key:''}}]) {
    const f=structuredClone(flow);
    f.events[1].key=key;
    rejectFlow(f);
  }
  verifyFlow(f=>{f.events[2].sequence=2;},'sequence_unknown');
  verifyFlow(f=>{f.events[2].sequence=2;},'storage_blocked');
  verifyFlow(f=>{f.events[2].sequence=1; f.events[2].key={...f.target,name:'other'};},'deletion_issued');

  for (const [method,data,ok] of require('./integer-cases.cjs')(flow)) {
    const args=method==='lifecycle'?['lifecycle']:['inspect','--format','json'];
    const p=spawnSync('target/debug/cookie-inspector',args,{input:data,encoding:'utf8'});
    assert.equal(p.status,ok?0:2);
    assert(!(p.stdout+p.stderr).includes('fixture-secret'));
    if(ok) assert.deepEqual(JSON.parse(api[method](data)),JSON.parse(p.stdout));
    else assert.throws(()=>api[method](data),e=>!String(e).includes('fixture-secret'));
  }
}

{
  const {inspectWithOptions} = require('../target/js/cookie_inspector_wasm.js');
  for(const n of [Number.MAX_SAFE_INTEGER,Number.MIN_SAFE_INTEGER]) {
    const output=inspectWithOptions('sid=fixture-secret',url,undefined,n);
    assert.equal(JSON.parse(output).reference_time,n);
    assert(!output.includes('fixture-secret'));
    assert.throws(()=>inspectWithOptions('sid=fixture-secret',url,undefined,n+Math.sign(n)));
  }
  const legacy=JSON.parse(readFileSync('fixtures/snapshot-v1-null.json','utf8'));
  const newer=readFileSync('fixtures/snapshot-v2.json','utf8');
  assert.equal(JSON.parse(compare(JSON.stringify(legacy),newer)).schema_version,1);
  const raw=newer.replace('"now":null','"now":9007199254740993');
  assert.throws(()=>compare(raw,newer));
}
