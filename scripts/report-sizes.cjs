// Run after test-wasm.sh. Keep payloads in memory and print only measurements.
const {spawnSync} = require('node:child_process');
const {readFileSync} = require('node:fs');
const assert = require('node:assert/strict');
const url='https://example.org/a/';
const cases=['names','paths','duplicates','policy','oversize'];
function sample(id) {
  const length=id==='oversize'?2000:800;
  const name=i=>id==='policy'?'sid':id==='duplicates'?'same':'test'+i+
    (id==='paths'?'':'x'.repeat(length));
  const path=id==='paths'?'/'+ 'p'.repeat(1023):'/';
  return Array.from({length:256},(_,i)=>name(i)+'=fixture-secret; SameSite=None; Path='+path+'\n').join('');
}
function run(id) {
  const input=sample(id);
  const file='fixtures/policy.toml';
  const config=id==='policy'?readFileSync(file,'utf8'):undefined;
  const origin=config?'https://app.example.org/':url;
  const result=require('../target/js/cookie_inspector_wasm.js').inspect(input,origin,config);
  const command=process.platform==='darwin'?['/usr/bin/time','-l']:[];
  command.push('target/debug/cookie-inspector');
  const native=spawnSync(command[0],
    [...command.slice(1),'inspect','--format','json','--url',origin,...(config?['--policy',file]:[])],
    {input,encoding:'utf8',maxBuffer:16*1024*1024});
  assert.equal(native.status,0);
  assert(!native.stderr.includes('fixture-secret') && !result.includes('fixture-secret'));
  assert(native.stdout.trimEnd()===result);
  const doc=JSON.parse(result);
  assert(doc.complete && doc.cookies.length===256);
  const bytes=Buffer.byteLength(result);
  assert.equal(bytes>4*1024*1024,id==='oversize');
  const rss=native.stderr.match(/(\d+)\s+maximum resident set size/);
  console.log(JSON.stringify({id,cliPeakKiB:rss?Number(rss[1])/1024:undefined,input:Buffer.byteLength(input),bytes,findings:doc.findings.length,
    nodePeakKiB:process.resourceUsage().maxRSS}));
}
if (process.argv[2]) run(process.argv[2]);
else for(const id of cases) {
  const child=spawnSync(process.execPath,[__filename,id],{stdio:'inherit'});
  assert.equal(child.status,0);
}
