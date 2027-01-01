// Load only the installed package. Intercept all browser requests locally.
const {chromium} = require('playwright-core');
const fs = require('node:fs');
const {createRequire} = require('node:module');
const assert = require('node:assert/strict');
async function check() {
  const browser=await chromium.launch();
  try {
    const page=await browser.newPage({serviceWorkers:'block'});
    const prefix='https://app.example.test/';
    const resolve=createRequire(process.cwd()+'/consumer.cjs').resolve;
    const read=name=>fs.readFileSync(resolve('@akito_tsukahara/cookie-inspector-wasm/web'+(name.endsWith('.wasm')?'/wasm':'')));
    await page.route('**/*', request=>{
      const url=request.request().url();
      if(url===prefix) return request.fulfill({contentType:'text/html',body:'<!doctype html>'});
      for(const [name,type] of [['index.js','text/javascript'],['index_bg.wasm','application/wasm']]){
        if(url===prefix+name)return request.fulfill({contentType:type,body:read(name)});
      }
      return request.abort();
    });
    await page.goto(prefix);
    const input=['../src/fixtures/lifecycle.json','before.json','after.json'].map(f=>fs.readFileSync(f,'utf8'));
    input.push(require('./integer-cases.cjs')(JSON.parse(input[0])));
    const ok=await page.evaluate(async ([flow,before,after,cases])=>{
      const api=await import('./index.js');
      await api.default();
      for (const n of [Number.MAX_SAFE_INTEGER,Number.MIN_SAFE_INTEGER]) {
        const result=api.inspectWithOptions('sid=demo',undefined,undefined,n);
        if(JSON.parse(result).reference_time!==n)return false;
        try {api.inspectWithOptions('sid=demo',undefined,undefined,n+Math.sign(n));return false;}
        catch(e){if(String(e).includes('sid=demo'))return false;}
      }
      for(const [method,data,ok] of cases){
        let result;
        try { result=api[method](data); }
        catch(e){ if(ok || String(e).includes('fixture-secret'))return false; continue; }
        if(!ok || result.includes('fixture-secret'))return false;
        if(method==='inspect' && BigInt(JSON.parse(result).cookies[0].max_age_seconds)!==BigInt(data.split('Max-Age=')[1]))return false;
      }
      return JSON.parse(api.lifecycle(flow)).records.some(r=>r.kind==='deletion_issued') &&
        JSON.parse(api.compare(before,after)).changes.some(r=>r.change==='resolved_violation') &&
        JSON.parse(api.inspect('sid=demo; SameSite=None')).findings.some(r=>r.rule==='samesite-none-insecure');
    },input);
    assert(ok);
    console.log('Installed Web module passed in Chromium',browser.version());
  } finally {await browser.close();}
}
check().catch(e=>{console.error(e.name);process.exitCode=1;});
