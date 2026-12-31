// Load only the installed private package. Intercept all browser requests locally.
const {chromium} = require('playwright-core');
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
async function check() {
  const browser=await chromium.launch();
  try {
    const page=await browser.newPage({serviceWorkers:'block'});
    const prefix='https://app.example.test/';
    const read=name=>fs.readFileSync(path.join('node_modules/cookie-inspector-wasm/web',name));
    await page.route('**/*', request=>{
      const url=request.request().url();
      if(url===prefix) return request.fulfill({contentType:'text/html',body:'<!doctype html>'});
      for(const [name,type] of [['cookie_inspector_wasm.js','text/javascript'],['cookie_inspector_wasm_bg.wasm','application/wasm']]){
        if(url===prefix+name)return request.fulfill({contentType:type,body:read(name)});
      }
      return request.abort();
    });
    await page.goto(prefix);
    const input=['../src/fixtures/lifecycle.json','before.json','after.json'].map(f=>fs.readFileSync(f,'utf8'));
    const ok=await page.evaluate(async ([flow,before,after])=>{
      const api=await import('./cookie_inspector_wasm.js');
      await api.default();
      return JSON.parse(api.lifecycle(flow)).records.some(r=>r.kind==='deletion_issued') &&
        JSON.parse(api.compare(before,after)).changes.some(r=>r.change==='resolved_violation') &&
        JSON.parse(api.inspect('sid=demo; SameSite=None')).findings.some(r=>r.rule==='samesite-none-insecure');
    },input);
    assert(ok);
    console.log('Installed Web module passed in Chromium',browser.version());
  } finally {await browser.close();}
}
check().catch(e=>{console.error(e.name);process.exitCode=1;});
