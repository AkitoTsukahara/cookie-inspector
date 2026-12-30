// Synthetic HTTPS only. No trace, persistent profile, request body or raw CDP logs.
const {chromium, firefox, webkit} = require('playwright-core');
const {createServer} = require('node:https');
const {once} = require('node:events');
const {execFileSync} = require('node:child_process');
const {mkdtempSync, readFileSync, rmSync} = require('node:fs');
const {tmpdir} = require('node:os');
const {join} = require('node:path');
const assert = require('node:assert/strict');

const fields = [
  'normal=fixture-secret; Secure; HttpOnly; SameSite=Lax; Path=/',
  '__Host-invalid=fixture-secret; Secure; Path=/other',
  'cross=fixture-secret; SameSite=None',
  'insecureChip=fixture-secret; Partitioned; Path=/',
];
const chip = 'partition=fixture-secret; Secure; HttpOnly; SameSite=None; Partitioned; Path=/';
const engines = {chromium, firefox, webkit};

async function check(name) {
  const dir = mkdtempSync(join(tmpdir(),'cookie-inspector-'));
  let server, browser, port;
  const received = new Map();
  try {
    const key = join(dir,'key.pem'), cert = join(dir,'cert.pem');
    execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','1',
      '-subj','/CN=localhost','-keyout',key,'-out',cert],{stdio:'ignore'});
    server = createServer({key:readFileSync(key),cert:readFileSync(cert)}, (req,res)=>{
      res.setHeader('Cache-Control','no-store');
      res.setHeader('Content-Type','text/html');
      if(req.url==='/set') res.setHeader('Set-Cookie',fields);
      if(req.url==='/delete') res.setHeader('Set-Cookie','normal=; Secure; HttpOnly; Path=/; Max-Age=0');
      if(req.url==='/chip') res.setHeader('Set-Cookie',chip);
      if(['/sent','/deleted','/same','/different'].includes(req.url)) {
        const expected = ['/sent','/deleted'].includes(req.url) ? 'normal=' : 'partition=';
        received.set(req.url, (req.headers.cookie || '').split(';').some(s=>s.trimStart().startsWith(expected)));
      }
      if(req.url.startsWith('/frame/')) {
        res.end('<iframe src="https://embed.test:'+port+'/'+req.url.slice(7)+'"></iframe>');
      } else res.end('fixture');
    });
    server.listen(0,'127.0.0.1');
    await once(server,'listening');
    port = server.address().port;
    browser = await engines[name].launch(name === 'chromium' ?
      {args:['--no-proxy-server','--host-resolver-rules=MAP * 127.0.0.1']} : {});
    const context = await browser.newContext({ignoreHTTPSErrors:true});
    const page = await context.newPage();
    page.setDefaultTimeout(15000);
    const reasons = new Map();
    if(name==='chromium') {
      const session = await context.newCDPSession(page);
      await session.send('Network.enable');
      session.on('Network.responseReceivedExtraInfo',({blockedCookies})=>{
        for(const entry of blockedCookies) {
          const index = fields.indexOf(entry.cookieLine);
          if(index>=0) reasons.set(index,entry.blockedReasons);
        }
      });
    }
    const base = 'https://127.0.0.1:'+port;
    await page.goto(base+'/set');
    const cookies = await context.cookies();
    const stored = cookies.some(c=>c.name==='normal');
    const rejected = fields.slice(1).map((field,i)=>{
      if(cookies.some(c=>c.name===field.split('=')[0])) return 'stored';
      return reasons.get(i+1)?.join(',') || 'UNKNOWN';
    });
    await page.goto(base+'/sent');
    await page.goto(base+'/delete');
    await page.goto(base+'/deleted');
    const deleted = !(await context.cookies()).some(c=>c.name==='normal');
    const result = {engine:name,version:browser.version(),stored,sent:received.get('/sent'),
      deleted,afterDelete:received.get('/deleted'),rejected};
    if(name==='chromium') {
      for(const [site,path] of [['first','chip'],['first','same'],['second','different']]) {
        await page.goto('https://'+site+'.test:'+port+'/frame/'+path);
      }
      result.sameSite = received.get('/same');
      result.otherSite = received.get('/different');
    }
    console.log(JSON.stringify(result));
    assert(stored && deleted && result.sent===true && result.afterDelete===false);
    if(name==='chromium') {
      assert.equal(result.sameSite,true);
      assert.equal(result.otherSite,false);
      assert(rejected[0].includes('InvalidPrefix'));
      assert(rejected[1].includes('SameSiteNoneInsecure'));
      assert.notEqual(rejected[2],'stored');
    }
  } finally {
    await browser?.close();
    server?.close();
    rmSync(dir,{recursive:true,force:true});
  }
}
(async()=>{
  const names = process.argv.slice(2);
  for(const name of names.length ? names : Object.keys(engines)) {
    if(!Object.hasOwn(engines,name)) throw Error();
    try { await check(name); }
    catch(e) { console.error(name,e.name); process.exitCode=1; }
  }
})().catch(()=>{process.exitCode=1;});
