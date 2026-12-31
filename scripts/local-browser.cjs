// Isolated contexts. Only loopback servers and intercepted .test navigation.
const engines = require('playwright-core');
const {once} = require('node:events');
const {mkdtempSync,readFileSync,rmSync} = require('node:fs');
const {join} = require('node:path');
const {tmpdir} = require('node:os');
const {execFileSync} = require('node:child_process');
const fields = {
  plain: '', secure: 'Secure', empty: 'Domain=', invalid: 'Domain=bad..example',
  duplicate: 'Domain=example.test; Domain=app.example.test',
  lastEmpty: 'Domain=example.test; Domain=',
};
function names(cookie) {
  return Object.keys(fields).filter(id=>(cookie||'').split('; ').some(pair=>pair.startsWith(id+'=')));
}
async function trial(engine, browser, host, scheme, tls) {
  const context = await browser.newContext({serviceWorkers:'block',ignoreHTTPSErrors:true});
  let server, sent, origin = scheme+'://'+host;
  const field = id => id+'=demo; Path=/; '+fields[id];
  try {
    if(host.endsWith('.test')) {
      await context.route('**/*', async route => {
        const url = new URL(route.request().url());
        if (url.origin !== origin) return route.abort();
        const headers = {'Content-Type':'text/plain'};
        if (url.pathname.startsWith('/set/')) headers['Set-Cookie']=field(url.pathname.slice(5));
        if (url.pathname === '/next') sent=names(await route.request().headerValue('cookie'));
        await route.fulfill({status:200,headers,body:'fixture'});
      });
    } else {
      server = require('node:'+scheme).createServer(scheme==='https'?tls:{},(req,res)=>{
        if (req.url.startsWith('/set/')) res.setHeader('Set-Cookie',field(req.url.slice(5)));
        if (req.url==='/next') sent=names(req.headers.cookie);
        res.setHeader('Content-Type','text/plain');
        res.end('fixture');
      });
      server.listen(0,'127.0.0.1');
      await once(server,'listening');
      origin+=':'+server.address().port;
    }
    const page = await context.newPage();
    page.setDefaultTimeout(8000);
    const stored = {};
    for (const id of Object.keys(fields)) {
      await page.goto(origin+'/set/'+id);
      const item = (await context.cookies()).find(c=>c.name===id);
      if(item) stored[id]=item.domain;
    }
    await page.goto(origin+'/next');
    // Missing positive controls cannot establish a negative result.
    const storage = stored.plain ? stored : 'UNKNOWN';
    const delivery = sent?.includes('plain') ? sent : 'UNKNOWN';
    console.log(JSON.stringify({engine,version:browser.version(),scheme,host,
      transport:server?'loopback':'intercepted',cases:Object.keys(fields),stored:storage,sent:delivery}));
    if (server && (storage==='UNKNOWN' || delivery==='UNKNOWN')) process.exitCode=1;
  } finally { await context.close(); server?.close(); }
}
(async()=>{
  const dir=mkdtempSync(join(tmpdir(),'cookie-local-'));
  try {
    const key=join(dir,'key.pem'),cert=join(dir,'cert.pem');
    execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-keyout',key,'-out',cert],{stdio:'ignore'});
    const tls={key:readFileSync(key),cert:readFileSync(cert)};
    const supported=['chromium','firefox','webkit'];
    const selected=process.argv.slice(2);
    for (const engine of selected.length?selected:supported) {
      if (!supported.includes(engine)) throw Error('unsupported');
      const browser=await engines[engine].launch();
      try {
        for (const host of ['localhost','127.0.0.1','app.example.test'])
          for (const scheme of ['http','https'])
            await trial(engine,browser,host,scheme,tls);
      } finally {await browser.close();}
    }
  } finally {rmSync(dir,{recursive:true,force:true});}
})().catch(e=>{console.error(e.name);process.exitCode=1;});
