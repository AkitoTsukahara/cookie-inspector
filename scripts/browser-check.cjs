// Isolated synthetic loopback test. Never use a personal profile or remote host.
const { chromium } = require('playwright-core');
const http = require('node:http');
const assert = require('node:assert/strict');
const { once } = require('node:events');
const { execFileSync } = require('node:child_process');

const fields = [
  'normal=demo; HttpOnly; SameSite=Lax; Path=/',
  '__Host-invalid=demo; Secure; Path=/other',
  'cross=demo; SameSite=None',
  'chips=demo; Partitioned; Path=/',
];
const server = http.createServer((req, res) => {
  if (req.url === '/set') res.setHeader('Set-Cookie', fields);
  if (req.url === '/logout') res.setHeader('Set-Cookie', 'normal=; Max-Age=0; Path=/');
  res.setHeader('Content-Type', 'text/plain');
  res.end('fixture');
});

async function run() {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const origin = 'http://127.0.0.1:' + server.address().port;
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_BIN || undefined });
  try {
    const context = await browser.newContext();
    const page = await context.newPage();
    const cdp = await context.newCDPSession(page);
    await cdp.send('Network.enable');
    const blocked = [];
    const included = new Set();
    cdp.on('Network.responseReceivedExtraInfo', ({blockedCookies}) => {
      for (const cookie of blockedCookies) blocked.push(cookie.blockedReasons);
    });
    cdp.on('Network.requestWillBeSentExtraInfo', ({associatedCookies}) => {
      for (const {cookie,blockedReasons} of associatedCookies) {
        if (!blockedReasons.length) included.add(cookie.name);
      }
    });
    const names = async () => (await context.cookies()).map(c => c.name).sort();
    const diagnosis = JSON.parse(execFileSync('target/debug/cookie-inspector',
      ['inspect','--format','json','--url',origin+'/set'], {input:fields.join('\n'),encoding:'utf8'}));
    for (const rule of ['prefix-host-violation','samesite-none-insecure','partitioned-insecure']) {
      assert(diagnosis.findings.some(f => f.rule === rule));
    }
    await page.goto(origin+'/set');
    const stored = await names();
    await page.goto(origin+'/next');
    await page.goto(origin+'/logout');
    const remaining = await names();
    console.log(JSON.stringify({chromium:browser.version(),stored,blocked,included:[...included],remaining}));
    assert.deepEqual(stored,['normal']);
    assert(included.has('normal'));
    assert.deepEqual(remaining,[]);
  } finally { await browser.close(); }
}
run().catch(e => {console.error(e.name);process.exitCode=1;}).finally(()=>server.close());
