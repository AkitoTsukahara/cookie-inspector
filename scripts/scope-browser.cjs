// All hostnames resolve to the ephemeral loopback server in this isolated browser.
const {chromium} = require('playwright-core');
const {createServer} = require('node:http');
const {once} = require('node:events');
const {execFileSync} = require('node:child_process');
const assert = require('node:assert/strict');

const cases = [
  ['parent', 'Domain=example.org', 'domain-broad'],
  ['suffix', 'Domain=org', 'domain-public-suffix'],
  ['dot', 'Domain=example.org.', 'domain-invalid'],
  ['empty', 'Domain=', 'domain-invalid'],
  ['duplicate', 'Domain=org; Domain=example.org', 'domain-duplicate'],
  ['ip', 'Domain=127.0.0.1', null],
  ['ipPart', 'Domain=0.0.1', 'domain-mismatch'],
];
async function run() {
  let browser;
  const server = createServer((req,res) => {
    const field = cases.find(([id]) => req.url === '/' + id);
    if (field) res.setHeader('Set-Cookie', field[0] + '=demo; ' + field[1]);
    res.end('fixture');
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    browser = await chromium.launch({executablePath:process.env.CHROMIUM_BIN || undefined,
      args:['--no-proxy-server','--host-resolver-rules=MAP * 127.0.0.1']});
    const context = await browser.newContext();
    const page = await context.newPage();
    console.log('Chromium',browser.version());
    for (const [id,attribute,rule] of cases) {
      const host = id.startsWith('ip') ? '127.0.0.1' : 'app.example.org';
      const url = 'http://' + host + ':' + server.address().port + '/a/../' + id;
      const report = JSON.parse(execFileSync('target/debug/cookie-inspector',
        ['inspect','--url',url,'--format','json'],{input:id+'=demo; '+attribute,encoding:'utf8'}));
      const rules = report.findings.filter(f=>f.rule.startsWith('domain-'));
      assert(rule ? rules.some(f=>f.rule===rule) : !rules.length);
      if (id==='suffix') assert(rules.some(f=>f.claim==='predicted' && f.rule===rule));
      await page.goto(url);
      const stored = (await context.cookies()).find(c=>c.name===id);
      console.log(id,rules.map(f=>f.rule),stored ? [stored.domain,stored.path] : 'not stored');
      if (id==='parent') assert.equal(stored?.path,report.cookies[0].key.path);
      if (id==='suffix') assert(!stored);
    }
  } finally {
    await browser?.close();
    server.close();
  }
}
run().catch(error=>{ console.error(error.name); process.exitCode=1; });
