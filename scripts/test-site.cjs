// Exercise the static guide without exposing a server or sending requests.
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const fs = require('node:fs');
const {chromium} = require('playwright-core');

async function main() {
  execFileSync(process.execPath, ['scripts/render-user-docs.cjs', '--check'], {stdio:'inherit'});
  const browser = await chromium.launch();
  try {
    const origin = 'https://guide.example.test';
    const root = origin + '/cookie-inspector/';
    const context = await browser.newContext();
    await context.addInitScript(() => {
      Object.defineProperty(navigator, 'clipboard', {
        value: {writeText: async text => { window.copiedText = text; }}
      });
    });
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', err => errors.push(err.name));
    await page.route('**/*', route => {
      const url = new URL(route.request().url());
      const name = url.pathname.slice('/cookie-inspector/'.length) || 'index.html';
      const documentation = /^docs\/(?:ja\/)?(?:(?:quickstart|configuration|usage|reference)\/)?index\.html$/.test(name) || ['docs/docs.css', 'docs/docs.js'].includes(name);
      if (!url.href.startsWith(root) || (!['index.html','style.css','guide.js','mark.svg','inspect.svg'].includes(name) && !documentation)) {
        errors.push('unexpected request');
        return route.abort();
      }
      return route.fulfill({path:'site/' + name});
    });
    const readme = fs.readFileSync('README.md', 'utf8');
    await page.goto(root);
    for (const lang of ['ja','en']) {
      assert.equal(await page.locator('html').getAttribute('lang'),lang);
      const release = 'https://github.com/AkitoTsukahara/cookie-inspector/releases/tag/v0.1.0';
      assert.equal(await page.getAttribute('#faq .release', 'href'), release);
      assert.equal(await page.getAttribute('#start .resources a:last-child', 'href'), 'https://docs.rs/cookie-inspector-core/0.1.0/cookie_inspector_core/');
      assert.equal(await page.getAttribute('a.eyebrow', 'href'), '#start');
      assert.equal(await page.getAttribute('#start .resources a:first-child', 'href'), 'https://crates.io/crates/cookie-inspector-core/0.1.0');
      assert.equal(await page.locator('.actions a[href="#javascript"]').count(), 1);
      assert.equal(await page.locator('#faq details').count(), 3);
      for (const summary of await page.locator('#faq summary').all()) await summary.click();
      assert.equal(await page.locator('#faq details[open]').count(), 3);
      assert.match(await page.innerText('#faq'), /sha256sum -c SHA256SUMS/);
      for (const width of [320,390,768,1280]) {
        await page.setViewportSize({width, height:800});
        assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
      }
      for (const mode of ['None', 'Lax']) {
        for (const secure of [false, true]) {
          await page.selectOption('#same', mode);
          await page.locator('#secure').setChecked(secure);
          const input = 'sid=demo; HttpOnly; SameSite=' + mode + (secure ? '; Secure' : '');
          const cli = execFileSync('target/debug/cookie-inspector',
            ['inspect','--url','https://example.org/login','--evidence','static','--format','json'], {input});
          const {findings} = JSON.parse(cli);
          const rank = ['high','medium','low','info'];
          const first = findings.sort((a,b) => rank.indexOf(a.severity) - rank.indexOf(b.severity))[0];
          assert.equal(await page.textContent('#rule'),first?.rule || '');
          assert.equal(await page.getAttribute('#severity','data-level'),first?.severity || 'clear');
        }
      }
      await page.click('#reset');
      assert.equal(await page.textContent('#rule'),'samesite-none-insecure');
      assert.equal(await page.getAttribute('#javascript .resources a', 'href'), 'https://www.npmjs.com/package/@akito_tsukahara/cookie-inspector-wasm');
      for (const id of ['sh','toml','rust','npm','js']) {
        await page.click('[data-copy='+id+']');
        const snippet = id === 'npm' ? readme.split('```sh\n')[2].split('```')[0].trim()
          : readme.split('```'+id+'\n')[1].split('```')[0].trim();
        assert.equal(await page.evaluate(() => window.copiedText), snippet);
      }
      if (lang === 'ja') {
        await Promise.all([page.waitForURL(root+'?lang=en'), page.click('#lang')]);
      }
    }
    // Generated documentation must work under the Project Pages prefix with no external requests.
    for (const lang of ['en', 'ja']) {
      const path = lang === 'ja' ? 'docs/ja/' : 'docs/';
      await page.goto(root + path + 'index.html');
      assert.equal(await page.locator('html').getAttribute('lang'), lang);
      assert.equal(await page.locator('main h1').textContent(), lang === 'ja' ? 'インストール' : 'Installation');
      const quickstart = page.locator('.sidebar a').filter({hasText: lang === 'ja' ? 'クイックスタート' : 'Quickstart'});
      await quickstart.click();
      assert.equal(await page.locator('.sidebar a[aria-current=page]').textContent(), lang === 'ja' ? 'クイックスタート' : 'Quickstart');
      for (const width of [320, 390, 768, 1280]) {
        await page.setViewportSize({width, height:800});
        assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
      }
      const firstCode = await page.locator('main .code-block code').first().textContent();
      await page.locator('main .copy').first().click();
      assert.equal(await page.evaluate(() => window.copiedText), firstCode);
      await page.locator('header a[hreflang]').click();
      assert.equal(await page.locator('html').getAttribute('lang'), lang === 'ja' ? 'en' : 'ja');
      assert.equal(await page.locator('main h1').textContent(), lang === 'ja' ? 'Quickstart' : 'クイックスタート');
    }
    assert.deepEqual(errors, []);
    console.log('Guide examples, layouts and CLI diagnostics passed in both languages');
  } finally {
    await browser.close();
  }
}
main().catch(err => { console.error(err); process.exitCode = 1; });
