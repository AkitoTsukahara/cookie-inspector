'use strict';
const byId = id => document.getElementById(id);
const en = new URLSearchParams(location.search).get('lang') === 'en';
for (const link of document.querySelectorAll('[data-docs-link]')) link.href = en ? './docs/' : './docs/ja/';
if (en) {
  document.documentElement.lang = 'en';
  document.querySelectorAll('[data-en]').forEach(el => { el.textContent = el.dataset.en; });
  byId('lang').textContent = '日本語';
  byId('cli').href = byId('cli').href.replace('.ja.md', '.md');
}
byId('lang').onclick = () => {
  const url = new URL(location.href);
  url.searchParams.set('lang', en ? 'ja' : 'en');
  location.href = url.href;
};

// Show the highest-severity rule for each synthetic input. CI checks these against the CLI.
const examples = {
  None: [
    ['high', 'samesite-none-insecure',
      ['SameSite=None には Secure が必要です', 'SameSite=None needs Secure'],
      ['サイト間で送信する設計なら、HTTPS を使い Secure を有効にしてください。Secure をオンにして結果を比べてみましょう。',
       'If the cookie must travel across sites, serve it over HTTPS and add Secure. Turn on Secure to compare the result.']],
    ['info', 'samesite-none',
      ['Secure の指定漏れが解消しました', 'The Secure warning is resolved'],
      ['サイト間の送信を許可する指定は残ります。必要な設定か確認しましょう。実際に送信されるかはブラウザの条件にも依存します。',
       'The cookie still allows cross-site use. Check that this is intentional. Actual transmission also depends on the browser.']]
  ],
  Lax: [
    ['medium', 'secure-missing',
      ['Secure がありません', 'Secure is missing'],
      ['SameSite=Lax だけでは HTTPS に限定できません。Secure をオンにして違いを確認してください。',
       'SameSite=Lax alone does not restrict transmission to HTTPS. Turn on Secure to see the difference.']],
    ['clear', '',
      ['この例では指摘なし', 'No findings in this example'],
      ['確認した属性に指摘はありません。ブラウザへの保存や認証フロー全体の安全性は、この結果だけでは判断できません。',
       'These attributes produced no findings. This does not establish browser storage or the security of the entire sign-in flow.']]
  ]
};
function render() {
  const secure = byId('secure').checked;
  const mode = byId('same').value;
  const [level, rule, title, detail] = examples[mode][Number(secure)];
  byId('mode').textContent = mode;
  byId('suffix').textContent = secure ? '; Secure' : '';
  byId('severity').dataset.level = level;
  byId('severity').textContent = level.toUpperCase();
  byId('verdict').textContent = title[Number(en)];
  byId('rule').textContent = rule;
  byId('explain').textContent = detail[Number(en)];
}
byId('secure').onchange = byId('same').onchange = render;
byId('reset').onclick = () => {
  byId('secure').checked = false;
  byId('same').value = 'None';
  render();
};
render();

document.querySelectorAll('[data-copy]').forEach(button => {
  const code = byId(button.dataset.copy);
  button.onclick = async () => {
    try {
      await navigator.clipboard.writeText(code.textContent);
      button.textContent = en ? 'Copied!' : 'コピーしました';
    } catch {
      window.getSelection().selectAllChildren(code);
      button.textContent = en ? 'Press ⌘/Ctrl+C' : '⌘/Ctrl+C でコピー';
    }
    setTimeout(() => { button.textContent = en ? 'Copy' : 'コピー'; }, 2200);
  };
});
