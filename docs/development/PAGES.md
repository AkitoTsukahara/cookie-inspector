# 利用ガイドの更新

[GitHub Pages](https://akitotsukahara.github.io/cookie-inspector/) は `gh-pages` ブランチのルートを公開する。配布パッケージの公開権限は不要。公開元は `main` の `site/` だけに限定する。内部資料、テスト入力、ビルド出力をコピーしない。

専用利用ガイドの本文は [docs/user-guide/content.json](../user-guide/content.json) を編集し、リポジトリルートで `node scripts/render-user-docs.cjs` を実行して `site/docs/` を再生成する。`node scripts/render-user-docs.cjs --check` で生成結果を照合する。日英とも更新し、未確認の経路は未検証と記載する。

1. 日英 README の依存指定と例を変更したら、site/index.html の2つのコード例も揃える。表示用のサンプルは合成入力に限定する。
2. PR の wasm ジョブで `node scripts/test-site.cjs` を確認する。Chromium でコード例、言語、画面幅、4種類の属性に対する CLI の最優先指摘を照合する。専用ドキュメントのナビゲーション、言語切り替え、画面幅とコピー操作も確認する。
3. マージ後にリポジトリのルートで以下を実行する。GitHub Actions の Validation は読み取り専用を維持する。

```sh
git fetch origin main gh-pages
git diff --stat origin/gh-pages origin/main:site
git subtree push --prefix site origin gh-pages
```

実行前に作業ブランチが最新の main と一致することを確認する。公開後は日英の切り替え、Secure と SameSite の選択、コード例を確認する。差し戻す場合は main で対象の変更を戻して検証し、同じ手順で更新する。
