# npm 配布と復旧（#113）

## 初回公開の結果

2027-01-01 UTC に [0.1.0](https://www.npmjs.com/package/@akito_tsukahara/cookie-inspector-wasm) の一般公開を確認した。公開者・単独所有者は akito_tsukahara、latest は 0.1.0。来歴証明なし。#113 の公開前候補（2853967）と再取得した tgz はバイト単位で一致。版指定と名前指定を独立した空のキャッシュで検証し、Node.js 24、TypeScript、Chromium で動作を確認した。

初回は 0.0.0-stage、次に版指定と latest、最後に名前指定と tgz の順で反映された。一時的な 404 で再登録しない。以下は初回の手順の記録。0.1.0 は再公開せず、次回は対象版と公開条件を改めて確認する。

## 配布物を検証する

Node.js 24、Rust stable（wasm32-unknown-unknown と rust-docs）、Cargo.lock と同じ版の wasm-bindgen CLI、検証用の TypeScript と Chromium を用意する。[リリース演習](RELEASE.md) に従い、過去の候補がないクリーンな作業ツリーで実行する。

```sh
npm ci --prefix scripts --ignore-scripts
scripts/node_modules/.bin/playwright-core install chromium --only-shell
python3 scripts/rehearse.py npm
```

- 通常の演習は private。検証用の scripts/package.json やソースのディレクトリから直接公開しない。CI は読み取り専用とし、公開トークンを渡さない。
- target/candidates/npm.json の commit、ツールの版、同梱一覧、SHA-256、SHA-512 integrity を照合する。README のリンクは作成元コミットに固定されるため、別コミットの値を転用しない。
- DEPENDENCIES.json、LICENSES.txt、Rust の COPYRIGHT-library.html、PSL の出典・MPL-2.0 を確認する。JS、型、Wasm は同時に生成し、検証後に個別差し替えや再 pack をしない。

## 初回登録前の確認

#113 の対象は `@akito_tsukahara/cookie-inspector-wasm@0.1.0`、public、latest。公開と復旧は akito_tsukahara 本人のみ。初回は[本人の 2 段階認証](https://docs.npmjs.com/requiring-2fa-for-package-publishing-and-settings-modification/)でローカルから実施する。[npm の来歴証明](https://docs.npmjs.com/generating-provenance-statements/)は付かない。コミットとハッシュの記録は署名の代わりにはならない。

```sh
python3 scripts/rehearse.py npm-public
archive=target/candidates/npm-public/akito_tsukahara-cookie-inspector-wasm-0.1.0.tgz
npm publish --dry-run --ignore-scripts --access public --tag latest --registry=https://registry.npmjs.org/ "./$archive"
```

npm-public は一時ディレクトリ内でのみ private を外し、レジストリ、公開範囲とタグを設定する。CI は生成と検査まで。公開前に target/candidates/npm-public.json と #113 の記録を照合し、npm whoami で本人を確認する。本人が登録を判断した場合に限り、同一の tgz で上記の --dry-run を外して手元で実行する。認証コードを引数、ログや Issue に含めない。

## 公開後の照合

1. 公開レジストリで版指定と名前だけの両方を確認する。公開者、所有者、公開範囲、latest、dist.integrity、来歴証明の有無を判断記録と照合する。反映待ちの 404 やタイムアウトでは再公開しない。
2. 匿名で配布ファイルを取得し、最終候補と cmp で照合する。異なる場合はインストールや利用案内を停止する。
3. 版指定と名前だけの導入を別々の空のアプリとキャッシュで実施する。npm install --ignore-scripts を使い、各 lock の版・integrity を照合してから CommonJS、ESM、TypeScript、Web の初期化と診断を検証する。結果を #113 に記録し、README と Pages を更新する。

## 問題版への対応

- 影響範囲を確認し、所有者が[対象版の非推奨化](https://docs.npmjs.com/cli/v11/commands/npm-deprecate/)を判断する。対象は厳密な版に限定し、利用者には影響と移行先を通知する。非推奨化してもインストールや既存 lock の利用は止まらない。
- 安全な旧版がある場合のみ、所有者が[dist-tag](https://docs.npmjs.com/cli/v11/commands/npm-dist-tag/)で latest をその版に戻し、空のキャッシュから通常導入を再確認する。初回公開では戻せる版がないため利用停止を案内し、別の版番号で修正版を検証する。
- 利用者は安全な package.json と package-lock.json を組で復元し、ローカル配布なら対応する tgz も復元する。npm ci --ignore-scripts の後に再検証し、配信中の JS と Wasm、キャッシュも同じ版に揃える。
