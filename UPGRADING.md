# 導入・更新・復旧 / Installation and recovery

## 日本語

[v0.1.0](https://github.com/AkitoTsukahara/cookie-inspector/releases/tag/v0.1.0) は [crates.io](https://crates.io/crates/cookie-inspector-core/0.1.0) と GitHub で Rust コアを配布しています。JavaScript と TypeScript は [npm](https://www.npmjs.com/package/@akito_tsukahara/cookie-inspector-wasm) で配布しています。CLI と IDE は手元でビルドした場合の手順です。警告や照合不一致があれば停止します。

| 利用方法 | 導入と動作確認 | 更新と撤回時の復旧 |
|---|---|---|
| Rust 1.100 以上 | [crates.io の導入例](README.ja.md) の依存を Cargo.toml に追加し、解析例を src/main.rs で実行。samesite-none-insecure を確認 | Git 依存から切り替える場合はバージョン指定に置換し cargo check。戻すときは Cargo.toml と Cargo.lock を一緒に復元し cargo test --locked |
| CLI | [ソース導入例](QUICKSTART.ja.md) または [Intel Mac 用 ZIP](docs/CLI-ARCHIVE.md) を利用。ZIP は macOS 15.8.5 が検証対象。展開後 chmod +x cookie-inspector を実行し、例のコマンドを ./cookie-inspector に置き換える | 旧版を残して別ディレクトリに導入。修正前後の diff で解消を確認して PATH を切り替える。問題があれば以前の PATH に戻し --version と同じ例を再確認 |
| Node.js 24 / Chromium 161 | `npm install @akito_tsukahara/cookie-inspector-wasm@0.1.0` で導入。[JS ガイド](crates/wasm/README.md) の inspect で samesite-none-insecure を確認。Web は init 完了後に実行 | 新しいアプリ用ディレクトリで検証。戻すときは以前の package.json、package-lock.json を復元し npm ci --ignore-scripts。JS・型・Wasm は同じ版に揃える |
| IntelliJ IDEA 2026.3.2 (263.9005.84)、Intel Mac、macOS 15.8.5 | [IDE ガイド](ide/README.md) の画面で対応 ZIP をディスクから導入し再起動。テキストに `Set-Cookie: sid=demo; SameSite=None` を記入し、Tools → Review Cookie Inspector Findings で該当行を確認 | 旧 ZIP を保管し更新後に再起動。同じ行で再検査。失敗時は無効化、再起動、削除後に旧 ZIP を導入し直す |

**CLI 開発版の保存形式**　診断 JSON は schema 1。スナップショットは空の Domain を含むと schema 2、それ以外は 1。読み手を先に更新し、以前のファイルを別に保管します。旧版では元の形式のバックアップを使い、番号を書き換えないでください。安全な整数範囲（±9007199254740991）を超える時刻などは拒否されます。

静的検査・発行の観測だけでは保存・送信は分かりません。UNKNOWN は合格ではありません。修正対象は最新の main のみで、更新前の版の保守は終了します。安全な旧版がなければ利用を停止し、[セキュリティ報告手順](SECURITY.md)に従い、Issueには公開可能な概要だけを記載してください。

## English

[v0.1.0](https://github.com/AkitoTsukahara/cookie-inspector/releases/tag/v0.1.0) distributes the Rust core on [crates.io](https://crates.io/crates/cookie-inspector-core/0.1.0) and GitHub. Install the JavaScript and TypeScript package from [npm](https://www.npmjs.com/package/@akito_tsukahara/cookie-inspector-wasm). The CLI and IDE instructions cover local builds. Stop on a checksum mismatch or security warning.

| Interface | Install and check | Update and recover |
|---|---|---|
| Rust 1.100+ | Copy the [crates.io dependency](README.md) into Cargo.toml. Run the example in src/main.rs and check for samesite-none-insecure | When migrating from Git, replace the Git dependency with a version and run cargo check. Restore both Cargo.toml and Cargo.lock and run cargo test --locked to roll back |
| CLI | Follow the [source quickstart](QUICKSTART.md) or the [ZIP instructions](docs/CLI-ARCHIVE.md) for Intel macOS 15.8.5. Check that the diff resolves samesite-none-insecure | Install beside the old directory. Switch PATH after testing. Restore the old PATH and repeat --version and the diff if withdrawn |
| Node.js 24 / Chromium 161 | Run `npm install @akito_tsukahara/cookie-inspector-wasm@0.1.0`. See the [JS guide](crates/wasm/README.md). Wait for Web initialization. Check inspect on the example below for samesite-none-insecure | Test in a fresh app. Restore the previous package.json and package-lock.json together and run npm ci --ignore-scripts. Keep JS, declarations and Wasm together |
| IDEA 2026.3.2 (263.9005.84) on Intel macOS 15.8.5 | [Install from disk](ide/README.md), restart and enter `Set-Cookie: sid=demo; SameSite=None` in a text file. Check the line in Tools → Review Cookie Inspector Findings | Keep the old ZIP, restart and repeat after updating. Disable, restart and uninstall a broken update before reinstalling the old ZIP |

```js
const api = require('@akito_tsukahara/cookie-inspector-wasm');
const result = JSON.parse(api.inspect('sid=demo; SameSite=None'));
if (!result.findings.some(f => f.rule === 'samesite-none-insecure')) throw Error();
```

**CLI development snapshot formats**. Diagnostic JSON uses schema 1. Snapshots containing an empty Domain require schema 2. Other snapshots use schema 1. Upgrade readers first. Preserve original backups for older readers and never edit schema numbers. Times outside ±9007199254740991 are rejected.

Static analysis and issuance alone cannot establish storage or transmission. UNKNOWN is inconclusive. Only current main receives fixes. Support for a revision ends when superseded. Stop using a withdrawn build if no safe fallback exists. [Report concerns](SECURITY.md) through Issues using only public-safe information.
