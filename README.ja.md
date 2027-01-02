# Cookie Inspector

HTTP の `Set-Cookie` を Rust、JavaScript、TypeScript で解析できるライブラリです。属性の指定漏れを見つけ、用途ごとのポリシーを検査し、リリース前後で Cookie の変化を比較できます。

**[ドキュメント（導入・設定・機能別ガイド）](https://akitotsukahara.github.io/cookie-inspector/docs/ja/)** · [crates.io](https://crates.io/crates/cookie-inspector-core/0.1.0) · [npm](https://www.npmjs.com/package/@akito_tsukahara/cookie-inspector-wasm) · [docs.rs](https://docs.rs/cookie-inspector-core/0.1.0/cookie_inspector_core/) · [GitHub 配布物](https://github.com/AkitoTsukahara/cookie-inspector/releases/tag/v0.1.0) · [操作できるガイド](https://akitotsukahara.github.io/cookie-inspector/?lang=ja) · [English](README.md) · [コアの使用例](crates/core/README.md) · [CLI で試す](QUICKSTART.ja.md)

[Rust](#rust) · [JavaScript / TypeScript](#javascript-and-typescript)

## Rust

`cookie-inspector-core` はオフラインで動作し、**既定では外部依存がありません**。Cookie の値は保持せず、値の長さなどのメタデータを扱います。メタデータをシリアライズする場合は `serde` 機能を有効にします。

Rust 1.100 以上のプロジェクトで次のコマンドを実行します。

```sh
cargo add cookie-inspector-core@0.1.0
```

手動で追加する場合は、`Cargo.toml` の `[dependencies]` に次の行を追加してください。

```toml
[dependencies]
cookie-inspector-core = "0.1.0"
```

### Secure の指定漏れを見つける

次のコードを `src/main.rs` に保存し、`cargo run` を実行します。`Set-Cookie:` を除いたフィールドを1行ずつ渡してください。Expires の日付に含まれるカンマでは分割しません。

```rust
use cookie_inspector_core::{diagnose_issued, parse_set_cookie, DiagnosisContext, ParseContext};

fn main() {
    let field = "sid=demo; HttpOnly; SameSite=None";
    let cookie = parse_set_cookie(field, &ParseContext::default()).unwrap();

    for finding in diagnose_issued(&cookie, &DiagnosisContext::default()) {
        if finding.rule_id == "samesite-none-insecure" {
            println!("{}", finding.rule_id);
        }
    }
}
```

`samesite-none-insecure` と表示されます。サイト間で送信する設計なら、HTTPS を使い、末尾に `; Secure` を追加して再実行してください。この例では該当ルールだけを表示するため、修正後は何も出力されません。

## JavaScript and TypeScript

Node.js 24 でインストールします。型定義と WebAssembly を同梱しているため、Rust のインストールは不要です。

```sh
npm install @akito_tsukahara/cookie-inspector-wasm@0.1.0
```

次の例を `check.mjs` に保存し、`node check.mjs` を実行します。

```js
import api from '@akito_tsukahara/cookie-inspector-wasm';

const report = JSON.parse(api.inspect('sid=demo; SameSite=None'));
for (const finding of report.findings) {
  if (finding.rule === 'samesite-none-insecure') {
    console.log(finding.rule);
  }
}
```

出力は `samesite-none-insecure` です。末尾に `; Secure` を追加すると、この警告が消えます。ブラウザーでは `/web` から読み込み、`await init()` 後に診断します。[CommonJS とブラウザーの導入手順](crates/wasm/README.md)

## 目的別の使い方

| 目的 | 使用例 |
| --- | --- |
| セッション Cookie に必要な属性を指定する | [ポリシーの評価](crates/core/README.md#evaluate-an-approved-policy) |
| 2回の観測結果を比較する | [インベントリの比較](crates/core/README.md#compare-inventories) |
| ログインから更新、ログアウトまで追跡する | [ライフサイクルの検査](docs/LIFECYCLE.md) |
| サーバーの最終応答を検査する | [観測アダプター](crates/observe/README.md) |

発行を確認できても、ブラウザが保存・送信したかは別途観測が必要です。削除指示だけでは削除の完了やサーバー側のログアウトは確認できません。`UNKNOWN` は判定に必要な情報が不足していることを表します。

## よくある質問

**ZIP から導入するには？** [core の ZIP、.crate、SHA256SUMS](https://github.com/AkitoTsukahara/cookie-inspector/releases/tag/v0.1.0) をダウンロードしてください。macOS は `shasum -a 256 -c SHA256SUMS`、Linux は `sha256sum -c SHA256SUMS` で両方のファイルを照合します。ZIP をプロジェクト直下に展開し、上記の依存指定を `cookie-inspector-core = { path = "./cookie-inspector-core-0.1.0" }` に置き換えます。[更新と復旧](UPGRADING.md)も参照してください。

**Git タグから移行するには？** `Cargo.toml` の `git` と `tag` を含む依存指定を上のバージョン指定に置き換え、`cargo check` を実行します。複数の依存元でコアの型を共有する場合は、取得元も揃えてください。

**質問や不具合はどこへ送ればよいですか？** Rust、Node.js またはブラウザーの版と合成した再現例を添えて [Issue](https://github.com/AkitoTsukahara/cookie-inspector/issues/new/choose) を作成してください。セキュリティ上の懸念は[報告手順](SECURITY.md)に従い、GitHub Issuesから連絡してください。

## ほかの使い方

CLI と IDE プラグインはソースからビルドできます。

[CLI と CI](crates/cli/README.md) · [診断の読み方](docs/DIAGNOSTICS.md) · [ルール一覧](docs/RULES.md) · [レポート](crates/report/README.md) · [JavaScript と WebAssembly](crates/wasm/README.md) · [IntelliJ IDEA](ide/README.md)

## プライバシーとサポート

Cookie 名、ドメイン、パスも機密情報を含む場合があります。生のヘッダーをログや報告に含めないでください。脆弱性の疑いは詳細を伏せ、[セキュリティ報告手順](SECURITY.md)に従って連絡してください。

[更新と互換性](UPGRADING.md) · [MIT ライセンス](LICENSE) · [第三者の権利表示](THIRD_PARTY.md)

[プライバシー方針](PRIVACY.md) · [セキュリティ報告](SECURITY.md) · [サポート方針](SUPPORT.md) · [コントリビューション](CONTRIBUTING.md) · [行動規範](CODE_OF_CONDUCT.md)
