# Cookie Inspector

HTTP の `Set-Cookie` を解析する Rust ライブラリです。属性の指定漏れを見つけ、用途ごとのポリシーを検査し、リリース前後で Cookie の変化を比較できます。

[操作できるガイド](https://akitotsukahara.github.io/cookie-inspector/?lang=ja) · [English](README.md) · [コアの使用例](crates/core/README.md) · [CLI で試す](QUICKSTART.ja.md)

## インストール

`cookie-inspector-core` はオフラインで動作し、**既定では外部依存がありません**。Cookie の値は保持せず、値の長さなどのメタデータを扱います。メタデータをシリアライズする場合は `serde` 機能を有効にします。

Rust 1.100 以上と Git を用意してください。プレビュー版は crates.io には未公開です。`Cargo.toml` に次の依存関係を追加します。

```toml
[dependencies]
cookie-inspector-core = { git = "https://github.com/AkitoTsukahara/cookie-inspector.git", rev = "37e64bf19968211d7f92accc893317878196452e" }
```

## Secure の指定漏れを見つける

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

## 目的別の使い方

| 目的 | 使用例 |
| --- | --- |
| セッション Cookie に必要な属性を指定する | [ポリシーの評価](crates/core/README.md#evaluate-an-approved-policy) |
| 2回の観測結果を比較する | [インベントリの比較](crates/core/README.md#compare-inventories) |
| ログインから更新、ログアウトまで追跡する | [ライフサイクルの検査](docs/LIFECYCLE.md) |
| サーバーの最終応答を検査する | [観測アダプター](crates/observe/README.md) |

発行を確認できても、ブラウザが保存・送信したかは別途観測が必要です。削除指示だけでは削除の完了やサーバー側のログアウトは確認できません。`UNKNOWN` は判定に必要な情報が不足していることを表します。

## ほかの使い方

[CLI と CI](crates/cli/README.md) · [診断の読み方](docs/DIAGNOSTICS.md) · [ルール一覧](docs/RULES.md) · [レポート](crates/report/README.md) · [JavaScript と WebAssembly](crates/wasm/README.md) · [IntelliJ IDEA](ide/README.md)

## プライバシーとサポート

Cookie 名、ドメイン、パスも機密情報を含む場合があります。生のヘッダーをログや報告に含めないでください。脆弱性の疑いは合成した例で[非公開窓口](SECURITY.md)に報告してください。

[更新と互換性](UPGRADING.md) · [MIT ライセンス](LICENSE) · [第三者の権利表示](THIRD_PARTY.md)
