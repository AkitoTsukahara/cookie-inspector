# Cookie Inspector

Cookie Inspector は、HTTP Cookie の属性と観測結果を扱う Rust ライブラリです。サーバーが発行した Cookie と、ブラウザが実際に保存・送信した Cookie を区別して記録できます。Cookie の値をモデルに渡す必要はありません。

**開発プレビュー** — 現在利用できるのは `cookie-inspector-core` の Set-Cookie 解析、属性診断、用途別ポリシー評価、ライフサイクル検証、インベントリと退行差分です。`cookie-inspector-report` で JSON・テキストの出力とポリシー下書きの生成ができます。設定ファイルの読み込み、ブラウザからの収集、CLI はまだ提供していません。

## Rust から使う

crates.io には未公開です。Rust stable と Git を用意し、利用するプロジェクトの `Cargo.toml` に Git 依存として追加してください。公開前の API は変更されることがあります。

```toml
[dependencies]
cookie-inspector-core = { git = "https://github.com/AkitoTsukahara/cookie-inspector.git", rev = "4a962811a6a3e1ae3f701e5a2a404d79ec5ded3d" }
# JSON・テキスト出力を使う場合
cookie-inspector-report = { git = "https://github.com/AkitoTsukahara/cookie-inspector.git", rev = "4a962811a6a3e1ae3f701e5a2a404d79ec5ded3d" }
```

## Set-Cookie を解析する

応答のヘッダー名を除いた値を 1 行ずつ渡します。複数の行を扱う場合は `parse_set_cookies` に各行をそのまま渡してください。Expires 内のカンマで分割する必要はありません。

```rust
use cookie_inspector_core::{diagnose_issued, parse_set_cookie, DiagnosisContext, ParseContext};

let context = ParseContext {
    host: Some("app.example.org"),
    request_path: Some("/account/login"),
    ..Default::default()
};
let cookie = parse_set_cookie("session=demo; Secure; HttpOnly; Max-Age=0", &context).unwrap();
assert_eq!(cookie.metadata.is_deletion, Some(true));
let findings = diagnose_issued(&cookie, &DiagnosisContext::default());
assert!(findings.iter().any(|f| f.rule_id == "samesite-absent"));
assert_eq!(cookie.key.unwrap().path.as_str(), "/account");
```

削除指示の発行を確認できても、ブラウザに残っている Cookie が実際に削除されたかどうかは別途観測が必要です。

## 用途別のポリシーを評価する

Rust の `Policy` に Cookie 名、Origin、用途、必要な属性を指定します。`Discovery` で対象を確認し、`ReportOnly` で違反と期限付き例外を確認できます。応答の書き換えは行いません。[ポリシーの使用例](crates/core/README.md#evaluate-an-approved-policy) を参照してください。

## ログインからログアウトまで追跡する

`inspect_lifecycle` に対象の Cookie キーと時系列の観測を渡すと、更新時の属性の弱体化や削除時のスコープ不一致を確認できます。観測が途中なら `Coverage::Partial` を指定します。削除指示だけではサーバー側のセッション無効化は確認できません。

## 観測結果を比較する

`Inventory::record` で各観測とルールの判定を登録します。観測範囲を表す名前とポリシー版は、同じ条件の実行で揃えてください。

```rust
use cookie_inspector_core::{Inventory, Label};
use cookie_inspector_report::comparison_json;

let scope = Label::new("checkout-issued").unwrap();
let before = Inventory::new(scope.clone(), Some(1));
let after = Inventory::new(scope, Some(2));
let report = comparison_json(&before.compare(&after));
assert_eq!(report["blockers"][0], "policy_changed");
```

未観測の Cookie は削除済みとみなしません。違反の解消には同じルールで再評価した合格結果が必要です。[レポートとポリシー下書きの使い方](crates/report/README.md) も参照してください。

## サーバーで発行を観測する

[観測アダプター](crates/observe/README.md) を Rust のミドルウェアから呼び出すと、最終応答の Set-Cookie を行ごとに記録できます。JavaScript による書き込みやブラウザの保存・送信はサーバー側では確認できません。Chromium の CDP イベント変換は試作段階で、実ブラウザでは未検証です。

## データの取り扱い

- `attributes: None` は属性を観測できなかった場合、`Some(vec![])` は属性が一つもなかった場合に使います。
- `Label` には正規化済みの項目だけを渡してください。生のヘッダー、認証情報、個人情報を自動で除去する機能はありません。
- Cookie の属性だけで、認証フロー全体の安全性は判断できません。

[コアライブラリの使い方と比較例](crates/core/README.md) · [MIT License](LICENSE)
