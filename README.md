# Cookie Inspector

Cookie Inspector は、HTTP Cookie の属性と観測結果を扱う Rust ライブラリです。サーバーが発行した Cookie と、ブラウザが実際に保存・送信した Cookie を区別して記録できます。Cookie の値をモデルに渡す必要はありません。

**開発プレビュー** — 現在利用できるのは `cookie-inspector-core` の Set-Cookie 解析、属性診断、観測モデル、比較前の整合性チェックです。ポリシーの自動評価、ブラウザからの収集、CLI はまだ提供していません。

## Rust から使う

crates.io には未公開です。Rust stable と Git を用意し、利用するプロジェクトの `Cargo.toml` に Git 依存として追加してください。公開前の API は変更されることがあります。

```toml
[dependencies]
cookie-inspector-core = { git = "https://github.com/AkitoTsukahara/cookie-inspector.git", rev = "743150c67470c46a27bdd11ea30a498c14e39349" }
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

## データの取り扱い

- `attributes: None` は属性を観測できなかった場合、`Some(vec![])` は属性が一つもなかった場合に使います。
- `Label` には正規化済みの項目だけを渡してください。生のヘッダー、認証情報、個人情報を自動で除去する機能はありません。
- Cookie の属性だけで、認証フロー全体の安全性は判断できません。

[コアライブラリの使い方と比較例](crates/core/README.md) · [MIT License](LICENSE)
