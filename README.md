# Cookie Inspector

Cookie Inspector は、HTTP Cookie の属性と観測結果を扱う Rust ライブラリです。サーバーが発行した Cookie と、ブラウザが実際に保存・送信した Cookie を区別して記録できます。Cookie の値をモデルに渡す必要はありません。

**開発プレビュー** — 現在利用できるのは `cookie-inspector-core` のデータ型と比較前の整合性チェックです。Set-Cookie の解析、ポリシーの自動評価、ブラウザからの収集、CLI はまだ提供していません。

## Rust から使う

crates.io には未公開です。Rust stable と Git を用意し、利用するプロジェクトの `Cargo.toml` に Git 依存として追加してください。公開前の API は変更されることがあります。

```toml
[dependencies]
cookie-inspector-core = { git = "https://github.com/AkitoTsukahara/cookie-inspector.git", rev = "0382e57669f3f1fbc5320b43e2ea8d4ccd1a0fd7" }
```

## Cookie の属性を表す

たとえば、HTTPS の応答で `Secure` と `HttpOnly` が付いた Cookie を確認したとします。確認できた属性だけを記録し、値の長さや削除指示の有無が不明な場合は `None` にできます。

```rust
use cookie_inspector_core::{Attribute, CookieMetadata, EvidenceKind, Label};

let cookie = CookieMetadata {
    name: Some(Label::new("session").unwrap()),
    value_length_octets: None,
    nameless_prefix_spoof: None,
    attributes: Some(vec![Attribute::Secure, Attribute::HttpOnly]),
    is_deletion: None,
};
let evidence = EvidenceKind::Issued;

assert_eq!(cookie.name.as_ref().unwrap().as_str(), "session");
assert!(matches!(evidence, EvidenceKind::Issued));
```

`Issued` は応答に Set-Cookie が含まれていたことを表します。ブラウザが保存したか、後続のリクエストで送信したかを判断するには、それぞれの観測結果が必要です。

## データの取り扱い

- `attributes: None` は属性を観測できなかった場合、`Some(vec![])` は属性が一つもなかった場合に使います。
- `Label` には正規化済みの項目だけを渡してください。生のヘッダー、認証情報、個人情報を自動で除去する機能はありません。
- Cookie の属性だけで、認証フロー全体の安全性は判断できません。

[コアライブラリの使い方と比較例](crates/core/README.md) · [MIT License](LICENSE)
