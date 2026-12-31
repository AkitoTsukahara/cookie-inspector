# Cookie Inspector

Cookie Inspector は HTTP の Set-Cookie を解析し、属性の不足や用途別ポリシーの違反、前回からの変更を報告します。CLI、Rust、WebAssembly から利用できます。Cookie 値は解析後のデータやレポートに残しません。

[English quickstart](QUICKSTART.md)

## インストールから修正の確認まで

Rust stable（1.100 以上）、C コンパイラ、CMake を用意し、リポジトリのルートから次の例を実行します。POSIX シェルを使い、合成した応答だけを扱います。

```sh
cargo install --locked --path crates/cli
mkdir cookie-demo && cd cookie-demo
printf '%s\n' 'sid=demo; HttpOnly; SameSite=None; Path=/' > before.txt
cookie-inspector inspect before.txt --url https://example.org/login --evidence static
cookie-inspector inspect before.txt --url https://example.org/login --evidence static --format snapshot > before.json

printf '%s\n' 'sid=demo; Secure; HttpOnly; SameSite=None; Path=/' > after.txt
cookie-inspector inspect after.txt --url https://example.org/login --evidence static --fail-on high
cookie-inspector inspect after.txt --url https://example.org/login --evidence static --format snapshot > after.json
cookie-inspector diff before.json after.json
```

最初の検査では `samesite-none-insecure` が出ます。サイト間の送信が必要な例なので、HTTPS を使い Secure を指定します。修正後の検査は終了コード 0 になり、差分では該当ルールの解消を確認できます。サイト間送信の注記や文脈不足による UNKNOWN は残ることがあります。静的な例からブラウザの保存結果は確認できません。スナップショットに含まれる名前やパスの共有には注意してください。

## 付属サンプルで試す

Rust stable を用意し、リポジトリのルートで実行します。次の例は付属のサンプルを使い、対象サイトには接続しません。

```sh
cargo run --locked -p cookie-inspector-cli -- inspect fixtures/response.txt --url https://app.example.org/login --policy fixtures/policy.toml
```

`sid` の `SameSite=None` と Secure の組み合わせなどを確認できます。`--url` は発行元を指定します。実際に HTTP 応答を取得する場合に限り、許可を得た宛先を `--fetch` に指定してください。

| 目的 | 手順 |
|---|---|
| TOML ポリシーの検証、CI の終了コード、JSON・SARIF、保存と差分 | [CLI ガイド](crates/cli/README.md) |
| IntelliJ IDEA で静的な指摘と記録済みのレポートを見る | [IDE プラグイン](ide/README.md) |
| Node.js から解析する | [Wasm / JavaScript ガイド](crates/wasm/README.md) |
| Rust サーバーの最終応答を観測する | [観測アダプター](crates/observe/README.md) |

[診断の読み方と設定例](docs/DIAGNOSTICS.md) · [ルール一覧](docs/RULES.md)

## Rust から使う

crates.io には未公開です。Rust stable と Git を用意し、利用するプロジェクトの `Cargo.toml` に Git 依存として追加してください。公開前の API は変更されることがあります。

```toml
[dependencies]
cookie-inspector-core = { git = "https://github.com/AkitoTsukahara/cookie-inspector.git", rev = "da18b06270f8aa1a6655798ce4b21747b089d2fa" }
# JSON・テキスト出力を使う場合
cookie-inspector-report = { git = "https://github.com/AkitoTsukahara/cookie-inspector.git", rev = "da18b06270f8aa1a6655798ce4b21747b089d2fa" }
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
let cookie = parse_set_cookie("session=demo; Secure; HttpOnly; Max-Age=3600", &context).unwrap();
assert_eq!(cookie.metadata.is_deletion, Some(false));
let findings = diagnose_issued(&cookie, &DiagnosisContext::default());
assert!(findings.iter().any(|f| f.rule_id == "samesite-absent"));
assert_eq!(cookie.key.unwrap().path.as_str(), "/account");
```

削除指示の発行を確認できても、ブラウザに残っている Cookie が実際に削除されたかどうかは別途観測が必要です。

このリポジトリの現行コードで HTTP 応答を直接扱う場合は、[観測から診断・集計までの Rust 例](examples/response.rs) を参照してください。依存間の型を一致させるため、各 crate は同じリビジョンを指定します。

## 用途別のポリシーを評価する

Rust の `Policy` に Cookie 名、Origin、用途、必要な属性を指定します。`Discovery` で対象を確認し、`ReportOnly` で違反と期限付き例外を確認できます。応答の書き換えは行いません。[ポリシーの使用例](crates/core/README.md#evaluate-an-approved-policy) を参照してください。

## ログインからログアウトまで追跡する

リポジトリのルートで `cookie-inspector lifecycle fixtures/lifecycle.json` を実行すると、合成したフローで再発行・保存拒否・削除指示を確認できます。[入力形式と結果の見方](docs/LIFECYCLE.md) は Rust・CLI・Wasm で共通です。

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

CLI の `diff` は既定で報告のみを行います。[CI 向けオプション](crates/cli/README.md#ci-gates) で、新規違反、弱体化、ポリシー違反、判定不能を個別に指定できます。

未観測の Cookie は削除済みとみなしません。違反の解消には同じルールで再評価した合格結果が必要です。[レポートとポリシー下書きの使い方](crates/report/README.md) も参照してください。

## サーバーで発行を観測する

[観測アダプター](crates/observe/README.md) を Rust のミドルウェアから呼び出すと、最終応答の Set-Cookie を行ごとに記録できます。JavaScript による書き込みやブラウザの保存・送信はサーバー側では確認できません。Chromium の CDP イベント変換は試作段階で、実ブラウザでは未検証です。

## データの取り扱い

- `attributes: None` は属性を観測できなかった場合、`Some(vec![])` は属性が一つもなかった場合に使います。
- `Label` には正規化済みの項目だけを渡してください。生のヘッダー、認証情報、個人情報を自動で除去する機能はありません。
- Cookie の属性だけで、認証フロー全体の安全性は判断できません。

[コアライブラリの使い方と比較例](crates/core/README.md) · [MIT License](LICENSE)

## 利用上の制限とセキュリティ

開発プレビューです。ブラウザでの検証範囲は Chromium のローカルテストに限られます。静的解析や発行の観測だけでは保存・送信は判断できません。Cookie 名、ドメイン、パスにも機密情報が含まれる場合があります。出力を共有する前に確認してください。

脆弱性の疑いは [非公開の報告手順](SECURITY.md) に従ってください。実際の Cookie 値や認証情報は添付しないでください。

[導入・更新・復旧と変更履歴](UPGRADING.md)
