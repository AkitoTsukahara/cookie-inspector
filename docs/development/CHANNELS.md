# 初回配布の候補と管理権限

第四段階 #88 の判断記録。候補版は全経路 `0.1.0`。[GitHub Releases v0.1.0](https://github.com/AkitoTsukahara/cookie-inspector/releases/tag/v0.1.0) は Rust コアのソースを公開済み。[crates.io の 0.1.0](https://crates.io/crates/cookie-inspector-core/0.1.0) は 2027-01-01 UTC に所有者本人が公開済み。リポジトリの公開状態、検索結果、パッケージ名の所有権は別々に扱う。

| 配布先と候補名 | 対応候補と依存 | 状態・再開条件 |
|---|---|---|
| crates.io `cookie-inspector-core` | Rust 1.100 以上、既定は外部依存なし、任意 serde | 公開済み。所有者、配布物、利用例、docs.rs の照合は #115 |
| crates.io `cookie-inspector-report`、`cookie-inspector-observe` | Rust 1.100 以上、core。report は JSON、observe は http と JSON | core の取得と外部ビルド確認まで保留。CDP は実験扱い |
| crates.io `cookie-inspector-engine` | Rust 1.100 以上、core、report、PSL ほか | 内部ヘルパーを除外。依存の公開と最終ロックを待つ |
| crates.io `cookie-inspector-cli`、GitHub Releases `cookie-inspector` | engine、core、report、TLS。Linux x86_64、Windows x86_64、macOS arm64・x86_64 は個別の検証候補 | ソース配布とバイナリーを別判定。後者の初回候補は Intel Mac のみ |
| npm `@akito_tsukahara/cookie-inspector-wasm` | engine、wasm-bindgen。Node 24、Chromium の検証から開始 | Rust 側の `cookie-inspector-wasm` は内部ビルド用。[0.1.0 公開済み](NPM.md)。public / latest、公開後の照合は #113 |
| JetBrains Marketplace `dev.cookieinspector` | macOS、IntelliJ IDEA 2026.3（263 系）に限定。Intel と Apple Silicon で ZIP を分離 | [申請準備](marketplace/README.md)。#109 と #114、本人の提出承認まで申請を保留 |

上表はサポート保証を含まない。ビルド依存の正確な版は Cargo.lock と ide/build.gradle.kts を参照。npm と IDE はソースから同梱できるため、関連 crate のレジストリ公開は必須ではない。CI の check-versions.py は候補の名前・版、IDE ID、core のみ crates-io を許可する設定、npm の private を照合する。

## 確認した範囲

2026-12-31 UTC に読み取り専用で確認。GitHub の所有者は AkitoTsukahara、接続アカウントに管理権限あり。collaborators API で確認できた管理者は1件、当時の既存リリースは0件。これだけでは保護されたタグ、署名や外部レジストリの操作権限を確認できない。

crates.io の上記5候補と npm の候補は公開メタデータ取得で HTTP 404。Marketplace は XML ID で検索して一致0件。未登録、予約可能、所有済みのいずれも断定しない。公開操作による検証は行わない。

## 所有者の確認結果と今後の担当

2026-12-31 UTC に所有者が初回対象を crates.io の `cookie-inspector-core` 単体に決定した。公開と撤回は所有者本人のみが担当し、代替担当は置かない。本人が操作できない間は新規配布を停止する。既存の配布物を撤回できない場合もあるため、本人がアクセスを復旧し、対象版と権限を再確認してから対応する。

2027-01-01 UTC に本人が crates.io ログイン、メール認証、GitHub の復旧手段、yank の範囲と修正版の配布方針を確認。#88 に確認日と可否のみを記録し、メールアドレス、鍵、トークン、復旧コード、管理画面の画像は残さない。[初回公開の要件](https://doc.rust-lang.org/cargo/reference/publishing.html) と [yank の範囲](https://doc.rust-lang.org/cargo/commands/cargo-yank.html) を確認する。初回公開後は owner を照合し、問題版は新規解決を止め、修正版を別の版で出す。既存のロックには自動反映されない。

ほかの crate、CLI バイナリー、npm（#113）、Marketplace（#114）は今回の登録対象外。これらの権限確認や Apple Silicon 実機検証は core 単体の前提にしない。

| 経路 | 確認する権限と復旧方法 |
|---|---|
| crates.io | 初回公開、owner 管理、問題版の yank と修正版の配布。既存利用者のロックは別途更新する |
| GitHub Releases | タグ保護、リリース作成・配布停止、直前の検証済みアーカイブへの復帰 |
| npm | 名前・スコープの所有、publish、deprecate と dist-tag の復元 |
| Marketplace | ベンダーと ID の管理、署名、問題版の配布停止と旧 ZIP の再導入 |

未選択経路は保留を維持し、選択経路ごとに再確認する。実際の公開・権限変更は別途判断する。
