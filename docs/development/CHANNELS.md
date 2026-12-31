# 初回配布の候補と管理権限

第四段階 #88 の判断記録。候補版は全経路 `0.1.0`。現時点で許可するのはローカル検証と読み取り専用 CI。リポジトリの公開状態、検索結果、パッケージ名の所有権は別々に扱う。

| 配布先と候補名 | 対応候補と依存 | 状態・再開条件 |
|---|---|---|
| crates.io `cookie-inspector-core` | Rust 1.100 以上、既定は外部依存なし、任意 serde | 単体検証を先行。権限確認と #97、#98、#103 の証拠を揃えて #104 へ |
| crates.io `cookie-inspector-report`、`cookie-inspector-observe` | Rust 1.100 以上、core。report は JSON、observe は http と JSON | core の取得と外部ビルド確認まで保留。CDP は実験扱い |
| crates.io `cookie-inspector-engine` | Rust 1.100 以上、core、report、PSL ほか | 内部ヘルパーを除外。依存の公開と最終ロックを待つ |
| crates.io `cookie-inspector-cli`、GitHub Releases `cookie-inspector` | engine、core、report、TLS。Linux x86_64、Windows x86_64、macOS arm64・x86_64 は個別の検証候補 | ソース配布とバイナリーを別判定。後者の初回候補は Intel Mac のみ |
| npm `cookie-inspector-wasm` | engine、wasm-bindgen。Node 24、Chromium の検証から開始 | Rust 側は内部ビルド用。private を維持し、公開名・来歴の確認まで保留 |
| JetBrains Marketplace `dev.cookieinspector` | IDEA 261 系。Intel Mac を先行検証、engine のホスト別ヘルパーが必要 | Intel Mac 専用 ZIP。Marketplace での対象制限と署名を確認するまで保留 |

上表はサポート保証を含まない。ビルド依存の正確な版は Cargo.lock と ide/build.gradle.kts を参照。npm と IDE はソースから同梱できるため、関連 crate のレジストリ公開は必須ではない。CI の check-versions.py は候補の名前・版、IDE ID、Cargo の公開無効設定を照合する。

## 確認した範囲

2026-12-31 UTC に読み取り専用で確認。GitHub の所有者は AkitoTsukahara、接続アカウントに管理権限あり。collaborators API で確認できた管理者は1件、既存リリースは0件。これだけでは保護されたタグ、署名や外部レジストリの操作権限を確認できない。

crates.io の上記5候補と npm の候補は公開メタデータ取得で HTTP 404。Marketplace は XML ID で検索して一致0件。未登録、予約可能、所有済みのいずれも断定しない。公開操作による検証は行わない。

## 所有者の確認が必要な項目

公開・撤回責任者の候補はリポジトリ所有者。代替担当は未指定。全経路で所有者本人の確認が済むまで公開保留。次の確認結果を #88 に経路別に記録する。担当ロール、確認日、可否、残件だけを共有し、鍵、トークン、復旧コード、管理画面の画像は残さない。

| 経路 | 確認する権限と復旧方法 |
|---|---|
| crates.io | 初回公開、owner 管理、問題版の yank と修正版の配布。既存利用者のロックは別途更新する |
| GitHub Releases | タグ保護、リリース作成・配布停止、直前の検証済みアーカイブへの復帰 |
| npm | 名前・スコープの所有、publish、deprecate と dist-tag の復元 |
| Marketplace | ベンダーと ID の管理、署名、問題版の配布停止と旧 ZIP の再導入 |

所有者と代替担当がそれぞれ必要な操作を行えるか、担当不在時のアカウント復旧経路があるか確認する。未選択経路は保留を維持し、選択経路ごとに再確認する。実際の公開・権限変更は別途判断する。
