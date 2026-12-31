# 第四段階の配布候補検証

2026-12-31 UTC、0.1.0。再現は[配布手順](../development/RELEASE.md)を参照。#97〜#101 の候補はローカルと読み取り専用 CI に限る。#88 の権限確認と #104 の公開判断は独立している。

## 成果物と帰属

| 対象 | 配布範囲と照合方法 |
|---|---|
| crates/*.crate | core、report、observe、engine、cli の MIT ソース。依存ソースは同梱しない。各 Cargo.toml の要求と隔離環境の解決結果（テスト用も含む）は横の DEPENDENCIES.json。engine と CLI は PSL の表示と MPL 本文も照合 |
| cli/*.zip | 実行ファイル、導入手順、日英の例、帰属。Intel Mac の依存一覧はビルド用を含め83件。ureq、rustls、webpki-roots、aws-lc-sys のネイティブ実装を含む。otool -L で動的依存は libSystem のみ |
| npm/*.tgz | Node と Web の生成 JS、型、release Wasm、利用例と帰属。64件。wasm-bindgen の版は Cargo.lock に合わせる。Playwright と今回追加した TypeScript 5.9.3（Apache-2.0）は検証専用 |
| ide/*.zip | ホスト用ヘルパー1個を含む本体 JAR、Gson 2.13.2、error_prone_annotations 2.41.0、notices/。58件。両外部 JAR は Apache-2.0。Maven 座標と実ファイルの SHA-256 を固定し、増減や差し替えで停止。IDE 本体・JBR・Gradle は同梱しない |

バイナリー3経路には対象別の Cargo tree（normal と build）と metadata を突合した名前、版、出所、ライセンス、本文ハッシュを DEPENDENCIES.json に記録する。ビルドツールも保守的に含み、リンクされたシンボルの一覧ではない。LICENSES.txt、Rust 標準ライブラリの COPYRIGHT-library.html、自作部分の LICENSE、[PSL の原典と生成元](../../THIRD_PARTY.md)、[MPL](https://www.mozilla.org/MPL/2.0/) を展開後にも照合する。IDE は [Apache License](https://www.apache.org/licenses/LICENSE-2.0) も収録する。

更新時は同一ターゲットの前回分と一覧・本文を比較し、新規依存、データ更新、ネイティブコード、生成物の条件を再確認する。Cargo.lock の差分なし。npm の差分は検証用 TypeScript のみで audit 指摘なし。cargo-deny と npm audit の対象外である JAR、ネイティブ内包物、生成コードの個別脆弱性と再配布条件の最終確認は公開前に必要。例外なし。未確認経路は保留し、例外には対象・根拠・担当・期限・解消条件を必須とする。

## 確認範囲

- Rust は 1.100.0 と stable。未公開のため候補では Cargo.lock を除外し、展開した5個だけを一時 workspace の patch で解決する。正規化済みマニフェストは変更しない。ロックは一時環境で更新後に固定する。core の既定と serde、全体テスト、ドキュメント、外部の response と contracts を実行する。IDE 専用 bin とリポジトリ外部参照の統合テストは除外し、後者は元の workspace で継続する。公開時にはレジストリから順に解決し CLI のロックを含め再検証する。
- CLI は macOS 15.8.5 x86_64 を初回候補の下限とし、Linux、Windows、Apple Silicon は CI の動作確認に限定。空の HOME と実行ファイルだけの PATH を使う。開発機に Rust 自体は存在する。更新元はローカルで 13b3d1e、CI ではソース導入版。標準入力、日英の例、差分、終了値 0/1/2、ループバックの 302 非追従と自己署名 TLS 拒否、復元後のバイト列を検査する。信頼済み証明書での成功経路とクリーンな実機は公開前に再確認する。
- npm は private のまま pack し、空のプロジェクトにオフライン導入。Node 24 の CommonJS、ESM、TypeScript と Chromium 161 の Web ESM が対象。Web は初期化後に使用する。深いパスを拒否し、不正入力の例外に値を残さない。公開名の所有権とレジストリの来歴証明は未確認。復帰手順は [JS ガイド](../../crates/wasm/README.md) を参照。
- IDE は macOS 15.8.5 x86_64、IntelliJ IDEA IU-261.22158.277 に限定。Verifier 1.411 は Compatible。別環境では対応 ZIP の導入を案内する。Gradle のエディタ、補完、一覧、失敗時表示のテストと、実 IDEA の inspect による XML 確認を分ける。旧 ZIP は 0c9e011 相当の展開物から再構成し、同一版番号でファイル交換する。Marketplace 更新や GUI 操作は対象外。
- SHA-256 は破損検知用。公開時は所有者が確定した署名者と対象コミットに結び付け、Mac は Developer ID 署名・公証後に codesign と spctl、IDE は署名済み ZIP を Marketplace ZIP Signer の verify で照合し、最終ファイルのハッシュを再生成する。未署名の候補を公開しない。
