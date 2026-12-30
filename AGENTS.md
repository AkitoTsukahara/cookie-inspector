# 開発ガイド

- [構成とデータ契約](docs/development/ARCHITECTURE.md)、[製品仕様](docs/development/SPEC.md)、[脅威モデル](docs/development/THREAT_MODEL.md) を確認する。作業順と Issue は [ロードマップ](docs/development/ROADMAP.md) で管理する。
- コアにネットワーク、ファイル操作、環境変数、現在時刻の取得、IDE や特定ランタイムの依存を持ち込まない。テストには合成入力だけを使う。
- 値・値のハッシュ・認証情報・生ヘッダーをモデル、ログ、エラー、スナップショットに残さない。入力処理の変更には漏洩の回帰テストを付ける。
- 観測、予測、判定不能を区別する。ルール変更には根拠、違反例、許可例、判定不能例を用意する。
- ルートと crate の README は利用者向けに保つ。開発状況、設計判断、Issue 番号は `docs/development/`、調査記録は `docs/research/` に置く。公開 API の変更時には使用例を再検証する。
- Rust stable で以下を実行する。ロックファイルを更新する場合は依存の差分とライセンスを確認する。

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --locked -p cookie-inspector-core
cargo test --workspace --locked
```
