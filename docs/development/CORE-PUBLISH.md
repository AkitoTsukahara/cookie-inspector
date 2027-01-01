# cookie-inspector-core 0.1.0 の公開と検証

[GitHub Releases](https://github.com/AkitoTsukahara/cookie-inspector/releases/tag/v0.1.0) は配布済み。タグ v0.1.0 は adc05979622ed0bf604380439438d3e6b0668556 に固定する。公開無効のまま生成した GitHub 版を再登録したり、タグや配布物を作り直したりしない。レジストリ公開の判断・認証・実施と撤回は所有者本人のみが行う。代替担当なし。記録先は [#115](https://github.com/AkitoTsukahara/cookie-inspector/issues/115)。

## 公開前の照合

Rust stable、1.100.0、Python 3、curl を用意する。公開用の認証情報は不要。main の対象 SHA の Validation 成功を確認し、新しい checkout で行う。古い target/candidates/core や複数 crate の演習用ファイルは再利用しない。

```sh
git rev-parse HEAD
scripts/prepare-core.sh
```

この手順は dry-run まで。以下の条件に違反したら公開を停止する。

- 配布名は cookie-inspector-core、版は 0.1.0、MIT、Rust 1.100 以上。通常依存は任意の serde のみ。CI の check-versions.py が workspace の各 crate を検査する。core は crates-io に限定し、ほかはすべて無効とする。
- GitHub の ZIP と .crate を固定したダイジェストと SHA256SUMS で照合し、展開内容を比較する。今回の .crate は正規化前後の公開設定と作成元コミット以外の変更を認めない。ソースや依存の変更は別の版として判断する。
- 単体演習で既定と serde、ドキュメント、外部利用例、欠落・改変からの復旧を確認する。dry-run 専用に毎回空の target/publish-dry-run.* を作り、そこに出力されたすべての .crate と単体候補のバイト一致を確認する。出力がなければ停止する。通常の target/package には以前の cargo package の結果も残るため、照合元にしない。target/candidates/core.json の SHA、ツール版、対象、一覧、チェックサムを保管する。実行環境や版を変えた場合は再検証する。

## 所有者本人が行う登録

公開直前に対象の完全 SHA、上記の検査結果、名前の競合、公開先、認証方法、撤回体制を本人が確認する。本人の正式判断があるまでここで停止する。GitHub のリリース作成や PR のマージは登録を行わない。[Cargo の公開手順](https://doc.rust-lang.org/cargo/reference/publishing.html) に従う。認証情報をコマンド引数、履歴、CI、チャット、Issue に残さず、他製品の認証情報を流用しない。

本人が承認した同一 checkout でのみ次のコマンドを実行する。初回公開後は同じ版を差し替えられない。

```sh
cargo +stable publish --locked --registry crates-io -p cookie-inspector-core
```

## 登録後の照合と復旧

1. 公開状態と所有者を crates.io と `cargo owner --list --registry crates-io cookie-inspector-core` で確認する。版、yank 状態、インデックスと配布物の SHA-256 を記録する。応答が不明、404、反映待ちなら再公開せずレジストリを再照会する。
2. リポジトリ外の空ディレクトリと一時 CARGO_HOME で新規アプリを作成する。依存を `cookie-inspector-core = "=0.1.0"` として cargo fetch を行い、取得した registry/cache 配下の .crate が保管済みの単体候補と一致するまで実行しない。
3. 日英 README の例で samesite-none-insecure を確認し、Secure 追加後にその指摘が消えることを確認する。serde 有効時も実行する。docs.rs の対象版の公開と API を確認し、確認後にのみ README、Pages、ガイドをレジストリ導入に更新する。
4. 問題時は本人が [yank](https://doc.rust-lang.org/cargo/commands/cargo-yank.html) を判断する。既存 lock の利用者には影響範囲と移行手順を通知し、修正版を別の版で提供する。本人不在時は新規配布を停止する。
