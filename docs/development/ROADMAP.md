# 開発ロードマップ

[親 Issue #1](https://github.com/AkitoTsukahara/cookie-inspector/issues/1) の段階と成果物。MVP の範囲は [製品仕様 11 章](SPEC.md)、検証方針は [脅威モデル](THREAT_MODEL.md) を参照する。進行状況は GitHub Issues で管理する。

| 段階 | Issue | 成果物 |
|---|---|---|
| 01 | #3 | [競合比較](../research/01-competitor-comparison.md) と製品仕様 |
| 02 | #2 | [Cookie 仕様調査](../research/02-cookie-spec-and-browser-behavior.md) と脅威モデル |
| 03 | #5 | [Rust コアの契約](ARCHITECTURE.md)、ワークスペース、CI |
| 04 | #4 | Set-Cookie の行単位解析、正規化、値の非出力テスト |
| 05 | #7 | 属性・スコープ・Prefix の基本診断 |
| 06 | #6 | 用途別の宣言、Discovery、Report-only |
| 07 | #8 | 発行・更新・削除の時系列検証 |
| 08 | #9 | インベントリ、未観測と退行の区別、下書き |
| 09 | #11 | サーバーとブラウザの実測アダプター |
| 10 | #10 | CLI、HTTP 取得、Wasm、共通出力 |
| 11 | #13 | IntelliJ Platform 連携 |
| 12 | #12 | 共通回帰テスト、ブラウザ比較、公開判断 |

配布前にパッケージ名、第三者データの帰属、対応環境を確認する。リポジトリの導入例は公開版に切り替え、配布アーカイブからのビルドとサンプルの実行を確認する。
