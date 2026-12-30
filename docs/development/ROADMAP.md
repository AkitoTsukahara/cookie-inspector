# 開発ロードマップ

## 第二段階　診断の信頼性と公開前の導入体験

[親 Issue #30](https://github.com/AkitoTsukahara/cookie-inspector/issues/30) と [レビュー・実機検証記録](../research/06-phase-two-review.md) を参照する。初めて利用する人が、検査できた範囲を把握し、自分で指摘を再現して修正の効果を確認できることを目標にする。

### 進め方と完了の判定

1. **再現ケースを先に固定する。** #31 と #32 はエンジン、#33 と #34 は IDE で並行して着手できる。判定が変わる条件と変わらない対照例を残す。
2. **共有するデータを決める。** #54 の互換性確認を早期に開始する。#35・#36 でキーの前提を整理し、#39・#40 で観測の結合条件を検証する。#37・#43 の期待値は CLI と Wasm で共有する。
3. **操作を通して検証する。** #46・#47 で設定を変え、#33・#34 の例を再検査する。#44・#48 では未検査と失敗が利用者に伝わるかを確認する。#53 は他の作業と並行して進められる。
4. **配布経路ごとに判断する。** #51 は IDE、#52 は Rust・CLI・JS の入口。#55 で全 P0 と対象経路の P1 の結果、未検証環境、残るリスクを確認する。P2 の採否や実際の公開は別途判断する。

優先度は実装順の目安。A〜D は分野を表す。期限や配布バージョンは確約しない。完了状況は GitHub の親 Issue で管理する。

### A　診断・差分の信頼性

- P0　[#31](https://github.com/AkitoTsukahara/cookie-inspector/issues/31) 重複する抑制設定の並び順で診断が変わる問題を解消する
- P0　[#32](https://github.com/AkitoTsukahara/cookie-inspector/issues/32) 保存データのキーと属性の矛盾を再評価前に検出する
- P0　[#33](https://github.com/AkitoTsukahara/cookie-inspector/issues/33) IDEでコメントの誤検知とパーセントを含む固定値の見逃しを解消する
- P0　[#34](https://github.com/AkitoTsukahara/cookie-inspector/issues/34) IDEレポートで各指摘の対象と抑制状態を識別できるようにする
- P1　[#35](https://github.com/AkitoTsukahara/cookie-inspector/issues/35) URLの正規化とCookieの既定Pathの前提を統一する
- P1　[#36](https://github.com/AkitoTsukahara/cookie-inspector/issues/36) Domainの公開サフィックスと不正属性を区別して検証する
- P1　[#37](https://github.com/AkitoTsukahara/cookie-inspector/issues/37) 差分で違反の解消を判定できるルールを明示する
- P1　[#38](https://github.com/AkitoTsukahara/cookie-inspector/issues/38) 有効期限・重複属性・サイズ境界の回帰ケースを増やす

### B　観測と実行環境の整合性

- P1　[#39](https://github.com/AkitoTsukahara/cookie-inspector/issues/39) CDPの保存・送信結果をライフサイクルに結び付けられる条件を定義する
- P1　[#40](https://github.com/AkitoTsukahara/cookie-inspector/issues/40) 複数応答のログイン・更新・削除を通した検証例を提供する
- P1　[#41](https://github.com/AkitoTsukahara/cookie-inspector/issues/41) Chromiumの保存・送信検証を繰り返し実行できるようにする
- P2　[#42](https://github.com/AkitoTsukahara/cookie-inspector/issues/42) FirefoxとWebKitでCookieの保存・送信結果を比較する
- P1　[#43](https://github.com/AkitoTsukahara/cookie-inspector/issues/43) CLIとWasmで基準時刻と証拠種別を明示できるようにする
- P1　[#44](https://github.com/AkitoTsukahara/cookie-inspector/issues/44) 入力上限とエラー時の機密値非出力を実行経路ごとに検証する
- P1　[#45](https://github.com/AkitoTsukahara/cookie-inspector/issues/45) SARIFの出力を利用先で検証し指摘の位置を追跡可能にする

### C　IDEの導入と日常操作

- P1　[#46](https://github.com/AkitoTsukahara/cookie-inspector/issues/46) ポリシーの適用範囲を明示し、設定変更時に再検査する
- P1　[#47](https://github.com/AkitoTsukahara/cookie-inspector/issues/47) TOMLの誤りを該当箇所に示し、文脈に沿って補完する
- P1　[#48](https://github.com/AkitoTsukahara/cookie-inspector/issues/48) IDEの検査対象外・処理失敗・時間超過を識別できるようにする
- P2　[#49](https://github.com/AkitoTsukahara/cookie-inspector/issues/49) プロジェクト単位で指摘を絞り込みソースへ移動できるようにする
- P2　[#50](https://github.com/AkitoTsukahara/cookie-inspector/issues/50) IDEの診断と対処方法を日本語・英語で案内する

### D　配布・保守と公開判断

- P1　[#51](https://github.com/AkitoTsukahara/cookie-inspector/issues/51) IDE用ZIPのOS・CPU別インストールと互換性を検証する
- P1　[#52](https://github.com/AkitoTsukahara/cookie-inspector/issues/52) Rustライブラリ・CLI・npmの配布物を外部プロジェクトから試す
- P1　[#53](https://github.com/AkitoTsukahara/cookie-inspector/issues/53) CIの重複実行を減らし依存更新を検証する
- P1　[#54](https://github.com/AkitoTsukahara/cookie-inspector/issues/54) 公開APIと保存形式の互換性を回帰テストで守る
- P1　[#55](https://github.com/AkitoTsukahara/cookie-inspector/issues/55) 初回利用から再検査までのガイドを整え、配布先別に公開可否を判定する

## 第一段階　初期実装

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
