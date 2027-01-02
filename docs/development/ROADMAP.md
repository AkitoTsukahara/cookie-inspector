# 開発ロードマップ

[第四段階の経路別判定と復旧演習](RELEASE-DECISION.md) · [Apple Silicon 実機検証 #109](https://github.com/AkitoTsukahara/cookie-inspector/issues/109)

## v0.1.0 の配布状況

[GitHub の Rust コア](https://github.com/AkitoTsukahara/cookie-inspector/releases/tag/v0.1.0) と [crates.io の 0.1.0](https://crates.io/crates/cookie-inspector-core/0.1.0) は公開済み。タグと添付物は維持する。後続の公開作業はそれぞれ所有者の判断を受ける。

- [#115 crates.io 登録と公開後の照合](https://github.com/AkitoTsukahara/cookie-inspector/issues/115) · [手順](CORE-PUBLISH.md)
- [#113 npm 0.1.0 公開済み](https://github.com/AkitoTsukahara/cookie-inspector/issues/113)
- [#114 IDEA 2026.3 向け Marketplace 掲載準備](https://github.com/AkitoTsukahara/cookie-inspector/issues/114) · [#109 別端末での確認](https://github.com/AkitoTsukahara/cookie-inspector/issues/109)
- [#125 Apple Silicon 向け単体 CLI の署名・公証](https://github.com/AkitoTsukahara/cookie-inspector/issues/125) · [配布手順](MACOS-CLI.md)

## 第四段階　初回公開に向けた検証と配布判断

[親 Issue #87](https://github.com/AkitoTsukahara/cookie-inspector/issues/87) で17件を管理する。[実装全体のレビュー](../research/12-public-release-review.md) に再現手順、結果、未確認事項をまとめた。

[レビュー対象 3f427d2](https://github.com/AkitoTsukahara/cookie-inspector/tree/3f427d2) から、初めて取得する人が検証し、更新後に戻せる配布物を用意する。第三段階 [#61](https://github.com/AkitoTsukahara/cookie-inspector/issues/61) の続き。全体方針は [#1](https://github.com/AkitoTsukahara/cookie-inspector/issues/1)。

### 進め方

- A で公開面と入力契約、B で診断・観測の差、C で経路別の実物、D で案内と復旧を確認する。所有者の決定により初回は Rust core 単体を対象とする。ほかの経路は保留する。
- P0 は該当経路の公開前に必須。P1 は実装するか、影響・代替策・再開条件を記録する。保留経路は他の独立した経路を止めない。
- 合成入力で観測・予測・判定不能を区別し、値・値のハッシュ・生ヘッダー・認証情報を出力しない。個別の依存に加え、配布候補の演習と最終判定では選択経路の全 P0 を照合する。

### 完了条件

各経路で候補と検証結果、残件、保留理由、次の判断者を記録する。全経路の同時公開は求めない。実際のタグ付け、公開、鍵・権限の変更は範囲外。

### A　公開面・入力契約

| Issue | 優先度 | 作業 | 対象 | 先行 |
|---|---|---|---|---|
| [#88](https://github.com/AkitoTsukahara/cookie-inspector/issues/88) | P0 | 初回配布の対象と公開名・管理権限を経路別に確定する | 全体 | なし |
| [#89](https://github.com/AkitoTsukahara/cookie-inspector/issues/89) | P0 | Rust の公開 API と保存・表示形式の互換性基準を固定する | Rust・共通形式 | #88 |
| [#90](https://github.com/AkitoTsukahara/cookie-inspector/issues/90) | P0 | ライフサイクルの未確定名と完全キーの入力検証を統一する | engine・CLI・Wasm | なし |
| [#91](https://github.com/AkitoTsukahara/cookie-inspector/issues/91) | P1 | CDP の複数観測と Rust・JSON フローの順序規則を揃える | observe・フロー | #90 |
| [#92](https://github.com/AkitoTsukahara/cookie-inspector/issues/92) | P0 | JSON の大きな整数を JavaScript で丸めずに扱う | JSON・Wasm | #89 |

### B　診断・観測・利用環境

| Issue | 優先度 | 作業 | 対象 | 先行 |
|---|---|---|---|---|
| [#93](https://github.com/AkitoTsukahara/cookie-inspector/issues/93) | P1 | CLI の重複指定と CI 失敗理由の出力を一貫させる | CLI | #89 |
| [#94](https://github.com/AkitoTsukahara/cookie-inspector/issues/94) | P1 | 診断とレポートのサイズ上限を配布物間で検証する | IDE・大規模入力 | なし |
| [#95](https://github.com/AkitoTsukahara/cookie-inspector/issues/95) | P1 | IDE で未解析・抑制・CI 判定を区別して表示する | IDE | #93 |
| [#96](https://github.com/AkitoTsukahara/cookie-inspector/issues/96) | P1 | ブラウザ観測を再実行可能にし、未観測の条件を管理する | ブラウザ予測 | なし |

### C　配布物の検証

| Issue | 優先度 | 作業 | 対象 | 先行 |
|---|---|---|---|---|
| [#97](https://github.com/AkitoTsukahara/cookie-inspector/issues/97) | P0 | crate アーカイブを隔離した利用環境で依存順に検証する | Rust・CLI | #88、#89 |
| [#98](https://github.com/AkitoTsukahara/cookie-inspector/issues/98) | P0 | 実際に同梱する依存とデータの帰属・監査を成果物別に確認する | 全経路で個別判定 | #88 |
| [#99](https://github.com/AkitoTsukahara/cookie-inspector/issues/99) | P0 | CLI の release バイナリーを対象 OS・CPU ごとに導入検証する | CLI バイナリー | #93、#97、#98 |
| [#100](https://github.com/AkitoTsukahara/cookie-inspector/issues/100) | P0 | npm 候補の公開入口と型定義を固定し、実 tarball を検証する | npm | #92、#98 |
| [#101](https://github.com/AkitoTsukahara/cookie-inspector/issues/101) | P0 | IDE の配布対象とヘルパー構成を確定し、実機で更新を検証する | IDE | #94、#95、#98 |

### D　利用者案内・復旧・最終判定

| Issue | 優先度 | 作業 | 対象 | 先行 |
|---|---|---|---|---|
| [#102](https://github.com/AkitoTsukahara/cookie-inspector/issues/102) | P1 | 候補から再現できる日英の導入・移行・サポート案内を揃える | 利用者案内 | #88、#89 |
| [#103](https://github.com/AkitoTsukahara/cookie-inspector/issues/103) | P0 | 公開権限を使わず候補の生成・照合・撤回を通しで演習する | 選択した経路 | #88、#98 |
| [#104](https://github.com/AkitoTsukahara/cookie-inspector/issues/104) | P0 | 初回公開の可否を経路別に判定して保留条件を記録する | 全体 | #102、#103 |

### 経路別の判定

共通で #88、#98、#103、#104 を確認し、#102 で利用者向けの案内を確認する。選択した機能が他の形式を扱う場合はその条件も適用する。

| 候補 | 追加で確認する P0 | 条件付きの作業 |
|---|---|---|
| Rust core 単体 | #89、#97 | 他の crate と切り離して検証できる |
| report・observe・engine | #89、#97、JSON は #92、フロー入力は #90 | 観測連携は #91、ブラウザの裏付けは #96 |
| CLI | #89、#90、#92、#97、バイナリーは #99 | #93 の終了判定を確認する |
| npm | #89、#90、#92、#100 | #94 のサイズ条件を確認する |
| IDE | #89、#101 | #94、#95 の表示範囲を確認する |

#103 では選択した経路の候補を使い、#104 ではその演習の結果まで確認する。P1 が先行欄にある場合、延期の判断と代替策の記録でも先行条件を満たせる。

## 第三段階　入力から観測・差分・CIまでの一貫性

[親 Issue #61](https://github.com/AkitoTsukahara/cookie-inspector/issues/61) で進捗を管理する。[実装レビューの再確認](../research/10-phase-three-review.md) に対応済みの指摘と判断を残した。

### 進め方

1. まず #62、#64、#65、#66 で入力と判定の境界を固定する。#63 は #62 の識別規則を引き継ぐ。#80 の依存監査は並行して進められる。
2. 観測入力 #67 と判定の共通項目 #68 を設計し、ルール台帳 #69、出力契約 #71 を経て公開 API #72 の範囲を決める。既存の利用者が移行できることを確認する。
3. #73、#74 で比較の根拠を整えてから #76 で CI の失敗条件を選べるようにする。#75 では複数応答の検査を CLI と Wasm に届ける。
4. #81 で外部利用例を一巡し、配布先別に判断する。P1 は完了が必要な16件。P2 の4件は実装または持ち越す理由と再開条件を記録する。公開には別途判断が必要。

### 完了の判定

- 合成入力で許可・違反・判定不能の対照例を揃える。未検査や未観測を合格・解消と扱わない。
- コアは I/O と時計を持たない。値・ハッシュ・認証情報・生ヘッダーの非出力を異常系でも確認する。
- Rust の公開例、CLI、Wasm、IDE の対応経路で結果を照合する。破壊的変更は版と移行方法を明記する。

### A　入力と判定の正しさ

| Issue | 優先度 | 作業 | 先行 | FB |
|---|---|---|---|---|
| [#62](https://github.com/AkitoTsukahara/cookie-inspector/issues/62) | P1 | Cookie名とPathの検証を分け、コロンを含む名前を安全に診断する | なし | B1・C2 |
| [#63](https://github.com/AkitoTsukahara/cookie-inspector/issues/63) | P1 | 不正な行を分離し、正常な行の診断と元の行番号を保つ | #62 | B1・C7・D4 |
| [#64](https://github.com/AkitoTsukahara/cookie-inspector/issues/64) | P1 | セッションCookieと寿命不明を区別し、max_lifetimeの意味を定める | なし | B2 |
| [#65](https://github.com/AkitoTsukahara/cookie-inspector/issues/65) | P1 | Expiresだけの削除判定で基準時刻の出所と不足を明示する | なし | B3・A1 |
| [#66](https://github.com/AkitoTsukahara/cookie-inspector/issues/66) | P1 | 静的入力の属性と発行・保存・送信の観測を表示上も区別する | なし | B4 |

### B　Rust API と診断の共通化

| Issue | 優先度 | 作業 | 先行 | FB |
|---|---|---|---|---|
| [#67](https://github.com/AkitoTsukahara/cookie-inspector/issues/67) | P1 | 観測アダプターから属性を失わず診断できるRust APIを設計する | #62、#64、#65、#66 | B5・C6 |
| [#68](https://github.com/AkitoTsukahara/cookie-inspector/issues/68) | P1 | 一般診断、ポリシー、時系列、比較の判定と重大度を整理する | #66 | B6・C3・D1 |
| [#69](https://github.com/AkitoTsukahara/cookie-inspector/issues/69) | P1 | ルール台帳に根拠・適用条件・削除時の扱いを集約する | #68 | C1・A1・D2・D3 |
| [#70](https://github.com/AkitoTsukahara/cookie-inspector/issues/70) | P2 | 抑制と例外の競合、未知のルール、適用されない設定を可視化する | #69 | C1・C6・D9 |
| [#71](https://github.com/AkitoTsukahara/cookie-inspector/issues/71) | P1 | 表示用コードを明示し、診断と比較の出力処理を整理する | #68、#69 | C8・C12 |
| [#72](https://github.com/AkitoTsukahara/cookie-inspector/issues/72) | P1 | Rust公開面を絞り、重複型と既存利用者の移行方針を決める | #67、#68、#71 | B7・C2・C6 |

### C　差分・ライフサイクル・CI

| Issue | 優先度 | 作業 | 先行 | FB |
|---|---|---|---|---|
| [#73](https://github.com/AkitoTsukahara/cookie-inspector/issues/73) | P1 | Prefix・Domain・寿命・サイズの修正を差分で確認できるようにする | #69 | C3 |
| [#74](https://github.com/AkitoTsukahara/cookie-inspector/issues/74) | P1 | 属性脱落・永続化・スコープ拡大の退行を誤結合せず示す | #64、#67、#68 | C11・A2 |
| [#75](https://github.com/AkitoTsukahara/cookie-inspector/issues/75) | P1 | ライフサイクルの入力形式を定め、CLIとWasmから検証できるようにする | #67、#68、#71 | B6・D6 |
| [#76](https://github.com/AkitoTsukahara/cookie-inspector/issues/76) | P1 | 差分の退行とポリシー違反でCIを失敗させる明示オプションを追加する | #73、#74 | B8・D9 |
| [#77](https://github.com/AkitoTsukahara/cookie-inspector/issues/77) | P2 | 空のDomainとローカルHTTPの扱いを仕様とブラウザ観測で照合する | #62、#66 | C4・C5 |

### D　運用と公開前の検証

| Issue | 優先度 | 作業 | 先行 | FB |
|---|---|---|---|---|
| [#78](https://github.com/AkitoTsukahara/cookie-inspector/issues/78) | P2 | CLIの入力・設定エラーの場所と復旧方法を案内する | #63 | C7・D5 |
| [#79](https://github.com/AkitoTsukahara/cookie-inspector/issues/79) | P2 | IDEの読み取り中にヘルパーを待たず、古い検査結果を破棄する | #71 | C10 |
| [#80](https://github.com/AkitoTsukahara/cookie-inspector/issues/80) | P1 | 依存監査、Rust対応版、PSLの帰属と更新手順を継続検証する | なし | C9・D8 |
| [#81](https://github.com/AkitoTsukahara/cookie-inspector/issues/81) | P1 | 外部利用例で第三段階の変更を通し検証し、公開可否を再判定する | #63、#72、#75、#76、#80 | B5〜B8・C9 |

## 第二段階　診断の信頼性と公開前の導入体験

2026-12-31 JST に子 Issue 25件を完了し、親 Issue をクローズした。配布先別の保留事項は[検証記録](../research/09-ide-distribution.md)に記載した。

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

### 第三段階の Rust API と診断（#67〜#72）

[互換性と移行方針](RUST_API.md) と [判定・終了条件](../DIAGNOSTICS.md) を参照。Issue の完了状態は #61 の子 Issue で管理する。

### 第三段階の差分・ライフサイクル・CI（#73〜#76）

[差分の判定](../DIAGNOSTICS.md#差分の判定)、[フロー形式 v1](../LIFECYCLE.md)、[終了条件](../../crates/cli/README.md#ci-gates) を参照。通常の比較と、利用者が移行を確認した Rust の compare_mapped を分離する。保存形式 v1 と IDE プロトコルは変更しない。

### 第三段階の検証と配布判断（#77〜#81）

P2 は #70、#77、#78、#79 の4件とも実装し、次段階への持ち越しはない。[ブラウザと IDE の結果](../research/11-release-checks.md) と [配布先別の保留条件](RELEASE.md#第三段階の配布判断) を参照。#61 の完了範囲は候補の検証まで。公開可否はリポジトリ所有者が経路ごとに判断する。

### 第四段階の診断・観測（#93〜#96）

[検証記録](../research/13-diagnostic-delivery.md) に終了条件、レポートの規模、実 IDE、ブラウザの再検査方法を記載した。
