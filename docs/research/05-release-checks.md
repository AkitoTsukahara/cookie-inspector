# 0.1.0 開発版の検証記録

2026-12-30、macOS 15.8.5 x86_64、Intel Core i7-9750H、Rust 1.101.0、Node.js 24.2.0、Gradle 9.0.0、JDK 21。実行手順は [配布手順](../development/RELEASE.md) を参照。公開版の認定や別環境での性能保証は行っていない。

## 共通テスト

- [共通データ](../../fixtures/contract.json) は属性、Prefix、Partitioned、セッション用途、削除指示と Secure 脱落の期待値を含む。Rust はワークスペースのテスト 54 件、IDEA は IDE fixture 7 件が成功した。合成した Cookie 値は診断レポートにも IDE の応答にも残らなかった。
- Rust、CLI、Node.js の Wasm で診断を照合した。CLI と Wasm は JSON 全体と保存メタデータからの差分が一致。IDE は静的に評価できるルール ID と、既存の差分の表示を照合した。IDE 自体はブラウザの収集や差分計算をしない。
- IDEA 2026.1 の実機検査、外部の標準検査による出力の注意点は [IDE 検証](04-intellij-bridge.md) を参照。壊れた入力、タイムアウト、起動後のキャンセルを検証した。ダイアログの目視確認、Marketplace からのインストール、Windows と Apple Silicon は未検証。
- `cargo-fuzz` 0.13.2、Rust nightly 1.103.0、seed 261、合成 3 入力から 30,000 回、クラッシュなし。UTF-8 変換、パーサーの決定性、名前とキーの整合、診断を検証した。長時間の探索や網羅性は保証しない。

## Chromium での比較

Playwright Core 1.66.1、Chromium Headless Shell 153.0.8010.12、空のコンテキスト、HTTP ループバック。`scripts/browser-check.cjs` で同じ発行行を CLI に渡し、CDP イベントとストアを確認した。ブラウザ側の拒否理由は応答単位で数え、値を記録せず、名前だけで複数の観測を結合しない。

| 入力条件 | 診断と実測 |
|---|---|
| HttpOnly、SameSite=Lax、Path=/ | normal をストアと後続の送信対象で確認。Max-Age=0 の後、ストアから消えた |
| __Host- で Path=/other | prefix-host-violation。保存を確認できなかった |
| SameSite=None、Secure なし | samesite-none-insecure。保存を確認できなかった |
| Partitioned、Secure なし | partitioned-insecure。保存を確認できなかった。独立した拒否理由は未確認 |

応答の明示的な理由は InvalidPrefix と SameSiteNoneInsecure の 2 件。残りの理由は UNKNOWN。Firefox、Safari、クロスサイト送信、外部 HTTPS サイト、サーバー側のセッション失効はこの実験の対象外。

## 提案と制約の比較

[競合調査](01-competitor-comparison.md) の文書・ソース確認と今回の自製ツールの出力を比較した。競合の実行時間や検出率は測定していない。

| 項目 | cookie-sentinel 1.1.1 / ZAP | Cookie Inspector |
|---|---|---|
| Secure・HttpOnly | 名前でセッション候補を推定 / 属性単位の警告 | 用途宣言に応じて HttpOnly の要否を判定。宣言がない場合は UNKNOWN |
| SameSite | 属性の欠落・不正などを検出 | None と Secure 欠落の組み合わせに Secure を提案。クロスサイト利用の意図を確認する |
| 削除 | 失効行を対象外とする | 発行指示のキーを比較。セッションの無効化を保証しない |
| 収集 | クロールやブラウザ連携 / プロキシ検査 | 明示した 1 応答の取得、保存済みメタデータ、静的入力。汎用クロールは行わない |

## 起動時間

`scripts/bench-bridge.cjs` で release ヘルパーを毎回新規起動し、標準入力から応答受信までを測定。各条件で 3 回予熱、30 回測定。1 行の中央値 8.49 ms、p95 12.04 ms。100 行の中央値 7.96 ms、p95 15.66 ms。入力は共通 5 行の繰り返し。IDE の描画や索引作成を含まず、起動時間のばらつきがある。行数による性能差をこの測定だけから推定しない。
