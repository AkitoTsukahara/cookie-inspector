# 構成とデータ契約

[製品仕様](SPEC.md) の 3〜9 章を Rust で扱うための境界を定める。[脅威モデル](THREAT_MODEL.md) の証拠レベルと UNKNOWN の規則を各利用経路で共有する。

## 責務

[CLI](../../crates/cli/) と [Wasm](../../crates/wasm/) は [共通の評価処理](../../crates/engine/) を呼ぶ。評価処理は [コア](../../crates/core/) と [レポート](../../crates/report/) に依存し、ファイルや通信を扱わない。[観測アダプター](../../crates/observe/) は独立して利用できる。

| 層 | 責務 |
|---|---|
| Rust コア | 行解析、診断、ポリシー評価、時系列の検証、インベントリの集計と比較 |
| レポート | JSON・テキストへの変換とレビュー用 TOML 下書き。I/O は呼び出し元で処理 |
| 観測アダプター | HTTP、サーバー、ブラウザごとに入力を限定し、観測条件と直接確認できた結果を付与 |
| CLI | 引数、ファイル、TOML、時刻の供給、アダプターの選択、出力と終了コード |
| Wasm / JS | コアの入出力を変換。ブラウザ API や通信を解析の前提にしない |
| IntelliJ Platform | Kotlin/JVM で設定を編集し、静的な記述の診断と収集済みレポートの表示を行う。Rust との接続方式は #13 で選定 |

## 入力から比較まで

1. 入力層は認証情報やリクエストの Cookie を除外する。#4 のパーサーは応答の Set-Cookie を 1 行だけ一時的に参照する。値は長さ・空判定・名前なし Prefix 判定の直後に破棄する。時刻と要求パスは必要時だけ明示的に受け取る。
2. `CookieMetadata` の属性は出現順に保持する。配列の `None` は未観測、空配列は属性なし、個々の属性の `None` は不正値を表す。`Label` は識別子の誤出力を防ぐ補助であり、任意の文字列から秘密を識別できない。呼び出し側が正規化した項目だけを渡す。表現できないスコープを切り詰めて照合しない。
3. `Observation` は発行元、コンテキスト、証拠、メタデータを結ぶ。`EvidenceKind` の Stored と Sent だけがブラウザ名・版・結果を持つ。拒否記録が見当たらないだけでは Accepted にしない。
4. `Policy` は Discovery と ReportOnly を扱う。`Finding` は一般診断とポリシー版を区別し、重大度、判定、根拠、観測と予測の区別を返す。`Verdict::Unknown` は必ず `ReasonCode` を伴い、`details()` から固定コードと不足情報を取得できる。
5. `LifecycleEvent` は同一フロー内で観測順に扱う。`CookieKey` の名前は観測名と一致させ、実効スコープと分割キーが判明した場合だけ作成する。欠損キー同士を結合しない。`Snapshot::comparison_blocker` は比較の前提だけを確認する。観測範囲には経路集合と証拠種別を含め、ポリシー内容が変われば版を変える。`Change::Unobserved` は解消を意味しない。

## 互換性とエラー

- Rust API は 0.x の開発版。破壊的な変更はマイナー版更新時に移行方法とともに記録する。配布の判断まで `publish = false` を維持する。
- 保存形式の `SCHEMA_VERSION` とポリシー版は独立。必須項目、意味、列挙値の非互換変更ではスキーマ版を上げる。未知の版は両方向とも `UnsupportedSchema`。JSON の変換は出力層で明示的に許可したフィールドに限定する。
- `CoreError` は処理を継続できない入力・設定・版のエラーに限り、位置や版だけを返す。CLI では終了コード 2 に対応する。情報不足は判定結果として返し、Report-only の違反と UNKNOWN は既定で終了コードに影響させない。


## インベントリと比較

- `Inventory::record` は観測単位で呼ぶ。キー、用途、観測箇所、アダプター、証拠種別、ブラウザ版でグループ化する。観測箇所は設定で与えたラベルに限る。URL や識別子を埋め込まない。
- 属性の組み合わせが複数あれば、入力順で最後のものを選ばない。単一の状態に絞れない変化は UNKNOWN とする。キー不明の観測は名前別の件数だけを保持する。
- `Inventory::compare` では比較時のポリシー版と観測範囲の一致を要求する。検出一覧にないルールは合格に変換しない。違反の解消には全件分の明示的な合格が必要。
- `cookie-inspector-report` は出力項目を列挙して変換する。JSON 用に serde_json を使う。Rust コアにシリアライズ依存を追加しない。CLI の再評価用 snapshot は、表示用の JSON と分離する。コアの任意機能 `serde` を有効にして型付きのメタデータだけを復元する。


## 共通回帰テスト

`fixtures/response.txt` と `fixtures/policy.toml` は合成データ。Rust API と CLI は `cargo test --workspace --locked`、CLI と Node.js の Wasm は `scripts/test-wasm.sh` で同じ JSON を比較する。CLI の HTTP 取得はループバックで転送停止と複数フィールドを検証する。テストの前提は [JS 利用手順](../../crates/wasm/README.md) を参照。

## 互換性を判断する単位

| 境界 | 契約と確認方法 |
|---|---|
| Rust | core の解析、診断、ポリシー、観測、比較、report の投影、observe の変換を公開候補とする。engine の Batch と IDE バイナリは内部実装。README の Git 依存例と候補版を別プロジェクトでコンパイルする |
| CLI / JS | 終了コード、inspect / inspectWithOptions / compare とレポート schema 1。findings の rule、severity、verdict、field_index は意味も固定。旧レポートで field_index がない場合は位置不明とする |
| 保存形式 | CLI snapshot は Batch の厳密な schema 1。core の Snapshot や Inventory と交換しない。73198cd で作った fixtures/snapshot-v1.json を読み、未知の版と必須項目欠落を拒否する |
| IDE 内部 | protocol の省略と 1 は旧文字列配列、2 は構造化した rows。2 の応答では同じ版を要求する。未知の版や fields の欠落は終了コード 2。エラーは閉じたコードと1始まりの行だけを返す |

レポートの任意項目追加は既存の読み手が無視できる場合に限り同じ版を使う。保存形式では未知項目も拒否するため追加も版を上げる。意味変更、型変更、削除では、旧版を読む変換処理と新旧フィクスチャを先に用意し、コピーに変換して差分を確認する。変換できない入力は再収集し、版番号だけを書き換えない。Rust の公開 enum の追加や構造体の変更も破壊的になり得るため、0.x では minor を上げ、安定後は major を上げる。ポリシー版、通信版、保存版、配布版を独立して判断する。

`scripts/check-contracts.py` で core の依存を任意の serde に限定し、ビルドスクリプトや標準入出力などの導入を検出する。ソース検査は静的な補助であり、別名やマクロ展開まで保証しない。
