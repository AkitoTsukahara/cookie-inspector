# Rust API の互換性と移行

| 所有者 | 利用する入口 | 境界 |
| --- | --- | --- |
| core | Label の検証付き生成、parse_set_cookie、Observation::assess、Policy、Inventory::record / compare、inspect_lifecycle | ルール ID と既定値は RULES が所有。時刻と suffix 判定は呼び出し側から渡す |
| observe | observe_response、observe_response_detailed、observe_cdp_scoped | ResponseField のフィールドは非公開。parse と観測を一組で保持する |
| report | project_finding、project_policy、project_flow、project_comparison、inventory_json、comparison_json | 表示コードと投影。元の型にキー、履歴、差分、例外の詳細を残す |
| engine | Batch::new / load / evaluate、validate、inspect_with_options、compare | TOML、PSL、入力位置、終了判定、レポートの組み立て |

既存の一括再公開を名前指定に変え、既存の構造体リテラルや網羅的 match は維持する。
追加の結果型と Outcome は non_exhaustive とし、読み取りとワイルドカード分岐を推奨する。
既存の公開モデルを外部入力から直接組み立てず、検証付きの入口を使う。
[移行例](../../examples/response.rs) は詳細版を使う。観測だけなら従来の observe_response を継続できる。
CDP は送信や拒否の証拠として扱い、欠けた発行属性の復元には使わない。

Snapshot はメモリ上の観測条件を comparison_blocker で照合する用途に限定する。
単一キーの Difference は互換目的で残し、新規利用は Inventory::compare の Comparison と Delta に移す。
CLI の保存 JSON は Batch 形式であり、旧版も Batch::load で検証し、engine::compare で再評価する。
例えば `let diff = compare(&Batch::load(before)?, &Batch::load(after)?, None)?;` を使う。
版不明や必須項目欠落は拒否する。保存版、IDE 通信版、ポリシー版を crate 版から独立させる。

公開後の互換追加は minor、修正は patch、破壊変更は 1.0 未満で minor、以後 major とする。
削除や非公開化は非推奨の告知と移行例を出し、少なくとも1 minor 版は併存させる。
今回は型を削除しない。誤記したルール ID は検証エラーになるため validate を先に実行する。
保存項目の非互換変更、通信コードの意味変更は個別に版を上げ、旧版読み取りのテストを残す。

## 変更時の確認

- `python3 scripts/check-rules.py --update` で利用者資料と IDE の候補を更新する。CI は ID の一意性と発行箇所との対応を確認する。
- `cargo +stable doc --locked --no-deps --workspace --lib` の後に `python3 scripts/check-api.py` で公開宣言と固有メソッドを比較する。差分を確認し、意図した変更に限り `--update` で rust-api.txt を更新する。型の削除や改名時には古い rustdoc 出力を残さない。トレイト実装や挙動の互換性は別途テストする。
- workspace テスト後に `scripts/test-rust-api.sh` で README の固定 Git 版、同じ例の候補版、詳細観測例を別プロジェクトで実行する。旧保存形式と IDE プロトコルは engine の compat テストで検証する。

### 空の Domain の移行

公開 enum に `Attribute::EmptyDomain` を追加した。網羅的な match には分岐が必要で、既存の固定リビジョンから更新する際のソース互換性に影響する。空は最後なら host-only、`Domain(None)` は不正または旧形式で識別不能。両者とも重複数に含む。旧 Batch の null から空を推測しない。読み手を先に更新し、必要なベースラインだけ元の合成入力から再作成する。Batch v2 を v1 に書き換えない。表示 JSON の schema は 1 のまま。診断 ID の追加により CI の結果は変わり得る。公開済みの 0.x を置き換える場合は次の minor で扱う。
