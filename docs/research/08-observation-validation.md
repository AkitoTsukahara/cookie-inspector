# 観測結果の対応付けと出力の検証

2026-12-30、macOS x86_64。対象は #39〜#45。入力はすべて合成データ。

## 応答とブラウザの観測

`cargo run --locked -p cookie-inspector-observe --example lifecycle` でログイン、更新、ログアウトを再生する。通常は Secure の脱落と削除指示を記録する。途中欠測は incomplete_flow、順序逆転は sequence_unknown、別 Path への削除指示は possible_deletion_scope_mismatch になる。別名の応答の順序欠落は無視し、同名は誤判定を避けるため保留する。発行側からは保存領域の消去もサーバー側の失効も確認できない。

[Chromium Network](https://chromedevtools.github.io/devtools-protocol/tot/Network/) の ExtraInfo を使う場合、収集側で要求とリダイレクトの段階を確定し、イベント内の順にキー候補を渡す。ID だけで段階を推定しない。名前、Domain、host-only、Path、partition の確認が揃わない項目は未対応として別に残す。分割の有無が不明なら None を渡す。空の拒否一覧から保存成功は推定しない。相関処理は合成 CDP イベントで検証した。

## HTTPS ループバックの比較

[リリース手順](../development/RELEASE.md) の Playwright Core 1.66.1 と OpenSSL で `node scripts/browser-matrix.cjs` を実行。使い捨て証明書を専用コンテキスト内だけで許可し、127.0.0.1 で同じ応答を返した。通常例は Secure、HttpOnly、SameSite=Lax、Path=/。保存領域と次の要求を別々に調べ、Max-Age=0 の後に再確認した。

| エンジン | 保存 | 送信 | 削除 | 削除後送信 | __Host- の Path 不正 | Secure なし SameSite=None | Secure なし Partitioned |
|---|---|---|---|---|---|---|---|
| Chromium 161.0.8219.4 | 有 | 有 | 成功 | 無 | InvalidPrefix | SameSiteNoneInsecure | UNKNOWN |
| Firefox 162.0.1 | 有 | 有 | 成功 | 無 | UNKNOWN | UNKNOWN | 保存 |
| WebKit 27.2 | 有 | 有 | 成功 | 無 | UNKNOWN | 保存 | 保存 |
| 製品版 Safari | 未実施 | 未実施 | 未実施 | 未実施 | 未実施 | 未実施 | 未実施 |

右3列の UNKNOWN は保存を確認できず、個別の拒否理由も得られなかったケース。Firefox と WebKit では CDP の理由は取得していない。保存だけで分割の有効性は判断できない。Chromium のみ、first.test 配下の embed.test で Secure、SameSite=None、Partitioned を指定し、同じトップレベルサイトで送信され、second.test 配下では送信されないことを確認した。

Browser observations は毎週水曜 00時17分 UTC と手動で実行できる。出力は版、成否と理由コードに限定し、ヘッダー、イベント、トレースを保存しない。

## 境界と取り込み

- `scripts/test-wasm.sh` で CLI と Wasm の JSON を照合。URL 付き static と issued、基準時刻未指定、Unix 秒 0、10、86400 で Expires と抑制期限を検証する。1 MiB、16 KiB、256 件の上限を UTF-8 の複数バイト文字も含めて確認する。
- IDE は抽出したフィールドと JSON リクエスト全体に上限を適用する。262,144 UTF-16 コード単位を超える元ファイルは従来どおり対象外。IDEA の他の検査はソースの一部を XML に含めることがあるため、出力ディレクトリ全体を共有しない。
- Validation の sarif ジョブで SchemaStore の [SARIF 2.1.0](https://json.schemastore.org/sarif-2.1.0.json) をハッシュ照合し、jsonschema と [Microsoft sarif-tools](https://github.com/microsoft/sarif-tools) で検証する。ファイルと標準入力で各10件を取り込んだ。空行を挟む同一ルールは1行目と3行目に分かれ、抑制と UNKNOWN が残る。標準入力、取得応答、保存済みデータには位置を付けない。ファイル名は残るため共有前に確認する。GitHub Code Scanning へのアップロードとリポジトリ内のパス解決は未検証。
