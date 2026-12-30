# URL、Domain、差分とパーサーの検証記録

2026-12-30、macOS x86_64。対象は [#35](https://github.com/AkitoTsukahara/cookie-inspector/issues/35)〜[#38](https://github.com/AkitoTsukahara/cookie-inspector/issues/38)。合成データのみを使用した。

## URL と取得処理

CLI の入力・取得と Wasm では [URL Standard](https://url.spec.whatwg.org/) に沿って url クレートで HTTP(S) URL を解析する。同じ解析結果から origin、送信先と既定 Path 用のパスを取得する。認証情報、クエリ、フラグメント、バックスラッシュ、空白、制御文字は正規化前に拒否する。設定の origin は末尾の / だけを許す。/a/.. など、正規化後にルートになるパスも設定では拒否する。

- /a/../b は /b になり、既定 Path は /。%2e%2e も解決し、%2F は区切りにしない。ループバックで実際の送信パスが /account/login、既定 Path が /account となることを確認した。
- 国際化ホスト名は ASCII に変換し、IPv6 は角括弧付きで正規化する。省略ポートは HTTP 80、HTTPS 443。IPv6 と国際化ホスト名はオフラインのテスト対象で、実ホストへの接続は行っていない。
- Rust の低レベル API は渡されたリクエストパスをそのまま用いる。既に観測したパスの書き換えは行わない。Cookie の明示 Path も URL として解決しない。Label にできないパスではキーが未確定になる。
- エンジンの parse_url の第2戻り値は正規化で新しい文字列が必要になるため &str から String に変更した。PolicyResult の構造体リテラルでは passed の初期化が必要。既存 snapshot のキーは再正規化しない。変更前の URL 表記の影響を受ける比較では両方を再生成する。

## サフィックス情報と手入れ

コアの evaluate_issued は呼び出し元から判定関数を受け取る。判定できない場合は None を返す。従来の diagnose_issued はリストを持たない。Domain がホストに一致する DNS 名か親ドメインであれば、リストなしの場合は psl_unavailable。IP には接尾辞一致を適用しない。公開サフィックスと発行ホストが同一の場合は拒否を断定しない。キーは発行候補であり、保存後のキーを保証しない。[rfc6265bis-22 §5.7](https://www.ietf.org/archive/id/draft-ietf-httpbis-rfc6265bis-22.html#section-5.7) を参照。

エンジンは [psl 2.1.284](https://crates.io/crates/psl/2.1.284) の組み込みデータを使う。プライベート区分も含む。実行時にダウンロードしない。ブラウザ内の版や設定によって結果が変わる。

- リストの出典は [Public Suffix List](https://publicsuffix.org/list/)。[上流データの通知](https://github.com/publicsuffix/list/blob/master/public_suffix_list.dat) と [MPL 2.0](https://www.mozilla.org/en-US/MPL/2.0/) を参照。配布時には出典、ライセンス、対応するソースの入手先と変更の有無を配布物ごとに確認し同梱する。クレートのコードとリストの条件は分けて扱う。
- Cargo.lock に追加した29パッケージの license を cargo metadata で確認。psl、psl-types、url 等は MIT または Apache-2.0、synstructure は MIT、ICU 関連は Unicode-3.0。公開前に依存先のライセンス本文と著作権表示も確認する。
- Dependabot の Cargo 更新時または手動の cargo update -p psl で版・データ差分・帰属を確認し、Rust、Wasm、実ブラウザの検証を再実行する。結果が変われば対象ドメインと適用した版を記録する。

## Chromium 153.0.8010.12 の実測

[配布手順](../development/RELEASE.md) で CLI と Chromium を準備し、node scripts/scope-browser.cjs を実行する。新しいコンテキストでホストをループバックに固定し、HTTP 応答ごとに異なる合成名を発行した。

| 発行元と Domain | 診断 | ストア実測 |
|---|---|---|
| app.example.org → example.org | domain-broad | .example.org に保存 |
| 同上 → org | domain-public-suffix の違反予測 | 未保存 |
| 同上 → example.org. | domain-invalid、照合不能 | 未保存 |
| 同上 → 空 | domain-invalid、照合不能 | app.example.org に保存 |
| 同上 → org の後に example.org | domain-duplicate、domain-broad | .example.org に保存 |
| 127.0.0.1 → 127.0.0.1 | Domain の警告なし | 保存 |
| 127.0.0.1 → 0.0.1 | domain-mismatch | 未保存 |

未保存はストアに見当たらなかったことだけを示す。拒否理由や他ブラウザでの挙動は推定しない。空や不正な Domain はエンジンが意図を補わず、キーを未確定とする。

## 差分の解消条件

同じ比較対象の全観測に明示的な成功が必要。違反の消失だけでは解消にしない。コアが成功を記録する一般ルールは secure-missing（HTTPS）、httponly-missing、samesite-absent、samesite-invalid、samesite-none-insecure（有効な None）、partitioned-insecure（Partitioned 指定時）。個別のポリシー要件も満たしたものだけ記録する。抑制・非該当・未評価は成功に変換しない。Partitioned でもキーが未確定なら比較できない。

CLI と Wasm の比較で SameSite=None に Secure を追加したときの解消、逆方向の新規違反、属性欠落時の判定不能、対象が消えたときの未観測を検証する。

## 境界ケース

[共通15件](../../fixtures/boundaries.json) を Rust、CLI、Wasm とファズの初期入力で共有する。既定パスは /account、診断は基準時刻なし。キー・削除・UNKNOWN の期待値を個別に保持する。ファズは時刻を0に固定し、再解析の一致と保存データの整合性も検査する。

| 条件 | 期待 |
|---|---|
| 名前と値の合計 4095 / 4096 / 4097 オクテット | 4097 のみ上限超過。マルチバイトを含む |
| Path 値 1023 / 1024 / 1025 オクテット | 1025 のみ無視して先行 Path を維持 |
| 不正な後続 Path / SameSite / Domain | 既定パス / 不正属性 / キー不明 |
| 正の Max-Age と過去の Expires、ゼロと未来の Expires | それぞれ維持・削除。後続の不正な Max-Age は無視 |
| 69 / 70、2000年と1900年の2月29日 | 2069 / 1970。2000年のみ閏日を受理。有効な Expires 単独なら時刻不明 |
