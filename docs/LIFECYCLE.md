# 発行からログアウトまでの検証

[合成サンプル](../fixtures/lifecycle.json)は、ログイン、再発行、保存拒否、送信除外、削除指示の順に観測した例です。リポジトリのルートで実行します。

```sh
cookie-inspector lifecycle fixtures/lifecycle.json
cookie-inspector lifecycle < fixtures/lifecycle.json
```

Rust は `cookie_inspector_engine::lifecycle(input)`、Wasm は `lifecycle(input)` に同じ JSON 文字列を渡します。出力も JSON 文字列です。ネットワーク接続やブラウザの操作は行いません。

## 入力形式 v1

1ファイルに1フローを収めます。値、ハッシュ、認証情報、リクエストや応答の生データを渡さないでください。フィールドの追加や型の不一致はエラーになります。1 MiB、256イベント、1イベントあたり256理由までです。

| 項目 | 指定方法 |
| --- | --- |
| schema_version | 整数の `1` |
| target | 名前 `name`、正規化済みの `domain`、真偽値 `host_only`、有効な `path`、`partition` を持つ完全キー。分割なしは `"Unpartitioned"`、分割ありは `{"Key":"site-a"}` のような観測元で一意の非機密ラベル |
| purpose | `session` または `auth-refresh`。省略時は用途不明 |
| coverage | ログインとログアウトの全応答を確認できた場合のみ `complete`。それ以外は `partial` |
| events | 観測順の配列。各要素は以下の4項目 |

- `sequence` は単調増加する非負整数。欠測、重複、逆順、段階の逆行は `sequence_unknown` になります。
- `stage` は `login`、`refresh`、`logout` のいずれかです。
- `key` は対象と完全一致するときだけ `"target"` を使えます。別キーは完全キー、キー不明は `{"unresolved":"sid"}` のように名前だけを指定します。
- `evidence` は下表のうち1種類を指定します。

| 証拠 | 内容 |
| --- | --- |
| issued | `operation` は `issue`、`delete`、`unknown`。任意の `attributes` を指定する場合は真偽値の `secure` と `http_only`、`same_site`（strict / lax / none / absent / invalid）が必須です。明示された Max-Age だけを `max_age_seconds` に渡します。非正なら delete、正なら issue と一致させます |
| stored | 非機密の `browser` と `version`、`outcome` に `"accepted"` または `{"blocked":["InvalidPrefix"]}` |
| sent | 同じく `browser` と `version`、`outcome` に `"included"` または `{"excluded":["SameSite"]}` |

理由は英数字、ハイフン、アンダースコアからなる1〜128文字のコードです。InvalidPrefix、SecureOnly、SameSite、UserPreferences 以外は Other にまとめます。

## 結果の解釈

`records[].index` は入力配列の0始まりの位置です。フロー全体の結果は null です。
`reissued` は再発行の観測で、値の変更は検査しません。`deletion_issued` はサーバーの削除指示です。
対象キーに対する保存・送信の観測は `browser_events`、キー未確定のブラウザ観測は `unresolved` に残ります。
発行履歴からブラウザの削除成功は推定しません。サーバー側の失効 `server_revocation` は常に unknown です。

## v1 入力の検証と移行

完全キーの名前と未確定名には同じ検証を適用します。例えば `s:id` は両方で使えます。カンマを含む名前は未確定名でも拒否します。未確定名だけでは対象キーと結合しません。対象と各イベントの完全キーには小文字の ASCII ホスト名（国際化名は Punycode）、通常の4区切り IPv4、または角括弧付きの正規化済み IPv6 を指定してください。空ラベル、末尾のドット、省略 IPv4 は拒否されます。古い入力が該当するときは観測元で確認し、別キーを推測で統合しないでください。

順序を比較するのは対象と同名の発行・保存・送信です。別名の観測はこの比較に影響しません。同名の複数ブラウザを1フローに含める場合は、収集側で前後関係を確認した通し番号を付けます。独立した時計やブラウザごとの番号だけでは順序を確定できません。順序が不明なら sequence を省略してください。発行履歴の推定を止めても、個々の保存拒否と送信除外の理由は残ります。

sequence は 0〜9007199254740991、max_age_seconds は −9007199254740991〜9007199254740991 の整数に限ります。範囲外の数を含む既存ファイルは丸めずにエラーにします。元データを保持し、JavaScript に渡す前に収集側で範囲を確認してください。
