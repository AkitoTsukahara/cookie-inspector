# 診断結果の読み方

[ルール一覧](RULES.md)で ID、既定の重大度、削除時の扱い、根拠を確認できます。
例えば HTTPS で `sid=demo; HttpOnly; SameSite=Lax` を発行すると `secure-missing` は違反、Secure を加えると合格、スキームが不明なら UNKNOWN です。

| 意味 | 表示・集計 | inspect で終了コード 1 になる条件 |
| --- | --- | --- |
| 注記 | `note`。SameSite=None の確認、更新や削除の事実など。違反数には含めません | なし |
| 対象外 | `not_applicable`。削除時に不要な検査など。合格に含めません | なし |
| 違反 | `violation`。未抑制の違反をフィールドと集計単位の組ごとに1件と数えます | 未抑制の一般診断が `--fail-on` の指定以上 |
| 合格 | `ok`。明示的に確認した項目だけを Inventory に記録します | なし |
| 判定不能 | `unknown`。理由と必要な証拠を確認してください | `--fail-on-unknown` で未抑制の一般診断がある場合、または一部の入力を処理できなかった場合 |

JSON の `findings[].outcome` で注記を識別できます。互換用の `verdict` は注記にも `not_applicable` を返します。
`unknown_count` は抑制や出所を問わず判定不能の行数を示します。違反の重大度とは独立です。
`secure-missing` と `policy-secure` が同じ行に出ても `violation_count` は1です。
一般診断とポリシーの出所とルール別の内訳は残ります。ポリシーは報告専用です。
全行が不正な場合や設定エラーは終了コード 2 です。

## 重大度と例外を設定する

```toml
version = 1

[[rule]]
id = "secure-missing"
severity = "high"

[[rule]]
id = "samesite-absent"
enabled = false

[[suppress]]
rule = "secure-missing"
cookie = "legacy_*"
reason = "migration"
expires = "2028-01-01"
```

1. 無効にした ID は診断結果と Inventory の検査対象から外れます。入力自体の不備や観測件数は残ります。
2. Rust の `PolicyException` は宣言に属する要件違反だけに適用します。有効なら `PolicyResult.suppressed` へ移ります。`Assessment::checks` には違反として残ります。期限切れなら違反を表示し、時刻不明なら期限の UNKNOWN も表示します。
3. 用途に応じた重大度の調整後に `severity` を適用します。`info`、`low`、`medium`、`high`、`critical` から選びます。
4. TOML の `suppress` は残る指摘を名前と ID で照合します。有効なら終了判定から外し、JSON、テキスト、SARIF と Inventory に記録を残します。IDE の指摘は非表示になります。

`cookie` は完全一致または1個の `*` を使ったパターンです。名前のない指摘には一致しません。期限は指定日 UTC 0時までで、その時刻を含みません。
JSON の `suppressions` は設定順で、`status` は `active`、`expired`、`time_unknown` のいずれかです。期限なしは常に有効です。後二者は抑制しません。`matches: 0` は該当する指摘がないことを意味します。理由やパターンは出力しません。
未知の ID、同じ ID の設定重複、無効化と重大度指定または抑制の併用、同じ ID に対する重複パターンは検証エラーです。既存設定は `cookie-inspector validate policy.toml` で確認できます。
