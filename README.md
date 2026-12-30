# cookie-inspector

Set-Cookie の属性を診断し、用途別の要件や前回の観測結果と照合する開発者向けツールです。現在は**仕様策定段階**です。ライブラリと CLI はまだ利用できません。

## 最初のリリースで目指すこと

Rust コアと CLI で、手元の Set-Cookie 行または明示的に取得した HTTP 応答を解析します。用途別ポリシーは Report-only で評価し、属性の弱体化や未観測の Cookie をテキストと JSON で報告します。Cookie 値は解析直後に破棄します。

たとえば HTTPS 応答で Secure の欠落を確認できても、用途が未宣言なら HttpOnly の必要性は `unknown` です。ブラウザでの保存・送信も、対応する観測がなければ判断しません。

## 設計資料

| 内容 | 文書 |
|---|---|
| 診断ルール、設定例、MVP の範囲と採用理由 | [製品仕様](SPEC.md) |
| 脅威、観測で言えること、UNKNOWN の扱い | [脅威モデル](THREAT_MODEL.md) |
| [#3](https://github.com/AkitoTsukahara/cookie-inspector/issues/3) の調査結果 | [競合ツールの比較](docs/research/01-competitor-comparison.md) |
| [#2](https://github.com/AkitoTsukahara/cookie-inspector/issues/2) の調査結果 | [Cookie 仕様とブラウザ差](docs/research/02-cookie-spec-and-browser-behavior.md) |

[ロードマップ #1](https://github.com/AkitoTsukahara/cookie-inspector/issues/1) の次の段階は [#5 Rust ワークスペースとコアモデルの整備](https://github.com/AkitoTsukahara/cookie-inspector/issues/5) です。
