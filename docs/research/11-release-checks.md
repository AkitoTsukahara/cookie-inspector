# 第三段階の候補検証

## Domain と HTTP

[前回の比較](07-scope-comparison.md) を更新した。[6265bis-22 §5.6.3](https://www.ietf.org/archive/id/draft-ietf-httpbis-rfc6265bis-22.html#section-5.6.3) と [§5.7 の手順7、10、13](https://www.ietf.org/archive/id/draft-ietf-httpbis-rfc6265bis-22.html#section-5.7) に合わせ、空でも属性リストに残す。最後が空なら host-only を予測する。Secure の受理に使う接続の安全性はブラウザの判断に依存する。

[検証手順](../development/RELEASE.md) の Playwright Core 1.66.1 と OpenSSL を使い、Intel Mac で `node scripts/local-browser.cjs` を実行した。各条件で空のコンテキストを使い、保存は cookies API、送信は次の /next へのリクエストで名前の有無を調べた。localhost と 127.0.0.1 はローカルサーバーを使用し、HTTPS は一時証明書の検証を省略。app.example.test は経路を差し替え、実際の DNS や TLS は検証していない。

各セルは保存／送信。○ は確認、× は不在、? は対照も見えず判定不能。C は Chromium 161.0.8219.4、F は Firefox 162.0.1、W は WebKit 27.2。

| 接続先 | Secure なし 全機種 | Secure あり C・F | Secure あり W |
|---|---|---|---|
| localhost HTTP | ○／○ | ○／○ | ×／× |
| 127.0.0.1 HTTP | ○／○ | ○／○ | ×／× |
| localhost HTTPS | ○／○ | ○／○ | ○／○ |
| 127.0.0.1 HTTPS | ○／○ | ○／○ | ○／○ |
| app.example.test HTTP | C・F ○／○、W ○／? | ×／× | ×／? |
| app.example.test HTTPS | C・F ○／○、W ○／? | ○／○ | ○／? |

Secure なしで空の Domain と、親ドメイン指定後に空を重ねた場合は、全行で対照と同じ結果で保存先はホスト名。親の後に app.example.test を重ねるとテストホストでは .app.example.test に保存され、ループバックでは保存も送信もなかった。連続したドットを含む不正なドメインは全条件で保存されなかった。テストホストの W の送信はこれらの全例で不明。サブドメインへの送信や IPv6 は実測していない。

HTTP 発行の指摘は維持し、Secure の受理予測だけを localhost 系とループバックで UNKNOWN にする。外部ホストの HTTP は拒否を予測する。旧キーの扱いは [移行手順](../development/RUST_API.md) と engine の scope テストを参照。

## IntelliJ IDEA

Intel Mac、IU-261.22158.277、JBR 25.0.2 で旧 main 0c9e011 と変更後のホスト用 ZIP を別の空の設定・キャッシュに展開。4ルートの合成プロジェクトに同一内容のテキストを48個追加し、CookieInspector を有効にした inspect を実行した。起動から終了までの実時間と、約10ミリ秒間隔でサンプリングした同時ヘルパー数を比較した。

| ビルド | 経過秒 | 観測最大 | XML 件数 |
|---|---:|---:|---:|
| 旧 | 24.38 | 2 | 54 |
| 変更後 | 14.33 | 2 | 54 |

各1回の測定で、入力遅延や高速化率の保証には使えない。CookieInspector.xml のファイルと強調要素をソートして照合し、ヘッダー名52、設定の version 1、空範囲1で一致。合成の秘密文字列は出現しなかった。編集、設定変更、削除、キャンセルと強調位置は Gradle のテストで確認した。全 OS の対話操作は未検証。

## PSL の差分

[帰属と更新日](../../THIRD_PARTY.md) と [生成元の差分](https://github.com/addr-rs/psl/compare/93bff08076e2d9a8b904a908d0246c670f09ddd6...b17ca4c3ee7cc7c4954f5638f1adbdaf59dcd824) を参照。private 区分に appmedo.com、previewship.net、poehali.ws、apps.redo.cloud、hosting.agentlab.page の5件が加わった。各配下からその親を指定すると新たに公開サフィックスに該当する。現在のロック版で5件と github.io、co.uk の指摘、example.org の非該当を check-psl.py で検証した。
