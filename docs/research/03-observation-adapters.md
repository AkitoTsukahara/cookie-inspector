# 発行とブラウザ観測の境界

## サーバー

| 候補 | 取得位置 | 判断 |
|---|---|---|
| Rust の http::Response | Axum の外側のミドルウェアで next.run の後 | 採用。複数の Set-Cookie を個別に借用でき、本文と要求の認証情報は参照しない |
| アプリ内の Cookie 作成関数 | ヘッダーを構築する前 | 後続の上書きや削除を確認できない |
| Laravel のレスポンスミドルウェア | PHP 側で最終応答を取得 | 今回は言語境界での生ヘッダー転送を避け、Rust 内で完結させる |

`cargo test -p cookie-inspector-observe` はループバックの一時ポートで Axum を起動し、合成した 2 行を発行する。元の応答を維持し、観測結果は issued に限定する。プロキシ通過後の変更、JavaScript による書き込みやブラウザの保存は対象外。

## ブラウザ

[CDP Network 定義](https://github.com/ChromeDevTools/devtools-protocol/blob/master/pdl/domains/Network.pdl) の responseReceivedExtraInfo.blockedCookies と requestWillBeSentExtraInfo.associatedCookies を対象にする。Playwright のストア一覧は保存状態の照合に使えるが、今回必要なリクエスト単位の除外理由は CDP イベントで扱う。いずれも値を取得できる権限があるため、個人プロファイルを接続せず、テスト専用のコンテキストとローカルページに限る。トレースや HAR を記録しない。

試作は選別済みイベントの変換まで。合成イベントで保存拒否・送信対象・送信除外・理由欠落を検証する。cookieLine や値は出力せず、一意性キーも推測しない。拒否記録の欠落から保存成功を推定しない。ブラウザ実機の版ごとの検証とイベント収集は未実施。
