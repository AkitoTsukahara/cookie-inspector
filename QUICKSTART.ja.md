# CLI で診断して修正を確認する

[English](QUICKSTART.md) · [日本語のライブラリガイド](README.ja.md)

## インストールから修正の確認まで

Rust stable（1.100 以上）、C コンパイラ、CMake を用意し、リポジトリのルートから次の例を実行します。POSIX シェルを使い、合成した応答だけを扱います。

Apple Silicon では、下記のコマンドでソースから CLI をインストールしてください。検証キットの単体 CLI は macOS に起動を拒否されることがあります。保護設定は変更しないでください。IntelliJ IDEA プラグインには専用ヘルパーが同梱されており、単体 CLI の導入は不要です。

```sh
cargo install --locked --path crates/cli
mkdir cookie-demo && cd cookie-demo
printf '%s\n' 'sid=demo; HttpOnly; SameSite=None; Path=/' > before.txt
cookie-inspector inspect before.txt --url https://example.org/login --evidence static
cookie-inspector inspect before.txt --url https://example.org/login --evidence static --format snapshot > before.json

printf '%s\n' 'sid=demo; Secure; HttpOnly; SameSite=None; Path=/' > after.txt
cookie-inspector inspect after.txt --url https://example.org/login --evidence static --fail-on high
cookie-inspector inspect after.txt --url https://example.org/login --evidence static --format snapshot > after.json
cookie-inspector diff before.json after.json
```

最初の検査では `samesite-none-insecure` が出ます。サイト間の送信が必要な例なので、HTTPS を使い Secure を指定します。修正後の検査は終了コード 0 になり、差分では該当ルールの解消を確認できます。サイト間送信の注記や文脈不足による UNKNOWN は残ることがあります。静的な例からブラウザの保存結果は確認できません。スナップショットに含まれる名前やパスの共有には注意してください。

## 付属サンプルで試す

Rust stable を用意し、リポジトリのルートで実行します。次の例は付属のサンプルを使い、対象サイトには接続しません。

```sh
cargo run --locked -p cookie-inspector-cli -- inspect fixtures/response.txt --url https://app.example.org/login --policy fixtures/policy.toml
```

`sid` の `SameSite=None` と Secure の組み合わせなどを確認できます。`--url` は発行元を指定します。実際に HTTP 応答を取得する場合に限り、許可を得た宛先を `--fetch` に指定してください。


[CLI の詳細](crates/cli/README.md) · [更新と復旧](UPGRADING.md) · [セキュリティ報告手順](SECURITY.md)
