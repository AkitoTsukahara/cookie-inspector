# Apple Silicon 向け単体 CLI の配布手順

[#125](https://github.com/AkitoTsukahara/cookie-inspector/issues/125) で管理。test.1 は検証用で、M4 の通常セッションで起動に失敗した。実行ポリシーの評価は拒否。終了コード 137 の直接原因は未確定。配布済みキットの差し替えや保護設定の変更は行わない。利用者には [ソースからの導入](../../QUICKSTART.ja.md) を案内する。IDE プラグインの署名鍵は使わない。

## 資格情報の不要な演習

macOS で Rust stable、CMake、Command Line Tools を用意し、リポジトリのルートで実行する。

```sh
rustup +stable target add aarch64-apple-darwin
rustup +stable component add rust-docs
python3 scripts/prepare-macos-cli.py
```

毎回新規の target/cli-arm64-* に CLI、依存一覧・ライセンス・案内を含む ZIP と SHA-256 を生成する。LOCAL-ONLY は配布しない。Intel Mac からのクロスビルドでは M4 上の起動確認はできない。

## 所有者の承認後に署名

[Developer ID Application](https://developer.apple.com/help/account/certificates/create-developer-id-certificates) と対応する秘密鍵を所有者のキーチェーンに用意する。本人が承認したチームと証明書名を APPLE_TEAM_ID と APPLE_CLI_IDENTITY に指定し、クリーンな対象コミットで実行する。証明書名は末尾に括弧付きのチーム ID を含む。秘密鍵・パスワード・認証コードは引数、環境変数、Issue、CI に渡さない。

```sh
python3 scripts/prepare-macos-cli.py --sign
```

対象 CPU、署名者のチームと証明書種別、Hardened Runtime、タイムスタンプ、ZIP の内容と実行ビットを確認する。アーカイブ生成だけでは公証は完了しない。

## 公証と配布判断

[Apple の手順](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow) に沿って本人が notarytool の認証をキーチェーンに保存する。PROFILE は保存名、ZIP は上で作った署名済み ZIP のパス。提出先とハッシュを所有者が確認してから Apple へ送る。

```sh
shasum -a 256 "$ZIP"
xcrun notarytool submit "$ZIP" --keychain-profile "$PROFILE" --wait
```

Accepted を確認し、提出 ID とハッシュを対応付ける。タイムアウト時は同 ID の info で確認し、エラー時は log で調査する。ZIP にはチケットを直接ステープルできない。配布時に再圧縮せず、オンラインでの初回確認を行う。公開は別途承認を受ける。

別端末の通常のブラウザーで取得した ZIP と SHA-256 を記録と照合し、新しいフォルダーに展開する。CLI は展開後の実行ファイルの絶対パス。以下の検査や初回起動で警告、拒否があれば中止する。

```sh
python3 scripts/check-macos-cli.py "$CLI" --team "$APPLE_TEAM_ID"
"$CLI" --version
```

M4 上で日英クイックスタートの合成例を実行する。Secure 追加前後の同一ルールの変化、入力値の非保持、保存 JSON と IDE の一致を確認する。旧版があれば別ディレクトリで切り替えと復旧を確認する。公開する記録は版・CPU・配布物の SHA-256・検査結果に限る。
