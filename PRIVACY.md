# Privacy and data handling / プライバシーとデータの取り扱い

Cookie Inspector · Last updated / 更新日: 2027-01-02

[日本語](#日本語) · [Security reporting](SECURITY.md) · [Support](SUPPORT.md)

## Product data and network use

- **Core and Wasm:** Parse supplied Set-Cookie fields locally. Cookie values and their hashes are not retained in the parsed model or emitted in diagnostics. The browser binding does not read the browser cookie jar or capture traffic. The caller still owns the original input.
- **CLI and observation:** File/stdin inspection is offline. Explicit CLI `inspect --fetch` performs a GET to the selected HTTP(S) endpoint, without ambient credentials, cookie jar, proxy or automatic redirects; use authorized endpoints only. The response observation adapter processes caller-provided HTTP responses; experimental CDP input is supplied by a caller-controlled collector, not by an automatic browser connection. Raw CDP events can contain sensitive data and must be discarded by the collector.
- **IDE and output:** The IDE processes selected project content and invokes the bundled local helper through process pipes. It does not use a runtime network connection for analysis. Stored metadata, reports and snapshots can include cookie names, domains, paths, lengths, evidence and diagnostics; other IDE inspections or CI logs can expose more. Do not share real headers, values, browser profiles, or unreviewed exports.

The documented project tools do not submit analysis inputs to a project-operated collection service. This statement covers this project, not the behavior of the caller, hosting provider, IDE, registry, other plugins, CI platform or external service.

## Website, feedback and retention

The project's GitHub Pages site serves static guidance and a demo using fixed illustrative data. The site's own scripts do not send demo inputs or implement analytics tracking. Opening external links or downloading/installing/updating software can contact third-party services, whose data handling and access logging are governed by their own policies. See [GitHub's privacy statement](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement).

Local inputs, reports, configurations, caches and copies made by your environment remain under your control; this project has no central retention period for them. Delete or restrict access to those files and review caller/IDE/CI logging settings. GitHub Issues are public; submissions, account names and comments are processed and retained by GitHub, and copies may persist after removal. Contact the maintainers through [Issues](https://github.com/AkitoTsukahara/cookie-inspector/issues/new/choose) without disclosing sensitive information. Changes to this policy are recorded in the repository history.

## 日本語

### 製品が扱う情報と通信

- **コア・Wasm:** 渡されたSet-Cookieをローカルで解析します。Cookie値・値のハッシュは解析済みモデルに保持せず、診断に出力しません。ブラウザー向けバインディングはCookie jarの読み取りや通信の捕捉を行いません。元の入力は呼び出し元が管理してください。
- **CLI・観測:** ファイル・標準入力の検査はオフラインです。明示的にCLIの `inspect --fetch` を指定すると、選択したHTTP(S)の宛先にGETを送信します。既存の資格情報、Cookie jar、プロキシ、自動リダイレクトは使用しません。許可を得た宛先のみ検査してください。観測アダプターは呼び出し元が渡したHTTP応答を処理し、実験的CDP観測も収集側の入力を使用して自動的なブラウザー接続は行いません。生のCDPイベントは機密情報を含み得るため、収集側で破棄してください。
- **IDE・出力:** プロジェクトの対象箇所を処理し、プロセス間パイプで同梱のローカルヘルパーを呼び出します。解析時のネットワーク接続はありません。保存したメタデータ、レポート、スナップショットにはCookie名、ドメイン、パス、長さ、証拠種別、診断などが残り得ます。他のIDE検査やCIログにはさらに多くの情報が残る場合があります。実際のヘッダー、値、ブラウザープロファイル、未確認の出力を共有しないでください。

文書化された本プロジェクトのツールは解析入力を開発者が運営する収集サービスに送信しません。呼び出し元、ホスティング提供者、IDE、レジストリ、他プラグイン、CIや外部サービスの動作までは対象としません。

### 紹介サイト、問い合わせ、保存期間

GitHub Pagesの紹介サイトは静的な利用ガイドと固定の合成データによるデモを提供します。サイト独自のスクリプトはデモ入力の送信やアクセス解析用のトラッキングを行いません。外部リンクの閲覧、ダウンロード、導入、更新では第三者のサービスへ通信する場合があります。アクセスログ等の取り扱いはそのサービスの方針に従います。[GitHubのプライバシー方針](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement)も参照してください。

手元の入力、レポート、設定、キャッシュ、利用環境が作ったコピーは利用者が管理するため、本プロジェクトによる中央保管期間の設定はありません。ファイルの削除やアクセス制限、呼び出し元・IDE・CIのログ設定の確認を行ってください。GitHub Issuesは公開され、投稿内容・アカウント名・コメントはGitHub上で取り扱われ、削除後も複製が残り得ます。機密事項は記入せず[Issues](https://github.com/AkitoTsukahara/cookie-inspector/issues/new/choose)からお問い合わせください。方針の変更はリポジトリ履歴で確認できます。

[Threat model](docs/development/THREAT_MODEL.md) · [CLI](crates/cli/README.md) · [Wasm](crates/wasm/README.md) · [Observation](crates/observe/README.md) · [IDE](ide/README.md)
