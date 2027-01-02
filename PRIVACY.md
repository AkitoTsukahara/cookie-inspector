# Privacy and data handling / プライバシーとデータの取り扱い

Cookie Inspector · Last updated / 更新日: 2027-01-02

[日本語](#日本語) · [Security reporting](SECURITY.md) · [Support](SUPPORT.md)

## Product data and network use

- **Core and Wasm:** Parse supplied Set-Cookie fields locally. Cookie values and their hashes are not retained in the parsed model or emitted in diagnostics. The browser binding does not read the browser cookie jar or capture traffic. The caller still owns the original input.
- **CLI and observation:** File/stdin inspection is offline. Explicit CLI `inspect --fetch` performs a GET to the selected HTTP(S) endpoint, without ambient credentials, cookie jar, proxy or automatic redirects; use authorized endpoints only. The response observation adapter processes caller-provided HTTP responses; experimental CDP input is supplied by a caller-controlled collector, not by an automatic browser connection. Raw CDP events can contain sensitive data and must be discarded by the collector.
- **IDE and output:** The IDE processes selected project content and invokes the bundled local helper through process pipes. It does not use a runtime network connection for analysis. Stored metadata, reports and snapshots can include cookie names, domains, paths, lengths, evidence and diagnostics; other IDE inspections or CI logs can expose more. Do not share real headers, values, browser profiles, or unreviewed exports.

The documented project tools do not submit analysis inputs to a project-operated collection service. This statement covers this project, not the behavior of the caller, hosting provider, IDE, registry, other plugins, CI platform or external service.

## Website, feedback and retention

The project's GitHub Pages site serves static guidance and a demo using fixed illustrative data. The site's own scripts do not send demo inputs or implement analytics tracking. The project does not operate its own access-log collection or analytics service and does not independently collect or retain visitor-level access logs. GitHub, as the hosting provider, logs and stores visitors' IP addresses for security purposes; this is GitHub's data handling, not an independent collection by the maintainers. See [GitHub Pages — Data collection](https://docs.github.com/en/pages/getting-started-with-github-pages/what-is-github-pages#data-collection) and [GitHub's privacy statement](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement). Opening external links or downloading, installing or updating software may contact third-party services under their own policies; the maintainers do not control those services' logs or retention.

The maintainers use information received through support or security reporting only as needed to investigate the report, maintain the project and communicate with the reporter. They do not sell, share or otherwise provide non-public information received from users to third parties, except where disclosure is required by applicable law. Public Issues are already publicly visible and hosted by GitHub; posting there is not a private submission. Do not include personal data, credentials, production input or other confidential details in an Issue. Keep any non-public follow-up information to the minimum necessary, restrict access and remove unnecessary copies controlled by the maintainers when no longer needed for the stated purposes; records retained by GitHub and third-party copies are outside the project's control.

Local inputs, reports, configurations, caches and copies made by your environment remain under your control; this project has no central retention period for them. Delete or restrict access to those files and review caller/IDE/CI logging settings. GitHub Issues are public; submissions, account names and comments are processed and retained by GitHub, and copies may persist after removal. Contact the maintainers through [Issues](https://github.com/AkitoTsukahara/cookie-inspector/issues/new/choose) without disclosing sensitive information. Changes to this policy are recorded in the repository history.

## 日本語

### 製品が扱う情報と通信

- **コア・Wasm:** 渡されたSet-Cookieをローカルで解析します。Cookie値・値のハッシュは解析済みモデルに保持せず、診断に出力しません。ブラウザー向けバインディングはCookie jarの読み取りや通信の捕捉を行いません。元の入力は呼び出し元が管理してください。
- **CLI・観測:** ファイル・標準入力の検査はオフラインです。明示的にCLIの `inspect --fetch` を指定すると、選択したHTTP(S)の宛先にGETを送信します。既存の資格情報、Cookie jar、プロキシ、自動リダイレクトは使用しません。許可を得た宛先のみ検査してください。観測アダプターは呼び出し元が渡したHTTP応答を処理し、実験的CDP観測も収集側の入力を使用して自動的なブラウザー接続は行いません。生のCDPイベントは機密情報を含み得るため、収集側で破棄してください。
- **IDE・出力:** プロジェクトの対象箇所を処理し、プロセス間パイプで同梱のローカルヘルパーを呼び出します。解析時のネットワーク接続はありません。保存したメタデータ、レポート、スナップショットにはCookie名、ドメイン、パス、長さ、証拠種別、診断などが残り得ます。他のIDE検査やCIログにはさらに多くの情報が残る場合があります。実際のヘッダー、値、ブラウザープロファイル、未確認の出力を共有しないでください。

文書化された本プロジェクトのツールは解析入力を開発者が運営する収集サービスに送信しません。呼び出し元、ホスティング提供者、IDE、レジストリ、他プラグイン、CIや外部サービスの動作までは対象としません。

### 紹介サイト、問い合わせ、保存期間

GitHub Pagesの紹介サイトは静的な利用ガイドと固定の合成データによるデモを提供します。サイト独自のスクリプトはデモ入力の送信やアクセス解析用のトラッキングを行いません。本プロジェクトは独自のアクセスログ収集・アクセス解析サービスを運営せず、訪問者単位のアクセスログを独自に取得・保存しません。ホスティング提供者であるGitHubはセキュリティ目的で訪問者のIPアドレスを記録・保存します。これは開発者独自の収集ではなくGitHubによる取り扱いです。[GitHub Pagesのデータ収集](https://docs.github.com/en/pages/getting-started-with-github-pages/what-is-github-pages#data-collection)および[GitHubのプライバシー方針](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement)を参照してください。外部リンクの閲覧、ダウンロード、導入、更新で第三者のサービスへ通信する場合、そのサービスの方針が適用されます。開発者はこれらのログや保存期間を管理しません。

開発者が問い合わせやセキュリティ報告を通じて受け取った情報は、報告の調査、本プロジェクトの保守および報告者との連絡に必要な範囲でのみ利用します。法令上開示が必要な場合を除き、利用者から受け取った非公開情報を第三者に販売・共有・提供しません。公開IssueはGitHub上で誰でも閲覧できるものであり、非公開の提出先ではありません。個人情報、認証情報、本番入力その他の機密情報をIssueに記載しないでください。非公開で追加情報を受け取る場合も必要最小限に限定し、アクセスを制限し、目的上不要になった開発者管理下の複製は削除します。GitHubや第三者が保持する記録・複製は開発者の管理外です。

手元の入力、レポート、設定、キャッシュ、利用環境が作ったコピーは利用者が管理するため、本プロジェクトによる中央保管期間の設定はありません。ファイルの削除やアクセス制限、呼び出し元・IDE・CIのログ設定の確認を行ってください。GitHub Issuesは公開され、投稿内容・アカウント名・コメントはGitHub上で取り扱われ、削除後も複製が残り得ます。機密事項は記入せず[Issues](https://github.com/AkitoTsukahara/cookie-inspector/issues/new/choose)からお問い合わせください。方針の変更はリポジトリ履歴で確認できます。

[Threat model](docs/development/THREAT_MODEL.md) · [CLI](crates/cli/README.md) · [Wasm](crates/wasm/README.md) · [Observation](crates/observe/README.md) · [IDE](ide/README.md)
