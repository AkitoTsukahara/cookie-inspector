# 第四段階の初回公開判定

**GitHub Releases の v0.1.0 は Rust コアのソースを公開済み。** [crates.io](https://crates.io/crates/cookie-inspector-core/0.1.0) も cookie-inspector-core 0.1.0 単体を公開し、配布物と外部利用を確認済み。#88 の[本人確認事項](CHANNELS.md)は完了。正式な登録、権限の管理、撤回は本人のみが実施する。[本人用の照合手順](CORE-PUBLISH.md)と #115 で追跡する。

## 初回候補の検証記録（登録前）

Rust stable と 1.100.0 を用意し、依存を取得済みの新しい checkout で次を実行する。

```sh
cargo +stable fetch --locked
python3 scripts/rehearse.py core
```

Validation の check で同じ演習を行う。通常の cargo package で Cargo.lock を含め、作成元コミット、LICENSE、既定と serde のテスト、ドキュメント、展開物だけに依存する外部プロジェクトで README の Rust 例を検査する。改変と欠落を検出し、正常なコピーを復元する。対象は target/candidates/core/ の単一ファイルと照合用 SHA-256、記録は target/candidates/core.json。5個まとめて内部依存を差し替える crates 演習の成果物とは分ける。

GitHub 配布物は公開無効時点のアーカイブを維持する。レジストリ候補では来歴と公開設定が変わるため SHA-256 を別々に記録する。

## 第四段階の当初の判定記録（GitHub 配布前）

[基準 da18b06](https://github.com/AkitoTsukahara/cookie-inspector/commit/da18b06270f8aa1a6655798ce4b21747b089d2fa) の [PR 検証](https://github.com/AkitoTsukahara/cookie-inspector/actions/runs/52918429563) と [Intel Mac 実測](../research/14-distribution-candidates.md) は、各候補を再検証する際の比較基準。下表の #103 の証拠は **今回の Validation で全ジョブが成功した同一 SHA** のジョブログに限る。PR の一時マージ SHA、main の SHA、署名後のハッシュを区別する。再ビルドや署名でバイト列が変われば再照合する。過去の成功を新しいファイルに引き継がない。

| 経路・ジョブ・候補 | 必須確認と利用例・復旧の範囲 | 未確認による影響と再開条件 |
|---|---|---|
| Rust / check / cookie-inspector-{core,report,observe,engine,cli}-0.1.0.crate | #89 #90 #92 #97 #98。Linux x64 で 1.100.0 と stable、既定・serde、外部例・文書。Git 依存を旧 reader に切り替え、固定 manifest と lock を復元。cargo-deny と依存一覧 | [公開名・権限](CHANNELS.md) が未確定。まず core 単体、後続は依存取得後、公開用 lock と登録先からの解決を順に確認。未公開依存を patch したテストだけでは利用者の取得を保証できない |
| CLI / ide-host / cookie-inspector-0.1.0-x86_64-apple-darwin.zip | #89 #90 #92 #98 #99。Intel macOS 15.8.5 の基準と CI の Linux x64・Windows x64・Mac arm64 は別物。各ホストで日英例と diff、終了値、302、自己署名拒否、入れ替え・復元。TLS・ネイティブ依存一覧 | Intel Mac 向けは今回の CI に同一 CPU がない。最終候補で Rust 未導入機、信頼済み TLS、署名・公証、実旧版復帰、依存の再配布条件を確認。ARM64 の実機は [#109](https://github.com/AkitoTsukahara/cookie-inspector/issues/109) |
| npm / wasm / akito_tsukahara-cookie-inspector-wasm-0.1.0.tgz | #89 #90 #92 #98 #100。Node 24、Chromium 161、TypeScript 5.9.3。private tarball から診断、差分、Web 初期化、lock から再導入。Rust 依存一覧と検証用 npm audit | [初回の決定](NPM.md) に従い npm-public も同じ手順で検証。実際の登録と公開後の照合は #113 |
| IDEA / ide-host / cookie-inspector-0.1.0-mac-x86_64.zip | #89 #90 #92 #98 #101。Intel macOS 15.8.5、IU-261.22158.277 で旧候補の Verifier、inspect、無効化・復元。CI は各ホストの ZIP、JAR ハッシュ、ヘルパー、エディタ、一覧を確認 | JAR の監査と署名、Marketplace 対象制御、最終 ZIP の Verifier、画面からの更新・撤去が必要。CPU 違いでは起動不可。Apple Silicon は #109 完了後に別途判定 |

共通の #88 #98 #103 と各経路の P0 を満たすまで配布しない。未監査の内包物に例外を設けない。P1 #91 #93〜#96 #102 の実装延期はなし。CDP は試作、ブラウザ未観測条件は UNKNOWN とする。検証範囲外の IDE・CPU・ブラウザは対応を表明せず、代替として検証済みのソース例を案内する。実機証拠が揃い次第、対象別に再審査する。

## #103 配布と撤回の演習

配布担当は [準備手順](RELEASE.md) のツールと依存取得を済ませ、固定コミットの新しい checkout で実行する。IDE は同じ checkout で直前に test buildPlugin する。候補を別の実行から持ち込まない。

```sh
python3 scripts/rehearse.py crates
python3 scripts/rehearse.py npm
python3 scripts/rehearse.py ide
python3 scripts/rehearse.py cli
```

- 配布担当は target/candidates/ の経路別 JSON とジョブログで commit、対象、ツール、ロック、ファイル一覧、SHA-256 を照合する。CI は contents read のみ。外部アップロード、公開用の秘密情報、タグ、署名を使わない。記録は署名による証明を代替しない。ログ保存期限前に所有者が確認し、失効した証拠は再生成する。
- 一部の欠落、改変、想定外のファイル、失敗、対象違いがあればその経路の一式を停止。共有依存に問題があれば影響する全経路を止める。隣接するチェックサムも変更する試験と欠落試験を別々に実施し、生成時の記録と違えば退避した一式だけを復元する。初回は同じ正常なコピーを復旧の基準とする。この演習は異なる公開版間の移行を保証しない。
- 復旧担当は破損候補を隔離し、別に保存した直前の信頼済み記録で旧一式を照合。[利用者向け手順](../../UPGRADING.md) に沿って Rust は manifest と lock、CLI は旧 PATH、npm は旧 tarball と lock、IDE は旧 ZIP と再起動で復帰し、表の利用例を再実行する。安全な旧版がなければ停止を維持する。再開は所有者が経路別に判断する。実際のレジストリ撤回や鍵操作は行わない。
