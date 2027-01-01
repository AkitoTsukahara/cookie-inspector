# リリース候補の検証・配布手順

[第四段階の経路別判定と復旧演習](RELEASE-DECISION.md) · [Apple Silicon 実機検証 #109](https://github.com/AkitoTsukahara/cookie-inspector/issues/109)

[v0.1.0](https://github.com/AkitoTsukahara/cookie-inspector/releases/tag/v0.1.0) は Rust コア単体を GitHub と [crates.io](https://crates.io/crates/cookie-inspector-core/0.1.0) で配布中。[公開後の照合記録](CORE-PUBLISH.md) を参照。Cargo workspace をバージョンの基準とし、Gradle と [npm の配布版](NPM.md)も同じ版にする。スキーマ番号と利用者のポリシー版は別に管理する。

Marketplace 申請用の macOS 版は [専用の作成・照合手順](marketplace/README.md) を使用する。通常の演習 ZIP と申請候補を区別する。

## 再現手順

リポジトリのルートで Rust stable、JDK 21、Node.js 24を用いる。CLI は C ツールチェーン、IDE は Gradle ラッパーと IDEA 2026.3.2 を利用する。[Wasm ガイド](../../crates/wasm/README.md) のターゲットと CLI を事前に用意する。

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo build --locked --release --bin cookie-inspector --bin cookie-inspector-ide
scripts/test-wasm.sh
(cd ide && ./gradlew test buildPlugin)
node scripts/bench-bridge.cjs
npm ci --prefix scripts --ignore-scripts
scripts/node_modules/.bin/playwright-core install chromium --only-shell
node scripts/browser-check.cjs
node scripts/scope-browser.cjs
scripts/node_modules/.bin/playwright-core install firefox webkit
node scripts/browser-matrix.cjs
node scripts/local-browser.cjs
cargo run --locked -p cookie-inspector-observe --example lifecycle
```

ブラウザの既存バイナリーは `CHROMIUM_BIN` で選べる。専用の空コンテキストでループバックにのみアクセスする。個人用プロファイル、プロキシの通信記録、実サービスの認証情報を使わない。

ファジングは別ワークスペース。nightly と cargo-fuzz を用意し、合成データだけで実行する。

```sh
mkdir -p target/fuzz-corpus
cp fuzz/seeds/* target/fuzz-corpus/
node scripts/boundaries.cjs
cargo +nightly fuzz run set_cookie target/fuzz-corpus -- -runs=30000 -max_len=8192 -seed=261
```

[検証記録](../research/05-release-checks.md) に環境と結果を記載する。失敗した入力は秘密情報を除き最小化してから回帰テストへ追加する。

## 配布前の判断

[URL とサフィックスの検証記録](../research/07-scope-comparison.md) に従い、同梱データの版と帰属を確認する。

1. 同一コミットで全ジョブを通し、配布名の利用可否、所有アカウントと公開権限、商標、依存物のライセンスと必要な帰属を確認する。MIT は自作部分に適用する。ロックファイルと配布物を照合し、Gradle ラッパー、Gson、TLS 実装、ルート証明書などの条件を含める。
2. workspace の `publish = false` を維持し、core のみ crates-io に限定する。後続を選択した際はcore → report・observe → engine → CLI の依存順にパッケージを検証する。開発用の IDE ヘルパーは一般配布から除く。公開前に空の利用プロジェクトでサンプルを実行する。
3. CLI は対象 OS・CPU ごとに Rust コアをリンクした release バイナリーを用意し、LICENSE、帰属表示、バージョン、チェックサムを添える。各対象機で標準入力、終了コード、TLS、リダイレクト抑止を再確認する。
4. [npm の配布と復旧](NPM.md) は Node とブラウザ向けの JS、型定義、コアを含む Wasm を同時に生成する。空のアプリから両形式を読み込み、公開範囲とファイル一覧を検証する。`scripts/package.json` は検証専用の private パッケージ。
5. JetBrains Marketplace では ID `dev.cookieinspector` と対応ビルド範囲を確認する。現状の ZIP はビルド機専用。初回は Intel Mac 専用 ZIP に限定する。署名、Plugin Verifier、実機でのロード・更新・障害時表示を対象ごとに確認する。
6. リリースする場合は検証したコミットをタグ付けし、変更点、既知の制限、検証環境とハッシュを公開する。問題時は配布を停止し、必要に応じて該当版を撤回して修正版を別バージョンで提供する。

## 配布候補の通し検証

[第四段階の対象環境・同梱物・保留条件](../research/14-distribution-candidates.md) と合わせて確認する。同じ checkout で候補生成を重複実行しない。検証用の候補と SHA-256 は `target/candidates/` に残す。別コミットの生成物と混ぜない。

```sh
rustup toolchain install 1.100.0 --profile minimal
rustup component add rust-docs
cargo +stable fetch --locked
scripts/test-rust-api.sh
python3 scripts/test-crates.py
python3 scripts/test-cli-install.py
scripts/test-consumers.sh
python3 scripts/check-plugin.py
```

- CLI は OpenSSL が必要。旧版がある場合は別途 `python3 scripts/test-cli-archive.py OLD_BINARY` を実行する。npm は上記の npm ci、Chromium、wasm-bindgen が必要。
- IDE は上記 buildPlugin 後に検査済みの ZIP に対し Verifier CLI 1.411 の `check-plugin ZIP IDE_HOME -offline` を実行する。Intel Mac では信頼済みの旧 ZIP と IDEA の Contents を指定し、`python3 scripts/test-idea-update.py IDE_HOME OLD_ZIP` で隔離したプロファイルを使う。
- Validation は全 PR と main への push を対象にする。PR 番号ごとに古い実行だけをキャンセルする。外部 PR と Dependabot も同じジョブで secrets を使わず、contents は read、checkout の認証情報は残さない。通常の PR と同じ必須検査にする。初回外部投稿などで実行が保留された場合も検査結果が揃うまで待つ。Actions は完全なコミット SHA と版コメントを併記し、既存の github-actions 週次更新で追跡する。
- main の Main validation ルールセットで GitHub Actions の check / wasm / intellij / sarif を必須にする。intellij は各 OS の結果を集約し、欠落・失敗時に成功させない。変更時は新旧ジョブを並行してから必須名を切り替える。

[公開判断と実測](../research/09-ide-distribution.md)

## 第三段階の配布判断

#81 の結論は全経路で公開保留。P2 の実装残件はない。次の判断者はリポジトリ所有者。公開名と所有権、各経路の署名・来歴、第三者データの再配布条件を確認し、対象環境で公開用成果物を再検証してから個別に解除する。タグ、レジストリ、署名鍵には変更を加えない。

| 候補と確認環境 | 移行・互換性 | 解除前の確認と撤回方法 |
|---|---|---|
| Rust、Intel Mac stable 1.101、1.100 は全ターゲットの型検査 | test-rust-api.sh で固定版と候補の外部プロジェクト、観測、診断、比較、終了判定、複数応答を確認。[enum の移行](RUST_API.md) が必要 | crate 名、公開範囲、依存順、パッケージ内のライセンスと来歴を確認。問題版を yank し Git 固定例を戻す |
| CLI、Intel Mac でソースから導入。CI は Linux、Windows、macOS のホスト | test-cli-install.py で日英の導入例、違反と解消、新規違反、設定、複数応答を確認。読み手を先に更新し空の Domain を含む保存形式 v2 に対応 | 署名済みバイナリーと帰属、各環境の TLS と導入を確認。配布を止め旧版と v1 のバックアップへ戻す |
| npm、Node 24.2、TypeScript 5.9.3、Chromium 161 | test-consumers.sh で一時 tarball を導入。Node と Web の初期化方法を分け、表示 schema 1 の追加項目を許容する | 公開名、provenance、同梱物、対象 Node 下限、Firefox と WebKit での配布物読み込みを確認。問題版を deprecated にし dist-tag を戻す |
| IDE、Intel Mac IDEA 2026.3、JDK 21 でビルド | 同じホスト用 ZIP を交換しヘルパーと旧プロトコルの互換性を確認。[実測](../research/11-release-checks.md) を参照 | Marketplace ID、署名、全対象の Verifier と実機更新を確認。配布を停止し直前の対応 ZIP を再導入する |

CI の OS 別結果は実行ホスト限定。未検証 CPU、他の IDE、クロスビルド、署名済みインストーラーはサポート対象に含めない。ソース、npm 候補、IDE の JAR に THIRD_PARTY.md を含める。公開用 CLI にも同梱する。

### 依存更新の確認

通常 PR と Dependabot で stable と 1.100.0 を確認する。cargo-deny 0.22.3 の advisories、licenses、sources を本体と fuzz で実行する。検証用 npm は high 以上の audit とロック内のライセンスを確認する。Gradle と外部バイナリーは別途手動確認する。現時点で例外なし。例外が必要な場合は対象と版、根拠、担当、期限、解消条件を追跡 Issue と設定に明記し、期限前に削除または再審査する。

PSL 更新時は生成元の前後の rules.txt を比較し、THIRD_PARTY.md の版・日付・リンクと scripts/check-psl.py の判定例を更新する。追加・削除、ワイルドカード、例外、private 区分の影響を PR に残す。

第四段階の経路別の候補名、依存、権限確認と保留条件は [初回配布の候補](CHANNELS.md) を参照。
