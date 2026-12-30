# リリース候補の検証・配布手順

対象は 0.1.0 の開発版。リリースタグ、署名、公開は未実施。Cargo workspace をバージョンの基準とし、Gradle と将来の npm パッケージも同じ版にする。スキーマ番号と利用者のポリシー版は別に管理する。

## 再現手順

リポジトリのルートで Rust stable、JDK 21、Node.js 20 以上を用いる。CLI は C ツールチェーン、IDE は Gradle ラッパーと IDEA 2026.1 を利用する。[Wasm ガイド](../../crates/wasm/README.md) のターゲットと CLI を事前に用意する。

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
2. crates.io は `publish = false` を維持する。公開を決めた crate だけを明示的に許可し、core → report・observe → engine → CLI の依存順にパッケージを検証する。開発用の IDE ヘルパーは一般配布から除く。公開前に空の利用プロジェクトでサンプルを実行する。
3. CLI は対象 OS・CPU ごとに Rust コアをリンクした release バイナリーを用意し、LICENSE、帰属表示、バージョン、チェックサムを添える。各対象機で標準入力、終了コード、TLS、リダイレクト抑止を再確認する。
4. npm は Node とブラウザ向けの JS、型定義、コアを含む Wasm を同時に生成する。空のアプリから両形式を読み込み、公開範囲とファイル一覧を検証する。`scripts/package.json` は検証専用の private パッケージ。
5. JetBrains Marketplace では ID `dev.cookieinspector` と対応ビルド範囲を確認する。現状の ZIP はビルド機専用。公開前に対象 OS・CPU のヘルパーを単一の配布物にまとめるか、対応環境を制限する。署名、Plugin Verifier、実機でのロード・更新・障害時表示を対象ごとに確認する。
6. リリースする場合は検証したコミットをタグ付けし、変更点、既知の制限、検証環境とハッシュを公開する。問題時は配布を停止し、必要に応じて該当版を撤回して修正版を別バージョンで提供する。

## 配布候補の通し検証

- Rust stable、Node、TypeScript 5.9.3、wasm-bindgen を用意する。`scripts/test-wasm.sh` の後に `scripts/test-consumers.sh` を実行する。Git 固定例とソースアーカイブの core、ローカル CLI、非公開 npm tarball を一時ディレクトリで確認する。Web 用モジュールは Node 上で初期化する。ネットワークは依存取得に使う。候補は終了時に破棄する。
- IDE は `buildPlugin` 後にルートから `python3 scripts/check-plugin.py` を実行する。ZIP の分類、展開、置き換え、同梱ヘルパーの起動と撤去を検査する。これとは別に、空の config / system / plugins / log を指定した IDEA の inspect で旧 ZIP、新 ZIP、撤去後を比較する。Plugin Verifier CLI 1.411 の `check-plugin ZIP IDE_HOME -offline` は別途実行する。
- Validation は全 PR と main への push を対象にする。PR 番号ごとに古い実行だけをキャンセルする。外部 PR と Dependabot も同じジョブで secrets を使わず、contents は read、checkout の認証情報は残さない。通常の PR と同じ必須検査にする。初回外部投稿などで実行が保留された場合も検査結果が揃うまで待つ。Actions は完全なコミット SHA と版コメントを併記し、既存の github-actions 週次更新で追跡する。
- main の Main validation ルールセットで GitHub Actions の check / wasm / intellij / sarif を必須にする。intellij は各 OS の結果を集約し、欠落・失敗時に成功させない。変更時は新旧ジョブを並行してから必須名を切り替える。

[公開判断と実測](../research/09-ide-distribution.md)
