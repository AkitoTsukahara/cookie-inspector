# 初回公開前の実装レビュー

対象は [main の 3f427d2](https://github.com/AkitoTsukahara/cookie-inspector/tree/3f427d2)。[第四段階の計画](../development/ROADMAP.md) と [親 Issue #87](https://github.com/AkitoTsukahara/cookie-inspector/issues/87) に作業を分けた。

## 判断

最初に Rust core 単体を検証する。既定で外部依存がなく、今回の検証で単独の crate を作成して検証できた。初回公開には API の互換性基準、候補そのものを使った外部導入、公開名と管理権限、帰属、復旧手順の確認が残る。engine の入力や IDE の配布に固有の課題は、core 単体の公開判断から切り離せる。配布名や権限は未確認であり、公開可能とは判定していない。

第三段階の[外部利用検証](../development/RELEASE.md)と[実 IDE・ブラウザの観測](11-release-checks.md)は既存の根拠として使用した。今回はリポジトリの実装と公開例、ロックされた依存、同梱物、CI を点検し、境界入力とアーカイブ作成を再検証した。実 IDE の操作とブラウザ間比較は再測定していない。

## 再検証の範囲

Intel Mac、Rust stable 1.101.0、Node 24.2.0。AGENTS.md の fmt、clippy、core build、workspace test は成功（92件）。さらに scripts/test-wasm.sh が CLI と Wasm のテスト例で一致し、scripts/check-sarif.py でファイルと標準入力の各10件を検証・インポートできた。合成入力に含めた識別用の値が今回の CLI プローブの標準出力・標準エラーに出ないことも確認した。検査は全入力の安全性を証明するものではない。

### 再現した差異

| 対象 | 合成入力と操作 | 観測結果と影響 |
|---|---|---|
| #90 フロー | fixtures/lifecycle.json の target.name を s:id にして lifecycle を実行。先頭の key を target から同名の unresolved に変えて再実行 | 完全キーは終了0、未確定名は終了2。a,b は完全キーで拒否され、元の target のまま未確定名だけを a,b にすると受理された。target.domain を bad..test にした場合も終了0 |
| #92 整数 | Wasm inspect に Max-Age が 9007199254740993 の合成例を渡し、返却テキスト中の数値と JSON.parse 後の cookies[0].max_age_seconds を比較 | テキストは正確。JavaScript で 9007199254740992 に変わった。CLI の --now もこの大きさを受理する。Wasm の now 引数にある整数検査の範囲外 |
| #93 CLI | HTTPS、SameSite が None、Secure なしの1件で inspect --format json に --fail-on high を付ける。次に --fail-on critical を後置 | 終了1から0に変わる。単一の閾値または --fail-on-unknown のみで終了1でも ci はない。後者は現行文書どおりで、機械利用上の改善点 |
| #94 表示 | HTTPS、256行、名前は test と0始まりの番号に x を800個追加。各行に同長の合成値14バイト、SameSite None とルート Path を指定。入力216,466バイト | CLI の JSON は改行込み2,285,522バイトで終了0。IDE Report.render の2,097,152バイト上限を超える。上限判定はコードで照合 |
| #97 同梱 | cargo package --offline --locked を各パッケージと workspace に実行。engine と CLI は --list も確認 | core は26ファイルで検証成功。report、observe、engine、CLI は core、wasm は engine をローカルのレジストリ索引から解決できず停止。これはオフライン環境での結果で、名前の空きや公開時の成否は不明 |

対照として、同一キーで Secure、HttpOnly、SameSite Strict を一つずつ外すと diff の弱体化判定が働いた。ポリシー版1と2を比べると policy_changed になり、明示的に同一ポリシーを渡すと再評価された。空の完全フローではログイン発行とログアウト削除が未観測で、サーバー失効は unknown のままだった。

### コードと成果物から確認した残件

- **Rust と保存形式（#89、#97）**　core の Snapshot と engine の Batch は別契約。表示用 schema 1、空 Domain のある Batch v2、旧 v1 の曖昧な null を区別する。check-api.py は宣言と公開メソッドの変化を検出するが、旧利用者の読み込み結果は別に検証する。engine のファイル一覧には src/bin/cookie-inspector-ide.rs が含まれ、engine と CLI の同梱テストはパッケージ外の fixtures を相対参照する。
- **観測と判定（#91、#96）**　observe_cdp_scoped はイベント内の複数行に同じ番号を渡す。core の inspect_lifecycle は対象名の発行、engine の lifecycle は全行で順序を見る。変換規約がないまま単純に連結した場合の差を調べる。週次ブラウザ検証と local-browser.cjs の範囲は異なる。特に WebKit のテストホスト送信は未観測のまま扱う。
- **IDE（#95、#101）**　ヘルパーはフィールド単位の static 判定で抑制行を除く。CLI の応答全体の結果とは範囲が違う。ViewReport は名前にコロンを含む場合に表示を省き、CI の失敗理由は表示しない。既存の ZIP 展開・交換テストは IDE 本体の更新や再起動を含まない。
- **配布（#98〜#100）**　IDE の ZIP にはホスト用ヘルパーを含む JAR のほか Gson と error_prone_annotations が入る。THIRD_PARTY.md は PSL が中心で、各配布物の帰属確認が残る。3 OS の CLI 導入試験はソースからの debug ビルド。npm の候補は一時生成した private パッケージと debug Wasm を使う。いずれも配布用ビルドを別途検証する。
- **運用（#88、#102〜#104）**　SECURITY.md の非公開報告先とリポジトリの受付有効化は確認した。プレビューの修正対象は main。README の固定例 b39c7d7 と配布候補の差を移行例で補う。依存更新 PR の監査を維持し、候補の照合・復帰演習に公開権限を持ち込まない。経路ごとに所有者が最終判断する。

今回の対象は公開準備の計画まで。実際の公開、名前の取得、タグ作成、署名鍵や権限の変更は行っていない。
