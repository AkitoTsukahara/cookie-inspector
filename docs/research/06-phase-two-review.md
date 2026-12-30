# 第二段階の実装レビューと実機検証

2026-12-30、[ca4dd1e](https://github.com/AkitoTsukahara/cookie-inspector/tree/ca4dd1eabb9109368f62fcaec771cd1f3f882c45) を対象に実施した。[ロードマップ](../development/ROADMAP.md) の優先度は、診断の結果や対象を誤認する可能性と配布経路への影響から決めた。各 Issue に変更範囲と完了条件を記載した。合成入力を使ったレビューであり、すべての実行環境の動作保証は含まない。

## 最初に直す4件

| Issue | 確認した事実 | 影響 |
|---|---|---|
| [#31](https://github.com/AkitoTsukahara/cookie-inspector/issues/31) | 同じルールの例外を並べ替えると抑制結果が反転した | CIで拾う指摘が設定の並びに依存する |
| [#32](https://github.com/AkitoTsukahara/cookie-inspector/issues/32) | 保存した属性とキーの Path が相違しても再評価できた | 壊れた保存データで別の対象を比較し得る |
| [#33](https://github.com/AkitoTsukahara/cookie-inspector/issues/33) | Javaのコメントも検出し、%20 を含む固定値は検出しなかった | 実際の設定と検査対象がずれる |
| [#34](https://github.com/AkitoTsukahara/cookie-inspector/issues/34) | IDEの一覧に対象名や抑制状態の表示がない | 複数件の指摘を区別しにくい |

## 再現手順

### CLIと保存データ

リポジトリのルートで `cargo build --locked --release --bin cookie-inspector` を実行する。以下は一時ディレクトリに合成データだけを書き出す。

```sh
bin="$PWD/target/release/cookie-inspector"
work=$(mktemp -d)
cd "$work"
echo 'sid=demo; Path=/' > input.txt
for year in 2000 2100; do
  printf '[[suppress]]\nrule="secure-missing"\ncookie="sid"\nreason="sample"\nexpires="%s-01-01"\n' "$year" > "$year.toml"
done
for order in '2000 2100' '2100 2000'; do
  echo 'version=1' > policy.toml
  echo "$order" | while read -r a b; do cat "$a.toml" "$b.toml" >> policy.toml; done
  "$bin" inspect input.txt --url https://app.example.org --now 1700000000 --policy policy.toml --format json |
    python3 -c 'import json,sys; print([f["suppressed"] for f in json.load(sys.stdin)["findings"] if f["rule"]=="secure-missing"])'
done
"$bin" inspect input.txt --url https://app.example.org --format snapshot > original.json
python3 - <<'PY'
import json
data = json.load(open("original.json"))
data["cookies"][0]["key"]["path"] = "/elsewhere"
json.dump(data, open("changed.json", "w"))
PY
"$bin" inspect --saved changed.json --format json
```

結果は順に `[False]` と `[True]`。後者の保存データ検証では終了コード 0 で属性は /、キーは /elsewhere だった。CLI ガイドで信頼済みの保存データに限定していることを踏まえ、破損検知の改善として扱う。

### IntelliJ IDEA

Intel Mac、IDEA 2026.1（IU-261.22158.277）、Cookie Inspector 0.1.0。Gradle の分離したサンドボックスを使用し、プラグインのロードをログで確認した。検証用 Java モジュールのルートに `cookie-inspector.toml`（`version = 0`）、src に次のファイルを置いた。

```java
class Review {
 void header(String k,String v){}
 void run(){
   header("Set-Cookie", "sid=sample; SameSite=None");
   // header("Set-Cookie", "sid=sample; SameSite=None");
   header("Set-Cookie", "sid=test%20ok; SameSite=None");
 }
}
```

- CookieInspector を有効にしたプロファイルで実IDEの `inspect` を実行した。Review.java の4・5行目に指摘があり、6行目にはなかった。別の Java 例とプレーンヘッダーも検出した。設定ファイルは1行目に UNKNOWN が出た。現在の探索範囲は同一ディレクトリに限られ、ルートの設定は src に適用されない。
- CookieInspector.xml に合成値がないことを確認した。IDE 標準検査の SameParameterValue.xml には合成値が含まれた。検査結果一式を公開資料に添付しない。
- GUIでも同じプロジェクトを開いた。`echo 'sid=sample; SameSite=None' | cookie-inspector inspect --format json > report.json` で作った JSON を開き、Tools → View Cookie Inspector Report を実行した。Evidence は static。unknown 2件、not_applicable 1件、predicted の violation 1件を確認した。TOML から同じ操作をするとサポート対象の JSON を開くよう UNKNOWN が出た。対象名や抑制状態の欠落は表示項目のコードとも照合した。
- 設定補完と差分の表示内容は自動テストの範囲。今回の手動操作には ZIP の新規インストール、プラグイン更新、他の OS・CPU・IDE は含まない。

## 横断確認

| 対象 | 実施結果と次の検証 |
|---|---|
| Rust 6クレート | fmt、Clippy、core ビルド、workspace テスト54件が通過。パーサー、ポリシー、時系列、インベントリ、レンダラー、アダプターと公開型の境界を確認した。 |
| URL とルール | /a/../b で既定 Path は /a/..。IPv6 ループバック URL は入力エラー。Domain=org は domain-broad。ブラウザ一致の判断は保留した。 |
| JSON と差分 | HTTPS で SameSite=None に Secure を追加すると secure-missing は解消、samesite-none-insecure は check_incomplete になった。明示的な成功を記録できる条件を整理する。 |
| CLI と Wasm | scripts/test-wasm.sh の共通ケースと差分が一致。基準時刻の指定方法は異なる。SARIF の外部サービスへの投入は未実施。 |
| 観測 | scripts/browser-check.cjs を Chromium Headless Shell 153.0.8010.12 で実行。通常の保存と送信、削除後の空ストア、InvalidPrefix と SameSiteNoneInsecure を確認。未保存の Partitioned に固有の拒否理由は未確認。CDP アダプターと時系列判定の完全な結合は未検証。 |
| IDE と配布 | JDK 21 で Gradle test buildPlugin を再実行し7件成功。CI・Dependabot・配布手順と各 README を確認した。公開リハーサルは別途必要。 |

## CSP Inspector から取り入れた観点

[レビュー後の分割](https://github.com/AkitoTsukahara/csp-inspector/issues/45)、[設計の見直し](https://github.com/AkitoTsukahara/csp-inspector/issues/75)、[Verifier と実機の差](https://github.com/AkitoTsukahara/csp-inspector/issues/12)、[プロジェクト単位の操作](https://github.com/AkitoTsukahara/csp-inspector/issues/73) と、同リポジトリの検証手順を参照した。Cookie Inspector はすでに Rust コアを持つため、移植よりも契約の互換性、証拠の区別、各利用経路の同等性を優先した。
