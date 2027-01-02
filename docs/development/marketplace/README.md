# JetBrains Marketplace 掲載準備

申請は保留。#109 の Apple Silicon 実機確認と #114 の互換性確認を終えた後、掲載条件と最終 ZIP を所有者が承認する。Marketplace の手続き、GitHub Releases、署名と実機確認は別々に記録する。

## 候補

- Cookie Inspector（dev.cookieinspector）、AkitoTsukahara、無料、Stable、MIT。初回の対象は macOS の IntelliJ IDEA 2026.3（263 系）のみ。候補名とベンダーなどの掲載条件は提出前に再確認する。
- [説明文](../../../ide/src/main/resources/META-INF/plugin.xml) の description と [Getting Started](getting-started.html) を使用。タグ案は Inspection、Security、Static Analysis。公開窓口は [Issues](https://github.com/AkitoTsukahara/cookie-inspector/issues)、脆弱性の疑いは [セキュリティ報告手順](../../../SECURITY.md) を案内し、入口を Issues に統一する。[プライバシー方針](../../../PRIVACY.md)と[サポート方針](../../../SUPPORT.md)を掲載文から参照する。審査中のZIPは変更せず、掲載情報を編集可能になったときに反映を確認する。
- [ソース](https://github.com/AkitoTsukahara/cookie-inspector)、[ライセンス](../../../LICENSE)、[利用ガイド](../../../ide/README.md)。実際の申請時にソースを対応するコミットに固定する。個人の連絡先は公開しない。

## パッケージの検査

[JetBrains の OS・CPU 別配布仕様](https://plugins.jetbrains.com/docs/marketplace/os-architecture-specific-plugin-versions.html) に従い、同じ ID に対して mac-x86_64 と mac-arm64 を分ける。ファイル名だけでは配布先を制限できない。IDEA モジュール、os.mac と arch.x86_64 または arch.arm64 を ZIP 内の plugin.xml で確認する。JBR の ARM64 リソース名は mac-aarch64、Marketplace 用の版の末尾は mac-arm64。

macOS のクリーンな作業ツリーで以下を実行する。旧候補は退避し、通常の build/distributions や target/candidates/ide の ZIP を提出しない。

```sh
rustup target add x86_64-apple-darwin aarch64-apple-darwin
rustup component add rust-docs
(cd ide && ./gradlew test buildPlugin)
python3 scripts/marketplace-mac.py x86_64
python3 scripts/marketplace-mac.py arm64
```

ビルド時に Rust のホームディレクトリ由来のパスを `/build` に置き換える。ヘルパー内にホームディレクトリのパスが残る ZIP は検査で拒否する。検証用 CLI も同じ設定で作成し、配布前に展開した両方のバイナリを検査する。

```sh
RUSTFLAGS="--remap-path-prefix=$HOME=/build" cargo +stable build --release --locked --target aarch64-apple-darwin --bin cookie-inspector
```

Apple Silicon の再署名済み候補と照合値は [検証用プレリリース](https://github.com/AkitoTsukahara/cookie-inspector/releases/tag/idea-0.1.0-apple-silicon-test.1) と [#109](https://github.com/AkitoTsukahara/cookie-inspector/issues/109) で管理する。受領側は IDE 導入前に #109 の最新手順と照合値を確認する。

1. target/marketplace/unsigned に生成した各 ZIP のヘルパー、バイナリ形式、ライセンス、依存一覧、ID、版、対応 IDE、ファイル名とハッシュを確認する。クロスビルドでは他 CPU の実行試験はできない。
2. 所有者が承認した Cookie Inspector 専用の鍵で [JetBrains ZIP Signer](https://plugins.jetbrains.com/docs/intellij/plugin-signing.html) をローカル実行する。鍵は CI、リポジトリ、配布 ZIP に置かない。署名後の ZIP は再圧縮しない。自己署名証明書による ZIP の署名と Apple の Developer ID 署名や公証は別物。
3. 以下の環境変数はファイルのパスを示す。公開証明書の SHA-256 フィンガープリントを #114 の記録と別途照合する。検証対象は署名済みの同一ファイル。検証用の IDE は合成プロジェクト専用のプロファイルで起動し、終了を確認する。

```sh
openssl x509 -in "$CERT" -noout -fingerprint -sha256
java -jar "$SIGNER" verify -in "$ZIP" -cert "$CERT"
shasum -a 256 "$ZIP"
python3 scripts/marketplace-mac.py "$ARCH" --check "$ZIP" --verify "$IDEA_HOME" "$VERIFIER" "$REPORTS"
```

ARCH は `arm64` または `x86_64`。IDEA_HOME は対象 CPU 用の IntelliJ IDEA 2026.3 の `Contents`、VERIFIER は Plugin Verifier CLI 1.411 の all.jar、REPORTS は検査ごとに新しいディレクトリを指定する。macOS 上で JDK 21 を使用。別 CPU の IDE も静的検査できるが、その CPU での実行確認は別途必要。

### OS・CPU と API 互換性の判定

通常の check-plugin は Marketplace が配布先の選択に使う OS・CPU 指定もインストール可能な依存として探す。このため対象の IDE でも `2 missing mandatory dependencies` となった。次の両方を必須とする。

1. ZIP 内の plugin.xml の必須指定、IDE の製品・ビルド・OS・CPU、IDE ランチャーと同梱ヘルパーの Mach-O、依存一覧のターゲットを照合する。指定の欠落、任意化、CPU の取り違えはここで失敗する。
2. 同じ ZIP に対して [JetBrains の公式オプション](https://github.com/JetBrains/intellij-plugin-verifier/blob/master/CHANGELOG.md) `-ignore-os-arch` を使用し、隔離したキャッシュでオフライン検査する。通常の依存と API の検査は維持する。終了コードが 0 でも、対象のビルド・ID・版に対応する唯一の verification-verdict.txt が `Compatible` でない場合や、dependencies.txt に直接依存の失敗が残る場合は拒否する。

署名・実機動作・Marketplace 審査の代わりにはならない。配布用 ZIP の指定を外したり、代替の依存プラグインを加えたりしない。

## 申請・復旧

- 同一系列で検証済みの旧 ZIP がある場合は、対象 IDE の Contents と照合済みの両 ZIP を指定して `python3 scripts/test-idea-update.py "$IDEA_HOME" "$PREVIOUS" "$ZIP"` を実行する。旧版がなければ PREVIOUS を `-` にする。手動の ZIP 交換と Marketplace 自動更新を区別する。
- 既存ベンダーへのアクセス、公開対象、[初回申請の入力項目](https://plugins.jetbrains.com/docs/marketplace/uploading-a-new-plugin.html)、利用条件を本人が最終確認する。署名済みの検証済み ZIP のみ提出。受理、互換性レポート、掲載承認、実際の配信は別々に確認する。
- 掲載後は両 CPU で検索・インストール・再起動・診断を確認する。対象外のホストに配信されないことを確認する。初回の自動更新は次版で確認。確認完了後に利用者向けの導線を追加する。
- 障害時は問題がある更新の配布停止を所有者が判断し、影響範囲を通知する。利用者は無効化、再起動、削除の順で復旧する。安全な同一 CPU 用の旧版がある場合だけ再導入する。修正版は新しい版番号で両 CPU を再検証する。

## 2026.3.2 検証記録（2027-01-01 UTC）

[7608f93](https://github.com/AkitoTsukahara/cookie-inspector/commit/7608f9376f71130114fcd890f6ba6b9afb940a47) の構成。macOS 15.8.5 Intel、IU-263.9005.84、JBR 25.0.5.1。以下の ZIP は当初のローカル試験用で、ビルド環境のパスを含むため配布禁止。ビルド番号の上下限は 263 と 263.*。署名済み ZIP と署名前の全エントリーを照合し、CPU の取り違えも拒否することを確認した。

| ZIP | SHA-256 |
| --- | --- |
| cookie-inspector-0.1.0-mac-x86_64.zip | `33e787aa71efe761a9bcf7c04c8fdc321de1954257106ff2514f1908d6c1bead` |
| cookie-inspector-0.1.0-mac-arm64.zip | `280b32572769b99a56c94a7d13703bf08aa9b9c2058b52a246bb649acb7104cc` |

- JetBrains Marketplace ZIP Signer 0.1.45 で両方を署名・検証。公開証明書 SHA-256 は `E3:92:1C:9C:20:6D:1F:5D:E8:BC:61:5B:33:C6:AD:72:E6:BB:85:73:CC:22:83:F9:6C:85:D4:5F:5D:65:4B:A2`。有効期限は 2028-01-01 UTC。
- 初回の検査記録（再検査結果は下記）。Plugin Verifier 1.411 のオフライン検査で両方とも `2 missing mandatory dependencies`。対象は `com.intellij.modules.os.mac` と CPU 別の `com.intellij.modules.arch.x86_64` または `com.intellij.modules.arch.arm64`。IDEA の読み込み、Marketplace サーバー側の判定、Apple Silicon での動作は別の検査として扱う。対象指定を外して配布しない。
- Intel の実 IDE で、検証専用の起動処理から合成プロジェクトに対し本体のアクションを実行した。次の画像は実際のダイアログの内容。検証用コードは ZIP に同梱していない。設定画面からの手動導入や Marketplace の更新確認は含まない。

[プロジェクトの指摘一覧](findings.png) · [CLI レポートの表示](report.png) · [非対応レポートの案内](unknown.png)

## 署名済み候補の再検査（#114）

Plugin Verifier 1.411 と上記の配布先照合を実施。対象の IDE はどちらも macOS 版。ARM64 は [test.1](https://github.com/AkitoTsukahara/cookie-inspector/releases/tag/idea-0.1.0-apple-silicon-test.1) から取得した ZIP、Intel はローカルパス対策後に再ビルド・再署名した ZIP。公開済みキットの差し替えはない。

| CPU | IDEA | 署名済みプラグイン ZIP の SHA-256 | 静的判定 |
| --- | --- | --- | --- |
| ARM64 | 2026.3.1 IU-263.8311.190 | `9cd9dcbaa00df7941819d64362d7a14022a19219ee5f0bf5159ee43c4c3b9711` | Compatible |
| Intel | 2026.3.2 IU-263.9005.84 | `e1ff6faf56c769094621e87bad0d29703334b70cf0b69298f59719d148a08640` | Compatible |

Apple Silicon 版 IDE は JetBrains 配布の DMG の SHA-256 を確認し、Intel Mac に読み取り専用でマウントして検査した。Apple Silicon 実機での起動と動作は #109 で確認する。異なる CPU の IDEA を指定した場合は Verifier 起動前に拒否した。
