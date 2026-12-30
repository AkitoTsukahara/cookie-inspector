# 01. 競合OSS・既存ツールの比較（Issue #3 / 段階 01/12）

- 調査日: 2026-12-30（JST）
- 対応Issue: [#3 競合OSSの機能・設計を比較し、製品仕様を定義する](https://github.com/AkitoTsukahara/cookie-inspector/issues/3)（親: [#1](https://github.com/AkitoTsukahara/cookie-inspector/issues/1)）
- 関連成果物: [`SPEC.md`](../development/SPEC.md)（本調査から落とした製品仕様・MVP）

## 要点（3行）

1. 既存ツールは「**発行時点の Set-Cookie の属性チェック**」に集中しており、**削除Cookieは検査対象から外し**、用途はCookie名のパターンで推定している。用途別ポリシー・ライフサイクル・退行検知は空白地帯。
2. 「ブラウザが受理した／拒否した／送信した」を**実測で**示せるのはブラウザ自身（DevTools / CDP / `chrome.cookies`）だけ。静的ルールで「ブラウザは拒否する」と断定している競合があり、ここは証拠レベルを分ける意義がある。
3. Cookie値の扱いは競合の弱点（JSONレポートに生の `Set-Cookie` が入る実装を確認）。「値を既定で保存・出力しない」は差別化として成立する。

---

## 1. 調査方法と証拠の区別

本書では、各記述の根拠を次のタグで区別します。**今回 `[実測]` は 1 件もありません**（理由は 1.2）。

| タグ | 意味 |
|---|---|
| `[文書]` | 公式ドキュメント・README・変更履歴に**書かれている**こと |
| `[ソース]` | ソースコードを**静的に読んで**確認したこと（実行はしていない） |
| `[実測]` | ツールやブラウザを実際に動かして観測したこと |
| `[解釈]` | 上記から筆者（調査者）が導いた推論・評価。原典の主張ではない |

### 1.1 確認した対象と版

| 対象 | 種別 | 確認した版 | 確認方法 |
|---|---|---|---|
| cookie-sentinel | CLI / npmライブラリ / GitHub Action | npm `1.1.1`（2026-10-20 更新） | `[文書]` README・CHANGELOG、`[ソース]` npm tarball の `src/*.js`（計 1,064 行）を全読 |
| OWASP ZAP Passive Scan Rules | DAST プロキシのパッシブルール | `zaproxy/zap-extensions` の `main`（2026-12-30 閲覧） | `[文書]` zaproxy.org、`[ソース]` Cookie系 4 ルールの `scanHttpResponseReceive` |
| Chrome DevTools / CDP | ブラウザ内蔵 | developer.chrome.com、CDP tip-of-tree（2026-12-30 閲覧） | `[文書]` |
| Firefox DevTools（Storage Inspector） | ブラウザ内蔵 | source.firefox.dev の文書 | `[文書]` |
| Cookie系ブラウザ拡張 | 拡張機能 | Cookie-Editor（代表例）と `chrome.cookies` API | `[文書]` |
| ASP.NET Core Cookie Policy Middleware | サーバーMiddleware | `dotnet/aspnetcore` の `main`（2026-12-30 閲覧） | `[文書]` learn.microsoft.com、`[ソース]` `CookiePolicyOptions.cs` / `ResponseCookiesWrapper.cs` |

### 1.2 実測を行わなかった理由

- cookie-sentinel は公開から約 2 か月のパッケージ（初版 2026-10-13 `[文書]`）で、第三者コードの実行は今回の調査環境の方針として避けた。代わりに tarball を展開してソースを全読した。
- ZAP はルールのソースが短く、判定条件をソースで直接確認できた。
- ブラウザの受理・送信の実測は、比較環境の整備が前提になるため #12（ブラウザ比較）・#11（観測アダプター）の範囲とした。

> TODO(実測): cookie-sentinel を隔離環境で実行し、6.2 に挙げた「ソースからの推論」を検証する。

---

## 2. 比較表

凡例: ◯=あり / △=限定的 / ✕=なし / —=対象外。セル内の根拠タグは 3 章の個別メモに対応します。

| 観点 | cookie-sentinel | ZAP Passive Scan | DevTools（Chrome / Firefox） | Cookie系拡張 | ASP.NET Core Cookie Policy |
|---|---|---|---|---|---|
| **性格** | 診断（発行時の属性） | 診断（発行時の属性） | 観測・手動編集 | 観測・手動編集 | **強制**（発行前に書き換え） |
| **診断ルール** | 20 ルール | Cookie系 5 ルール | 「問題のあるCookie」表示（Chrome） | ✕ | ✕（診断ではなく最小ポリシーの適用） |
| **収集手段** | HTTP取得（リダイレクト各ホップ）、クロール、ログイン手順、オフライン入力、Playwright/Puppeteer | プロキシ／スパイダーを通過した応答 | ブラウザのCookieストアとネットワーク層 | `chrome.cookies` API | アプリ内 `IResponseCookies` のラップ |
| **証拠レベル** | 発行（＋ブラウザモードは保存済みCookieの読み出し） | 発行 | **受理・保存・送信を実測可能** | 保存（＋変更イベント） | 発行前 |
| **Cookie値の扱い** | 値を読む（JWT/メール検出）。JSON出力に生の `Set-Cookie` | アラートは名前中心（詳細未読）。プロキシ履歴には通信全体が残る | 値を表示・編集 | 値を表示・編集・エクスポート | 値はフックに渡る（書き換え可） |
| **ライフサイクル** | ✕（削除Cookieはスキップ） | ✕（失効Cookieはスキップ） | △ 手動で前後比較 | △ `onChanged` の `cause` で変更理由を取得可 | △ `OnDeleteCookie` フック |
| **用途の扱い** | 名前の正規表現で「session-like」を推定 | 区別なし（全Cookie一律） | ✕ | ✕ | `IsEssential`（同意要否）のみ |
| **設定／抑制** | JSON設定。ルール別重大度（`off` 可）、allowlist（rule/cookie/url の glob＋reason） | `rules.cookie.ignorelist`（Cookie名のカンマ区切り）、ルール別 WARN/IGNORE/FAIL、閾値 | フィルタ（名前・値） | — | コードで設定 |
| **レポート** | text / JSON / SARIF 2.1.0 / Markdown | HTML / Markdown / XML / JSON | UI のみ | UI・エクスポート | アプリログ |
| **CI** | `--fail-on`、終了コード 0/1/2、composite Action | Baseline Scan（終了コード 0/1/2/3） | ✕（CDP 経由で自作は可能） | ✕ | — |
| **退行検知（差分）** | ✕ | ✕ | ✕ | ✕ | ✕ |
| **導入方法** | `npx` / npm / Action | Docker・デスクトップ・Automation | ブラウザ同梱 | ストアからインストール | NuGet／フレームワーク同梱 |
| **ライセンス** | MIT | Apache-2.0 | —（Chromium/Firefox） | Cookie-Editor は GPL-3.0 | MIT |

---

## 3. 個別メモ

### 3.1 cookie-sentinel（MrLouisWright/cookie-sentinel, npm 1.1.1）

**何をするか** `[文書]`
- URL を取得し、リダイレクトの各ホップの `Set-Cookie` を集めて監査する。ファイル／標準入力の生 `Set-Cookie` 行もオフラインで監査できる。
- CLI・ライブラリ（ESM/CJS）・GitHub Action。Node.js 18+、ランタイム依存ゼロ。Playwright / Puppeteer は任意の peer dependency。

**診断ルール（README のルール表、20 件）** `[文書]`

| 区分 | ルールID |
|---|---|
| Secure / 平文 | `missing-secure`, `cookie-over-http` |
| HttpOnly | `missing-httponly`（session-like な名前のみ） |
| SameSite | `samesite-missing`, `samesite-none`, `samesite-none-insecure`, `samesite-invalid` |
| Prefix | `host-prefix`, `secure-prefix`（大文字小文字の不一致も検出） |
| スコープ | `broad-domain`, `domain-mismatch`, `broad-path` |
| 寿命・サイズ | `long-expiry`, `large-cookie` |
| 値の内容 | `sensitive-jwt`, `jwt-alg-none`, `sensitive-email` |
| 重複 | `duplicate-cookie`（同一応答内の重複、異なる Domain/Path での同名＝cookie tossing の指摘） |
| Partitioned | `partitioned-insecure`, `partitioned-misuse` |

**判定の作り** `[ソース]`
- 既定の閾値: `maxAgeDays: 400` / `sessionMaxAgeDays: 30` / `largeBytes: 3072`（`src/index.js` の `DEFAULTS`）。
- 「session-like」は Cookie 名の正規表現（`sess`, `auth`, `token`, `jwt`, `^phpsessid$` など）で決まり、重大度が切り替わる。`csrf` / `xsrf` は除外。
- **削除Cookie（寿命が 0 以下）は `isDeletion` で早期 `continue` し、どのルールにもかからない**（`src/rules.js`）。
- パーサーは「`=` のない Cookie」を `null` として捨てる（コメント: *nameless cookies are ignored here*）。
- TLD 判定は「`.` を含まない Domain」のみ。Public Suffix List は使っていない。
- `__Http-` / `__Host-Http-` プレフィックスの判定はない。

**Cookie値の扱い** `[ソース]`
- `sensitive-jwt` / `sensitive-email` のため値をデコードして検査する。
- レポートオブジェクトの `cookies[].setCookie` と `findings[].setCookie` に **生の `Set-Cookie` 文字列（値を含む）** が入る。`formatJson` はレポート全体を出力するため、JSON 出力には値が含まれる。
- text / Markdown / SARIF は `setCookie` を出力しない。ただし JWT の claim 名（最大 8 個）はメッセージ文に入る。

**ブラウザ連携** `[ソース]`
- ヘッドレスブラウザでページを開き、`context.cookies()`（または `page.cookies()`）と `document.cookie` を読み、**疑似的な `Set-Cookie` 文字列に組み立て直して**同じルールにかける。
- 組み立てに使う属性は Domain / Path / Expires / HttpOnly / Secure / SameSite。Partitioned やパーティションキーは扱っていない。

**設定・抑制／レポート／CI** `[文書]`
- `.cookie-sentinel.json`: `severity`（`"off"` 可）、`allow`（`rule` / `cookie` の glob と `reason`）、`sessionPatterns`、`login`、`crawl`、`browser`。
- 出力: text / JSON / SARIF / Markdown。終了コード: `0` 合格、`1` `--fail-on` 以上の検出、`2` 使い方の誤り・全ターゲット取得失敗。
- composite GitHub Action（job summary への Markdown 出力、SARIF 出力）。

**分類** `[文書]` Open Cookie Database のスナップショットを同梱し、first/third-party と tracking/essential をオフライン分類する。

### 3.2 OWASP ZAP Passive Scan Rules

**Cookie系ルール** `[文書]`（Alert ID・リスク・CWE は zaproxy.org の alert tags / alerts 一覧）

| Alert ID | 名称 | リスク | CWE |
|---|---|---|---|
| 10010 | Cookie No HttpOnly Flag | Low | 1004 |
| 10011 | Cookie Without Secure Flag | Low | 614 |
| 10054-1 / -2 / -3 | Cookie without SameSite Attribute / with SameSite Attribute None / with Invalid SameSite Attribute | Low | 1275 |
| 90033 | Loosely Scoped Cookie | Informational | 565 |
| 10029 | Cookie Poisoning（ユーザー入力が Cookie 値を制御できる） | — | — |

**判定条件** `[ソース]`（`CookieSecureFlagScanRule` / `CookieHttpOnlyScanRule` / `CookieSameSiteScanRule` / `CookieLooselyScopedScanRule`）
- Secure: **リクエストが HTTPS のときだけ**検査。HttpOnly: スキームを問わず全Cookieを検査（用途の区別なし）。
- Secure / HttpOnly / SameSite の 3 ルールは、`CookieUtils.isExpired(...)` が真の Cookie を**スキップ**（＝削除Cookieは対象外）。
- 4 ルールとも `rules.cookie.ignorelist` に**完全一致**する Cookie 名をスキップ。
- SameSite: 属性なし → 10054-1、`None` → 10054-2（**アラート閾値 HIGH では出さない**）、Strict/Lax/None 以外 → 10054-3。
- Loosely Scoped: Domain がオリジンのホストと同一なら対象外、**上位ドメイン**なら検出。コメントは RFC 6265 §4.1.2.3 準拠を明記。
- `Set-Cookie2` も読む。

**設定・抑制／CI** `[文書]`
- `rules.cookie.ignorelist`: Cookie 名のカンマ区切り。Cookie 関連の検査で無視される。
- Baseline Scan: 既定 1 分スパイダー＋パッシブスキャンのみ。設定ファイルでルールごとに WARN / IGNORE / FAIL。終了コード 0（成功）/ 1（FAIL あり）/ 2（WARN のみ）/ 3（その他の失敗）。出力は HTML / Markdown / XML / JSON。

**補足** `[文書]` zaproxy.org の統計ページ（highest false positives last month）で「Cookie without SameSite Attribute」が 1 位に挙がっている（検索結果のスニペットで確認。ページ本体の集計条件は未読）。

### 3.3 ブラウザ DevTools と CDP

**Chrome DevTools（Application > Cookies）** `[文書]`
- 列: Name / Value / Domain / Path / Expires・Max-Age / Size / HttpOnly / Secure / SameSite / Partition Key / Priority。
- フィルタは Name・Value のみ。Size 以外は編集可。**Only show cookies with an issue** で問題のある Cookie に絞れる。
- Network パネルのリクエストごとの Cookies タブで Cookie を確認できる。

**Chrome DevTools Protocol（Network ドメイン）** `[文書]`
受理と送信それぞれについて、**ブラウザ自身が理由つきで報告する**。これが「受理・保存」「送信」の一次証拠になる。

- `Network.responseReceivedExtraInfo.blockedCookies`: 応答から**保存されなかった** Cookie と理由。
  `SetCookieBlockedReason` の許容値:
  `SecureOnly`, `SameSiteStrict`, `SameSiteLax`, `SameSiteUnspecifiedTreatedAsLax`, `SameSiteNoneInsecure`, `UserPreferences`, `ThirdPartyPhaseout`, `SyntaxError`, `SchemeNotSupported`, `OverwriteSecure`, `InvalidDomain`, `InvalidPrefix`, `UnknownError`, `SchemefulSameSiteStrict`, `SchemefulSameSiteLax`, `SchemefulSameSiteUnspecifiedTreatedAsLax`, `NameValuePairExceedsMaxSize`, `DisallowedCharacter`, `NoCookieContent`
- `Network.requestWillBeSentExtraInfo.associatedCookies`: リクエストに関連する Cookie（送ったものと**送らなかったもの**の両方。後者は `blockedReasons` つき）。
  `CookieBlockedReason` の許容値:
  `SecureOnly`, `NotOnPath`, `DomainMismatch`, `SameSiteStrict`, `SameSiteLax`, `SameSiteUnspecifiedTreatedAsLax`, `SameSiteNoneInsecure`, `UserPreferences`, `ThirdPartyPhaseout`, `UnknownError`, `SchemefulSameSiteStrict`, `SchemefulSameSiteLax`, `SchemefulSameSiteUnspecifiedTreatedAsLax`, `NameValuePairExceedsMaxSize`, `PortMismatch`, `SchemeMismatch`, `AnonymousContext`
- `responseReceivedExtraInfo.cookiePartitionKey`: その応答の Partitioned Cookie の保存に使うキー。
- これらの型・イベントは CDP 上で Experimental 表示。

**Firefox Storage Inspector** `[文書]`
- 列: Name / Value / Domain / Path / Expires・Max-Age / Size / HttpOnly / Secure / SameSite / **Last accessed / Created / HostOnly**（一部は既定で非表示）。
- 追加・編集・削除（ドメイン単位、セッションCookieのみ、など）。

### 3.4 Cookie系ブラウザ拡張

- 代表例の Cookie-Editor は現在タブの Cookie の作成・編集・削除を行う拡張。ライセンスは **GPL-3.0** `[文書]`。
- 拡張が使う `chrome.cookies` API `[文書]`:
  - `Cookie` 型: `name`, `value`, `domain`, `hostOnly`, `path`, `secure`, `httpOnly`, `sameSite`（`no_restriction` / `lax` / `strict` / `unspecified`）, `session`, `expirationDate`, `storeId`, `partitionKey`。
  - `onChanged` の `cause`: `explicit` / `expired` / `expired_overwrite` / `evicted` / `overwrite`。
    **上書きは 2 段階**（既存を `overwrite` で削除通知 → 新しい Cookie を `explicit` で通知）。
  - 権限: `"cookies"` とホスト権限が必要。
- WSTG-SESS-02 はツール例として ZAP・Burp Suite のほか EditThisCookie などの拡張を挙げている `[文書]`。

### 3.5 ASP.NET Core Cookie Policy Middleware

**性格** `[文書]` `UseCookiePolicy` が Cookie 処理のグローバルな特性を制御し、追加・削除時のハンドラーにフックする。Cookie を書くミドルウェア（認証など）より前に置く。

**オプションと既定値** `[ソース]`（`CookiePolicyOptions.cs`）

| プロパティ | 既定値 |
|---|---|
| `MinimumSameSitePolicy` | `SameSiteMode.Unspecified` |
| `HttpOnly` | `HttpOnlyPolicy.None` |
| `Secure` | `CookieSecurePolicy.None` |
| `ConsentCookie` | 名前 `.AspNet.Consent`、365 日、`IsEssential = true` |
| `CheckConsentNeeded` / `OnAppendCookie` / `OnDeleteCookie` | 未設定 |

**適用の仕方** `[ソース]`（`ResponseCookiesWrapper.cs`）
- `IResponseCookies` をラップし、`Append` / `Delete` の直前にポリシーを適用する。
- **引き上げのみ**: Secure が不足なら付ける（`SameAsRequest` は HTTPS のときだけ。コメント: *Never downgrade a cookie*）、SameSite が最小値未満なら引き上げ、HttpOnly を付ける。引き上げた事実はログに出す（`CookieUpgradedToSecure` など）。
- 同意が必要で未同意かつ `IsEssential` でない Cookie は発行を抑止し、ログに残す。
- `OnAppendCookie` / `OnDeleteCookie` では名前・値・発行可否まで書き換えられる。

**文書間の食い違い** `[文書]` vs `[ソース]`
- 「Use cookie authentication without ASP.NET Core Identity」のページは `MinimumSameSitePolicy` の既定値を `SameSiteMode.Lax` と説明している。
- 一方、SameSite のページは 3.0 以降に既定値が `Lax` から `-1`（Unspecified 相当）へ変わった API として挙げ、ソースも `Unspecified`。
- → **ソースを正とする**。文書だけで仕様を決めない、という教訓の実例。

---

## 4. 学んだ点（製品仕様への示唆）

以下はすべて `[解釈]` です。

1. **削除Cookieは誰も見ていない。** cookie-sentinel も ZAP も失効Cookieをスキップする。「削除時の Domain/Path が発行時と一致しておらず、実際には消えていない」という不整合は既存ツールの死角で、ライフサイクル検証（#8）の中核にできる。
2. **用途を名前で推定すると、誤検知と見逃しの両方が出る。** ZAP は全Cookieに HttpOnly を求め、cookie-sentinel は名前の正規表現に頼る。用途を**宣言**させ、未宣言は UNKNOWN にするほうが、判定の根拠を説明しやすい。ZAP の統計で SameSite ルールが誤検知上位にある点も、この方向を支持する材料。
3. **「ブラウザは拒否する」は発行時点の情報だけでは断定できない。** cookie-sentinel のメッセージには *browsers reject it* のような断定があるが、根拠は静的ルール。実際の受理はブラウザ・版・コンテキストに依存する（[02 の 9 章](./02-cookie-spec-and-browser-behavior.md)）。CDP の `SetCookieBlockedReason` のような**ブラウザ自身の報告**と、仕様からの**予測**は別の主張として扱う。
4. **Cookie値を出力に入れない設計は差別化になる。** 競合の JSON には生の `Set-Cookie` が入る。CI のアーティファクトやログに認証情報が残る経路になりうる。
5. **抑制には「理由」を必須にする。** cookie-sentinel の `allow[].reason` は良い設計。ZAP の名前だけの ignorelist は、なぜ無視しているかが残らない。
6. **強制と診断は分ける。** ASP.NET Core は「引き上げのみ・ログに残す」という保守的な強制。ロードマップの「属性の自動変更は初期対象外／Report-only 優先」と整合する。将来強制を足す場合も「引き下げない」「変更をログに出す」は踏襲したい。
7. **ブラウザ観測アダプターのデータモデルは CDP と `chrome.cookies` を下敷きにできる。** `blockedReasons` の列挙値と `onChanged.cause` は、受理・送信・ライフサイクルの語彙としてそのまま参考になる。
8. **SARIF と終了コードの慣習は合わせる。** 0/1/2 の終了コード、SARIF 2.1.0、Markdown の job summary は利用者の期待値になっている。

---

## 5. ライセンス・帰属の確認

| 対象 | ライセンス | 確認方法 | 再利用方針（`[解釈]`） |
|---|---|---|---|
| cookie-sentinel | MIT | `[文書]` npm metadata / LICENSE | 設計の参考に留める。コードは写さない（Rust で独自実装） |
| ZAP（zap-extensions） | Apache-2.0 | `[ソース]` ファイルヘッダー | 判定条件の参考に留める。Alert ID / CWE の対応は相互参照として記載可 |
| ASP.NET Core | MIT | `[ソース]` ファイルヘッダー | 設計の参考 |
| Cookie-Editor | GPL-3.0 | `[文書]` addons.mozilla.org ほか | **コード再利用不可**（本プロジェクトのライセンスが未定のため、コピーレフトの混入を避ける） |
| Open Cookie Database | Apache-2.0 | `[文書]` GitHub リポジトリの表示 | 使う場合は NOTICE と帰属表示を付ける |

**帰属表示の食い違いの実例** `[ソース]` / `[文書]`
- cookie-sentinel 同梱の `data/ocdb.json` はメタデータに `license: "MIT"` と記載している。
- 上流の jkwakman/Open-Cookie-Database の GitHub 表示は **Apache-2.0**。
- どちらが正しいかの最終確認（上流の LICENSE 本文）は未実施。→ 第三者データを同梱する場合は、**上流の LICENSE を自分で確認して記録する**。

> 本節は法的助言ではありません。ライセンスの最終判断は #1 の「実装前にライセンスと公開方針を決定する」で行います。

---

## 6. 未解決点・TODO

### 6.1 未確認のまま残したもの
- ZAP の `CookieUtils`（`isExpired` / `getSetCookiePlusName` / ignorelist の読み込み）の実装は未読。アラートの evidence に値が含まれるかは未確認。
- ZAP 10029（Cookie Poisoning）のリスク値・CWE は未確認。
- Chrome DevTools の「blocked cookies の理由表示」UI の文書は未読（CDP 側で列挙値は確認済み）。
- Firefox の受理・送信理由を取れる自動化 API（WebDriver BiDi 等）の有無は未調査。Safari も同様。
- Open Cookie Database の LICENSE 本文。

### 6.2 ソースからの推論で、実測が必要なもの（すべて `[解釈]`）
- cookie-sentinel のブラウザモードは `document.cookie` 由来の観測を**属性なしの Cookie** として同じルールにかけている。`document.cookie` は名前と値しか返さないため、実際には Secure や SameSite が付いている Cookie でも「属性なし」として検出されうる。
- 作者サイトの紹介文には「未宣言の Cookie が出たら CI を落とす」とあるが、npm 1.1.1 の `src/` と `bin/` を `declared|undeclared|baseline|diff` で検索した範囲では該当実装を確認できなかった（未実装か、別名で実装されているかは不明）。
- TLD 判定が「`.` を含まない」だけなので、`co.uk` や `github.io` のような public suffix への Domain 指定は `broad-domain` の通常扱いになるはず。

### 6.3 仕様側に持ち越す判断
- プロジェクト名: 「Cookie Inspector」は既存のブラウザ拡張・CLI に同名／類似名が複数ある（検索で Chrome 拡張、Firefox アドオン、GitHub リポジトリを確認）。crates.io / npm / JetBrains Marketplace での名前の空きと識別性は公開前に確認する。
- 追加の調査候補（今回の対象外）: Mozilla HTTP Observatory の Cookie テスト、Playwright/Puppeteer の Cookie API、WebDriver BiDi の storage モジュール。

---

## 7. 参照リンク

**cookie-sentinel**
- npm: https://www.npmjs.com/package/cookie-sentinel
- GitHub: https://github.com/MrLouisWright/cookie-sentinel
- 作者サイトの紹介: https://www.wrightwebsites.co/open-source/cookie-sentinel

**OWASP ZAP**
- Passive Scan Rules: https://www.zaproxy.org/docs/desktop/addons/passive-scan-rules
- Alert tags（WSTG-SESS-02）: https://www.zaproxy.org/alerttags/wstg-v42-sess-02
- 10054: https://www.zaproxy.org/docs/alerts/10054
- Rule configuration（`rules.cookie.ignorelist`）: https://www.zaproxy.org/docs/desktop/ui/dialogs/options/ruleconfig/
- Baseline Scan: https://www.zaproxy.org/docs/docker/baseline-scan/
- 誤検知統計: https://www.zaproxy.org/docs/statistics/highest-false-positives-last-month
- ソース: https://github.com/zaproxy/zap-extensions/tree/main/addOns/pscanrules/src/main/java/org/zaproxy/zap/extension/pscanrules

**ブラウザ**
- Chrome DevTools Cookies: https://developer.chrome.com/docs/devtools/application/cookies
- CDP Network ドメイン: https://chromedevtools.github.io/devtools-protocol/tot/Network/
- `chrome.cookies` API: https://developer.chrome.com/docs/extensions/reference/api/cookies
- Firefox Storage Inspector（Cookies）: https://source.firefox.dev/docs/devtools-user/storage_inspector/cookies/index.html
- Cookie-Editor: https://github.com/Moustachauve/cookie-editor

**ASP.NET Core**
- CookiePolicyOptions（API）: https://learn.microsoft.com/dotnet/api/microsoft.aspnetcore.builder.cookiepolicyoptions
- Cookie 認証（Cookie Policy Middleware の説明）: https://learn.microsoft.com/aspnet/core/security/authentication/cookie
- SameSite: https://learn.microsoft.com/aspnet/core/security/samesite
- ソース: https://github.com/dotnet/aspnetcore/blob/main/src/Security/CookiePolicy/src/CookiePolicyOptions.cs ／ https://github.com/dotnet/aspnetcore/blob/main/src/Security/CookiePolicy/src/ResponseCookiesWrapper.cs

**その他**
- Open Cookie Database: https://github.com/jkwakman/Open-Cookie-Database
- WSTG-SESS-02: https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/06-Session_Management_Testing/02-Testing_for_Cookies_Attributes/
