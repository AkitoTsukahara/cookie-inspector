# 02. Cookie仕様・ブラウザ実装・OWASP資料の整理（Issue #2 / 段階 02/12）

- 調査日: 2026-12-30（JST）
- 対応Issue: [#2 Cookie仕様・脅威モデル・観測範囲を整理する](https://github.com/AkitoTsukahara/cookie-inspector/issues/2)（親: [#1](https://github.com/AkitoTsukahara/cookie-inspector/issues/1)）
- 関連成果物: [`THREAT_MODEL.md`](../development/THREAT_MODEL.md)（脅威モデル・証拠レベル・UNKNOWN・仕様とブラウザ差の扱い）

## 要点（3行）

1. 現行の基準仕様は **rfc6265bis-22**（RFC 6265 の後継。2026-12-30 時点で RFC Editor の最終レビュー中、RFC 番号は未付与）。`Partitioned` と `__Http-` 系プレフィックスは**この文書の外**にある。
2. `Set-Cookie` は属性つきで「保存を依頼」し、`Cookie` は**名前と値だけ**を返す。サーバーは受け取った Cookie がどの属性・どのスコープで保存されたものか区別できない。これが Cookie Tossing の根。
3. 「属性なし SameSite は Lax」「SameSite=None には Secure が必須」は**全ブラウザ共通ではない**（MDN 互換性データで Safari は非対応）。発行時の属性から受理・送信を断定しない根拠になる。

---

## 0. 読み方

- `[仕様]` = 仕様書に書かれていること（節番号つき）。`[文書]` = 公式ドキュメントに書かれていること。`[解釈]` = 調査者の推論。
- 仕様書の確認は、長文のため要約取得を介しています。**節番号・手順番号は取得結果に基づきますが、全節の逐語照合は未実施です。§5.7 手順 21 はレビュー時に原文を確認しました。** 実装時（#4, #7）に該当節を原文で再確認してください。
- 取得の分割境界に当たり確認できなかった箇所は、その旨を明記しています。

## 1. 対象文書と現在の状態

| 文書 | 状態（2026-12-30 確認） | 位置づけ |
|---|---|---|
| RFC 6265（2011） | 現行 RFC | 法的には現行の標準。SameSite・Prefix は含まない |
| draft-ietf-httpbis-rfc6265bis-**22**（2025-12-01） | IESG: RFC Ed Queue ／ RFC Editor: In Final Review。RFC 番号なし | **本プロジェクトの基準仕様**。RFC 6265 を obsolete する予定 |
| draft-ietf-httpbis-layered-cookies-02（2026-05-21） | Expired（httpbis の WG 文書） | `__Http-` / `__Host-Http-` を定義。6265 と 6265bis を置き換える構想 |
| draft-cutler-httpbis-partitioned-cookies-01 | 個人ドラフト | `Partitioned`（CHIPS）の定義元として MDN が参照 |
| OWASP Session Management Cheat Sheet | 随時更新 | 推奨値の根拠 |
| OWASP WSTG v4.2 WSTG-SESS-02 | stable は v4.2 にリダイレクト | テスト観点の根拠 |
| OWASP ASVS 5.0.0 V3.3 Cookie Setup | 5.0.0 | 要件レベル（L1〜L3）の根拠 |

rfc6265bis が置き換える先行ドラフト `[文書]`: cookie-prefixes、cookie-same-site、cookie-alone（Leave Secure Cookies Alone）、omnomnom。

## 2. Set-Cookie ヘッダーと Cookie ヘッダーの違い

| | `Set-Cookie`（応答） | `Cookie`（リクエスト） |
|---|---|---|
| 構文 `[仕様]` | §4.1.1 `set-cookie-string` | §4.2.1 `cookie-string`（`cookie-pair *( ";" SP cookie-pair )`） |
| 載るもの | 名前・値・属性 | **名前と値だけ** |
| 属性 | Expires / Max-Age / Domain / Path / Secure / HttpOnly / SameSite | 返らない（§4.2.2: *the cookie attributes are not returned*） |
| 意味 | UA への**保存の依頼**。UA は無視してよい（§5.3） | UA が**送ると決めた** Cookie の列 |

`[解釈]` 診断にとっての帰結:
- `Set-Cookie` を見ただけでは「保存された」とは言えない（§5.7 に拒否条件が多数ある）。
- `Cookie` を見ただけでは「どの `Set-Cookie` に由来するか」「どの Domain/Path で保存されていたか」は分からない。同名 Cookie が複数届くこともある。
- したがって「発行」「受理・保存」「送信」は**別々に観測すべき事実**で、`THREAT_MODEL.md` の証拠レベルに対応する。

**Cookie ヘッダーの並び順** `[仕様]` §5.8.3 手順 4: パスが長い Cookie を先に、同じ長さなら creation-time が早いものを先に（SHOULD）。従わない UA もあるとの注記つき。

## 3. Site と Origin

| 概念 | 構成 | Cookie との関係 |
|---|---|---|
| Origin | scheme + host + port | Cookie は origin 単位では分離**されない** |
| Site | scheme + registrable domain（eTLD+1） | SameSite の判定単位 |
| Cookie のスコープ | host（または Domain 属性の domain-match）+ path（+ secure） | 保存・送信の判定単位 |

- `[仕様]` §5.2: 2 つの origin が same-site かどうかは [SAMESITE]（HTML Living Standard の *same site*）の基準による。§4.1.2.7 の例は「scheme と registered domain」の組で説明している。
- `[仕様]` §2.3: public suffix と registrable domain を定義。§8.9 に Public Suffix List の考慮事項。
- `[仕様]` §8.5 Weak Confidentiality: **ポートによる分離はない／スキームによる分離はない／パスによる分離も保証されない**（`document.cookie` 等で別パスの Cookie に届きうる）。
- `[文書]` MDN 互換性データ: SameSite の判定に scheme を含める挙動（schemeful）は Chrome 91・Edge 91。Firefox は 79 で実装済みだが既定で無効、Safari は非対応（9 章）。

`[解釈]` 「same-origin なら安全」「same-site なら同一オリジン」という混同が設定ミスの典型。`a.example.com` と `b.example.com` は cross-origin だが same-site で、互いに `Domain=example.com` の Cookie を書ける。

## 4. 属性と保存アルゴリズム

### 4.1 各属性

| 属性 | 仕様上の要点 `[仕様]` | 相互作用・注意 |
|---|---|---|
| `Secure` | §5.7 手順 12–13: 非セキュアな接続から secure-only の Cookie は設定不可 | `SameSite=None`、Prefix、`Partitioned` の前提条件になる |
| `HttpOnly` | 手順 14–15: 非 HTTP API から http-only は設定不可。手順 23.2: 非 HTTP API は既存の HttpOnly Cookie を上書き不可 | 送信は止めない（XSS からの**読み取り**を防ぐだけ） |
| `Domain` | §5.6.3: 先頭の `.` を 1 つ除去し小文字化。手順 9: public suffix は拒否（request-host と同一なら host-only 扱い）。手順 10: request-host と domain-match しなければ無視。指定すると host-only-flag が false | 省略時だけ host-only になる。**`Domain=自ホスト` でも全サブドメインに広がる** |
| `Path` | §5.6.4: 空または `/` 始まりでなければ default-path | §8.5 / §8.6: 機密性・完全性の境界にならない |
| `Expires` / `Max-Age` | 手順 6: **Max-Age が優先**。§5.5: UA は寿命上限を設ける（MUST）、上限は 400 日を超えないこと（SHOULD NOT）、超過分は**上限まで短縮**（MUST） | Max-Age が 0 以下 → 表現可能な最も早い日時（＝即時失効） |
| `SameSite` | §4.1.2.7 / §5.6.7。値は大文字小文字を区別せず判定。**不明な値と属性なしは `Default`**（手順 17）。`None` で secure-only でなければ無視（手順 19） | `Default` は Lax 相当。§5.6.7.2 の Lax-Allowing-Unsafe（作成から 2 分以内など）は UA が適用して**よい**緩和 |

サイズと文字 `[仕様]`: 名前＋値が 4096 オクテット超なら全体を無視（§5.6 手順 5 / §5.7 手順 4）。属性値が 1024 オクテット超なら**その属性だけ**無視。CTL 文字（HTAB を除く）を含めば無視。名前も値も空なら無視（手順 2）。

### 4.2 Storage Model（§5.7）の要約

`Set-Cookie` を受けた UA が保存するまでの手順。**どこで落ちても「発行したが保存されない」になる**。

| 手順 | 内容 |
|---|---|
| 1 | UA は Cookie を全体として無視してよい（§5.3） |
| 2–4 | 名前・値とも空／CTL 文字／4096 オクテット超 → 無視 |
| 5–6 | 作成時刻の設定、寿命の決定（Max-Age 優先） |
| 7–10 | Domain の処理（public suffix の拒否、domain-match、host-only-flag） |
| 11 | Path（1024 以下の最後の値、なければ default-path） |
| 12–13 | Secure。非セキュア接続からの secure-only は無視 |
| 14–15 | HttpOnly。非 HTTP API からの http-only は無視 |
| 16 | 非セキュア接続から、既存の secure-only Cookie と同名・domain-match・パス条件を満たす Cookie は設定不可（Leave Secure Cookies Alone） |
| 17–19 | SameSite。`None` 以外は cross-site コンテキストからの設定に制限。`None` で Secure なしは無視 |
| 20 | 名前が `__Secure-` で始まる（大文字小文字を区別しない）のに secure-only でなければ無視 |
| 21 | `__Host-`（大小文字を区別しない）は secure-only と host-only がともに真で、Path 属性があり実効パスが `/` の場合のみ次へ進む。Path 省略では満たさない |
| 22 | 名前が空で値が `__Secure-` / `__Host-` で始まる → 無視（nameless による Prefix 偽装の防止） |
| 23 | 同じ name・domain・host-only-flag・path の既存 Cookie があれば置換。creation-time は**既存のものを引き継ぐ** |
| 24 | 保存 |

### 4.3 Retrieval（§5.8.3）— 送信の条件

`[仕様]` 次をすべて満たす Cookie が `Cookie` ヘッダーに入る。
- host-only-flag が true ならホスト完全一致、false なら domain-match（かつ public suffix でない）
- path-match
- secure-only-flag が true なら secure な接続
- http-only-flag が true なら HTTP の retrieval のみ
- same-site-flag が `None` でなく cross-site の retrieval なら除外。ただし HTTP の retrieval・flag が `Lax` または `Default`・安全なメソッド・対象がトップレベル（またはアクティブ）の閲覧コンテキスト、をすべて満たす場合は送る

名前が空の Cookie は、名前と `=` を出さず**値だけ**をシリアライズする。

## 5. Cookie Name Prefix

| Prefix | 条件 | 定義元 | 対応ブラウザ `[文書]`（MDN 互換性データ） |
|---|---|---|---|
| `__Secure-` | Secure | rfc6265bis §4.1.3.1 | Chrome 49 / Edge 79 / Firefox 50 / Safari 13 |
| `__Host-` | Secure、`Path=/`、Domain なし | rfc6265bis §4.1.3.2 | 同上 |
| `__Http-` | Secure、HttpOnly（`Set-Cookie` でのみ設定可） | layered-cookies §4.1.3.3 | Chrome 140 / Edge 140 / Firefox 143 / **Safari 非対応** |
| `__Host-Http-` | `__Host-` の条件＋HttpOnly | layered-cookies §4.1.3.4 | 同上 |

注意点:
- `[仕様]` **大文字小文字**: サーバー向けの §4.1.3 は *case-sensitive match*、UA 向けの §5.4 は *MUST match cookie name prefixes case-insensitively*。→ `__host-x` のような名前は、UA が Prefix として検査する一方で、サーバー側の実装が Prefix と認識しない可能性がある。
- `[文書]` MDN: Prefix 非対応のブラウザでは保証が得られず、Prefix つき Cookie は常に受け入れられる。
- `[解釈]` Prefix は「**ブラウザが検査した**」ことを名前に埋め込む仕組みなので、サーバーが名前を正規化（空白除去・デコード）してから読むと保証が崩れる（8 章）。

## 6. Partitioned（CHIPS）

- `[仕様]` rfc6265bis-22 には `Partitioned` 属性の定義が**ない**。§9.3.2 の Cookie Attributes レジストリも Domain / Expires / HttpOnly / Max-Age / Path / SameSite / Secure のみ。§7.1 は「UA が first-party コンテキストで Cookie を分割することがある」と述べるに留まる。
- `[文書]` MDN: `Partitioned` は partitioned storage への保存を示し、**`Secure` が必須**。`__Host-` の併用を推奨。例示は `SameSite=None; Secure; Path=/; Partitioned`。`SameSite=None` を必須とは明記していない。
- `[文書]` MDN: パーティションキーはトップレベルページの「scheme を含む site」に基づく。定義元は draft-cutler-httpbis-partitioned-cookies-01 §2.1。
- `[文書]` 対応: Chrome 114 / Edge 114 / Firefox 141 / Safari 26.2。
- `[文書]` CDP: `CookiePartitionKey` は `topLevelSite` と `hasCrossSiteAncestor` を持つ。

`[解釈]` 診断上は、(1) 一意性のキーにパーティションが加わる（同名・同 Domain・同 Path でも別 Cookie）、(2) 発行側の `Set-Cookie` からはパーティションキーが分からない（トップレベルサイトは観測コンテキスト依存）、の 2 点が重要。静的・サーバー側観測では **UNKNOWN** が正しい答えになる。

**第三者Cookieの状況**（背景、二次情報）: Google は 2025 年 4 月 22 日に Chrome の第三者Cookie の扱いを現状維持とし、独立した選択プロンプトも導入しないと表明、同年 10 月に Privacy Sandbox の主要 API を終了したと複数の記事が伝えている。WebKit の文書は ITP が既定で第三者Cookieをすべてブロックすると説明している `[文書]`。→ `SameSite=None` の Cookie が実際に送られるかは**ブラウザとユーザー設定に依存**する。

## 7. 失効・上書き・立ち退き

**失効（削除）**
- `[仕様]` 削除専用の構文はない。期限を過去にした `Set-Cookie` で**上書き**する。§5.7 手順 23 の一意性キーは **name・domain・host-only-flag・path**。
- `[解釈]` したがって、削除用の `Set-Cookie` が発行時と**同じ Domain（の有無）・Path** を持たないと、別の Cookie を作って即失効させるだけで、元の Cookie は残る。Partitioned ではパーティションも一致が要る。
- `[文書]` OWASP Cheat Sheet: 失効時は値を空にし期限を過去にしてクライアント側でも消す。ただし**サーバー側での無効化が本体**で、Cookie を消すだけでは盗まれた ID は無効にならない。ログアウト時の `Clear-Site-Data` を推奨。

**上書き**
- `[仕様]` 置換時、creation-time は既存 Cookie のものを引き継ぐ（手順 23.3）。→ 並び順（§5.8.3）に影響する。
- `[仕様]` 非セキュア接続からは既存の Secure Cookie を上書きできない（手順 16）。非 HTTP API からは既存の HttpOnly Cookie を上書きできない（手順 23.2）。
- `[文書]` `chrome.cookies.onChanged`: 上書きは「`overwrite` で削除 → `explicit` で追加」の 2 イベントとして観測される。

**立ち退き（eviction）**
- `[仕様]` §5.7: 期限切れは削除（MUST）。ドメインあたり・全体の上限を超えたら削除してよい（MAY）。優先順は (1) 期限切れ、(2) secure-only でなく同一 domain の Cookie が多いもの、(3) 同一 domain の Cookie が多いもの、(4) すべて。同順位は last-access-time が古い順。
- `[仕様]` §6.1: ドメインあたり 50 個以上、全体 3000 個以上のサポートを推奨（SHOULD）。
- `[仕様]` §8.6: 大量の Cookie を保存させて追い出す攻撃に言及。サーバーは Cookie が保持される前提に依存すべきでない。

**寿命の上限**
- `[仕様]` §5.5: 400 日。超過は拒否ではなく**短縮**。
- `[文書]` Chrome は M104（2022-08）から 400 日上限を適用し、超過分は切り詰める。
- `[文書]` WebKit ITP: スクリプトで作成した Cookie は、ユーザー操作のない状態が 7 日続くと削除。リンク装飾による追跡を検出した場合は 24 時間。CNAME cloaking 等を検出した場合は HTTP 応答で設定した Cookie も 7 日。

## 8. Cookie Tossing（Cookie の完全性の弱さ）

**仕様上の根** `[仕様]` §8.6 Weak Integrity
- 兄弟ドメインからの書き込みを防げない（`foo.site.example` が `Domain=site.example` の Cookie を設定でき、`bar.site.example` に送られる）。
- Path には完全性の保護がない（任意の Path を受け入れる）。
- ネットワーク攻撃者は HTTP 応答に `Set-Cookie` を注入でき、HTTPS サイトの Cookie にも影響しうる。
- 緩和策として暗号化・署名と `__Secure-` プレフィックスに言及（この節に「cookie tossing」という語はない）。

**攻撃の形** `[解釈]`（§5.8.3 の並び順と §4.2.2 からの導出）
1. 攻撃者がサブドメイン（XSS・乗っ取り・ユーザーコンテンツ用ドメイン等）から、標的と同名で `Domain=親ドメイン`、**より長い Path** の Cookie を書く。
2. 標的へのリクエストには同名 Cookie が 2 つ載り、長い Path のほうが先に並ぶ。
3. サーバーは属性を受け取らないので、どちらが自分の発行したものか区別できず、多くの実装は先頭を採用する。
4. セッション固定化、CSRF トークンのすり替え、OAuth フローの乗っ取りにつながる。

**Prefix による緩和と、その回避** `[文書]`
- 研究論文 *Cookie Crumbles: Breaking and Fixing Web Session Integrity*（Squarcina ほか、USENIX Security 2023）は、この攻撃を cookie tossing（shadowing）と呼び、`__Host-` が tossing 対策として 2015 年に提案された経緯を述べたうえで、**nameless cookie（`Set-Cookie: =__Host-…`）で `__Host-` を回避できる**問題を報告した（Chrome・Firefox に CVE-2022-2860 / CVE-2022-40958）。同論文は 12 件の CVE と Cookie 標準の更新を成果に挙げ、上位 13 フレームワーク中 9 つにセッション完全性の脆弱性を見つけたとしている。
- rfc6265bis の手順 22（nameless で Prefix を模倣する値の拒否）と Appendix A の該当項目は、この種の回避への対応。
- PortSwigger Research *Cookie Chaos*（2025）は、Cookie 名の先頭に Unicode 空白を置くと**ブラウザは Prefix と見なさず**、サーバー側フレームワークが空白を除去して `__Host-name` として解釈する、というパーサー差異による回避を報告している。

`[解釈]` 診断への示唆:
- 「`__Host-` を付けているから安全」とは言い切れない。**サーバー側の Cookie パーサーの挙動**まで含めて初めて成立する保証で、本ツールの静的・発行時診断では UNKNOWN の領域が残る。
- 一方で「同名 Cookie を異なる Domain/Path で発行している」「セッション Cookie に Domain 属性がある」「Prefix がない」は発行時点で検出でき、tossing の**攻撃面**として報告できる。

## 9. 仕様とブラウザ実装の差

MDN の Set-Cookie ページの互換性データ（2026-12-30 に表を直接確認）。数字は対応開始バージョン。

| 機能 | Chrome | Edge | Firefox | Safari |
|---|---|---|---|---|
| SameSite 属性 | 51 | 16 | 60 | 13 |
| **属性なしを Lax として扱う** | 80 | 86 | 69（**既定で無効**） | **No** |
| **`SameSite=None` に Secure を要求** | 80 | 86 | 131 | **No** |
| scheme を含む same-site 判定（schemeful） | 91 | 91 | 79（**既定で無効**） | **No** |
| `__Host-` / `__Secure-` | 49 | 79 | 50 | 13 |
| `__Http-` / `__Host-Http-` | 140 | 140 | 143 | **No** |
| `Partitioned` | 114 | 114 | 141 | 26.2 |

`[解釈]`
- rfc6265bis の手順 17–19（Default＝Lax 相当、None には Secure）は、**仕様に書いてあっても全ブラウザが実装しているわけではない**。「SameSite を省略しても Lax になる」「`SameSite=None` で Secure がなければ拒否される」は Chromium 系では成り立つが、Safari では成り立たない。
- Firefox と Safari は、SameSite の既定とは別の仕組み（第三者Cookieのブロック／分割）で cross-site 送信を制限している。**結果として送られないことと、SameSite の規則で送られないことは別**。
- 上表は MDN の互換性データであり、本プロジェクトでの実測ではない。#12 で実測し、差分があれば記録する。

## 10. OWASP の推奨（ポリシー既定値の根拠）

| 項目 | Session Management Cheat Sheet `[文書]` | WSTG-SESS-02（v4.2）`[文書]` | ASVS 5.0.0 V3.3 `[文書]` |
|---|---|---|---|
| Secure | 必須 | HTTPS のみで送信させる | 3.3.1（L1）: Secure。`__Host-` を使わないなら `__Secure-` |
| HttpOnly | 必須（XSS による窃取の防止） | XSS 自体は防がない | 3.3.4（L2）: スクリプトに触らせない値は HttpOnly、`Set-Cookie` でのみ渡す |
| SameSite | セッションは `Strict`（推奨）か `Lax` を**明示**。ブラウザ既定に依存しない。CSRF トークンの代替ではない | `None` は Secure とセット | 3.3.2（L2）: 用途に応じて設定 |
| Domain / Path | Domain は**設定しない**。Path は絞る | 緩い Domain はサブドメインからの窃取につながる | — |
| Prefix | セッション ID に `__Host-` を推奨 | `__Host-` / `__Secure-` を説明 | 3.3.3（L2）: 共有目的でなければ `__Host-` |
| 寿命 | 非永続を基本。期限はサーバー側で強制 | Expires の 3 用途（永続化・寿命制限・削除） | — |
| サイズ | — | — | 3.3.5（L3）: 名前＋値を 4096 バイト以下 |
| 名前 | 既定名（`PHPSESSID` 等）は避ける | — | — |
| ログ | **生のセッション ID を記録しない**。相関にはソルト付きハッシュ | — | — |
| ライフサイクル | 権限レベル変更のたびに ID を再生成 | — | — |

WSTG が示す最も強い設定例: `Set-Cookie: __Host-SID=<session token>; path=/; Secure; HttpOnly; SameSite=Strict`

`[仕様]` rfc6265bis §8.8.1: SameSite は CSRF の多層防御の一部であり、単独に頼らず通常の対策（CSRF トークン等）を併用すべき。§8.8.2: Strict は外部リンクからの遷移でセッションが送られないため、読み取り用（Lax）と書き込み用（Strict）の 2 Cookie に分ける案を示す。

## 11. 本プロジェクトでの扱い（方針案）

`[解釈]` 詳細は `THREAT_MODEL.md` の 6〜8 章。

1. **基準仕様は rfc6265bis-22**。ルールごとに根拠の節番号を持たせる。RFC 化されたら番号を差し替える。
2. **仕様外の機能（`Partitioned`、`__Http-` 系）は「拡張」として別扱い**。根拠文書（個人ドラフト／失効した WG ドラフト／MDN）を明示し、既定の重大度を下げる。
3. **ブラウザ依存の判定には依存先を付ける**。9 章の互換性表は予測の参考に限る。特定の拒否条件が非対応でも、受理されるとは限らない。
4. **仕様からの予測と、ブラウザでの観測を混ぜない**。予測は `predicted`、観測は証拠レベルつきの事実として報告する。
5. **分からないことは UNKNOWN**。用途・スキーム・トップレベルサイト・ブラウザが不明なら、合否ではなく UNKNOWN と必要な追加情報を返す。

## 12. 未解決点・TODO

- [x] [rfc6265bis-22 §5.7 手順 21](https://www.ietf.org/archive/id/draft-ietf-httpbis-rfc6265bis-22.html#section-5.7) を原文で照合。発行側の要件と保存処理の条件を区別した。
- [ ] 各節番号・手順番号を原文と逐語照合する（#4・#7 の実装時）。
- [ ] rfc6265bis の RFC 化（番号付与）を追跡し、参照を更新する。
- [ ] layered-cookies ドラフトの今後（-02 は失効）。`__Http-` 系をどの文書を根拠に扱うか。
- [ ] `Partitioned` の正規の仕様の所在（WG 文書化の有無）。パーティションあたりの上限値。
- [ ] Public Suffix List の取り込み方（同梱／更新頻度／ライセンス）。手順 9 の判定に必要。
- [ ] Firefox / Safari で、受理・送信の理由を機械的に取得する手段（CDP 相当）の有無。
- [ ] 9 章の表を実測で検証する（#12）。
- [ ] サーバー側フレームワークの Cookie パーサー差異（8 章）を、どこまで診断の対象にするか。

## 13. 参照リンク

**IETF**
- rfc6265bis（状態）: https://datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis/
- rfc6265bis-22（本文）: https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis-22
- RFC 6265: https://datatracker.ietf.org/doc/html/rfc6265
- layered-cookies: https://datatracker.ietf.org/doc/draft-ietf-httpbis-layered-cookies/
- partitioned-cookies: https://www.ietf.org/archive/id/draft-cutler-httpbis-partitioned-cookies-01.html
- HTML Living Standard（same site）: https://html.spec.whatwg.org/#same-site
- Public Suffix List: https://publicsuffix.org/list/

**OWASP**
- Session Management Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
- WSTG-SESS-02（v4.2）: https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/06-Session_Management_Testing/02-Testing_for_Cookies_Attributes/
- ASVS 5.0.0 V3: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md

**ブラウザ実装資料**
- MDN Set-Cookie（互換性データを含む）: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie
- MDN Partitioned cookies（CHIPS）: https://developer.mozilla.org/en-US/docs/Web/Privacy/Guides/Privacy_sandbox/Partitioned_cookies
- Chrome: Cookie の Expires / Max-Age 上限: https://developer.chrome.com/blog/cookie-max-age-expires
- CDP Network ドメイン: https://chromedevtools.github.io/devtools-protocol/tot/Network/
- `chrome.cookies` API: https://developer.chrome.com/docs/extensions/reference/api/cookies
- WebKit Tracking Prevention: https://webkit.org/tracking-prevention/
- Blink Intent（`__Http-` プレフィックス）: https://www.mail-archive.com/blink-dev@chromium.org/msg13958.html

**Cookie Tossing / 完全性**
- Cookie Crumbles（USENIX Security 2023）: https://www.usenix.org/conference/usenixsecurity23/presentation/squarcina
- PortSwigger Research, Cookie Chaos: https://portswigger.net/research/cookie-chaos-how-to-bypass-host-and-secure-cookie-prefixes
- Snyk Labs, Hijacking OAuth flows via Cookie Tossing: https://labs.snyk.io/resources/hijacking-oauth-flows-via-cookie-tossing/
