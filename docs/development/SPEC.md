# cookie-inspector 製品仕様（SPEC）

- 版: 0.2（MVP 方針決定。Issue #3 の成果物）
- 更新日: 2026-12-30
- 根拠: [`docs/research/01-competitor-comparison.md`](../research/01-competitor-comparison.md)、[`docs/research/02-cookie-spec-and-browser-behavior.md`](../research/02-cookie-spec-and-browser-behavior.md)、[`THREAT_MODEL.md`](THREAT_MODEL.md)、ロードマップ [#1](https://github.com/AkitoTsukahara/cookie-inspector/issues/1)

> 11 章で MVP の範囲、12 章で設計判断を定める。後続機能を含む全体設計を示す。型の詳細とルール ID は #5・#7 でテストとともに固定する。

## 要点（3行）

1. **基本機能**は「発行された Set-Cookie のメタデータに対する、根拠つきの属性診断」。競合と同等の範囲を、仕様の節番号とブラウザ依存性つきで提供する。
2. **独自機能**は「用途別ポリシー（Report-only）」「ライフサイクル検証」「インベントリと退行差分」「証拠レベルつきの実行時観測」の 4 つ。調査対象との比較は 13 章を参照。
3. 全機能に通す原則は「**Cookie値を持たない**」「**観測していないことを主張しない**」「**分からなければ UNKNOWN**」。

---

## 1. 目的と非目標

**目的**（#1 より）
Cookie属性の基本診断から、用途別ポリシー、発行・更新・削除の観測、継続的な退行検知までを提供する OSS。

**非目標**（初期）
- Cookie属性の自動変更・強制（Report-only を優先。#1）
- 同意管理（CMP）・トラッキングCookieの法令適合判定
- Cookie値の内容検査（JWT の中身、PII 検出）を既定で行うこと
- セッション管理全体の安全性の保証（Cookie属性だけでは保証しない。#1）
- 汎用の脆弱性スキャナー（XSS・CSRF そのものの検出）

## 2. 設計原則

| # | 原則 | 由来 |
|---|---|---|
| P1 | Library First。IDE・実行環境に依存しない Rust コアと、観測／出力アダプターを同一リポジトリに置く | #1 |
| P2 | Cookie値・認証情報・生の Set-Cookie ヘッダーを既定で保存・出力・外部送信しない。診断に必要なメタデータだけを保持する | #1 |
| P3 | ブラウザでの受理・送信・拒否は実測できる場合だけ主張する。静的解析で代替しない | #1 / #2 |
| P4 | Cookie用途・ブラウザ挙動・実行環境が不明なら UNKNOWN | #1 / #2 |
| P5 | 既存アプリの認証フローを壊さない。Report-only を優先する | #1 |
| P6 | すべての検出に根拠（仕様の節・ブラウザ依存性・証拠レベル）を付ける | 調査 01 §4-3 |
| P7 | 抑制には理由を必須にする | 調査 01 §4-5 |
| P8 | 競合コードは写さない。第三者データは上流のライセンスを確認して帰属を記録する | #1 / 調査 01 §5 |

## 3. 全体構成

```
 観測アダプター（入力）          コア（Rust, 環境非依存）              出力アダプター
┌──────────────────────┐   ┌────────────────────────────────┐   ┌─────────────────┐
│ offline: Set-Cookie行 │   │ parser      Set-Cookie → メタデータ │   │ text            │
│ offline: HAR（値は破棄）│──▶│ model       Observation / Finding │──▶│ JSON（schema付き）│
│ http:   応答の取得      │   │ rules       基本診断              │   │ SARIF 2.1.0     │
│ server: Middleware    │   │ policy      用途別ポリシー         │   │ Markdown        │
│ browser: CDP 等       │   │ lifecycle   発行・更新・削除の整合   │   └─────────────────┘
│ static: IDE（設定解析）│   │ inventory   スナップショットと差分   │
└──────────────────────┘   └────────────────────────────────┘
            値はパース直後に破棄                                    利用経路: Rust crate / CLI /
                                                            Wasm・JS / IntelliJ プラグイン
```

- アダプターは Set-Cookie を 1 行ずつ Rust コアのパーサーに一時的に渡す。Expires 内のカンマで分割しない。評価処理にはメタデータだけを渡す（7 章）。
- 各アダプターは、自分が生成する観測の**証拠レベル**を宣言する（4.2）。

## 4. データモデル（案）

### 4.1 Observation（観測）

1 件の Cookie について「いつ・どこで・どのレベルで観測したか」を表す。

| フィールド | 内容 |
|---|---|
| `evidence_level` | `static` / `issued` / `stored` / `sent`（4.2） |
| `source` | アダプター名と版（例: `http@0.1`） |
| `context.scheme` / `host` / `port` / `path` | 応答（またはリクエスト）の URL 要素。不明なら `unknown` |
| `context.top_level_site` | トップレベルサイト。不明なら `unknown`（Partitioned・SameSite の判定に必要） |
| `context.method` / `is_top_level_navigation` | SameSite 判定用。不明なら `unknown` |
| `context.browser` | ブラウザ名と版（`stored` / `sent` のみ） |
| `cookie.name` | Cookie名（Prefix 判定のため保持する） |
| `cookie.value_meta` | `length_octets`、`is_empty` のみ。**値そのものは持たない** |
| `cookie.attributes` | `secure` / `http_only` / `same_site`（`Strict`/`Lax`/`None`/`Invalid(原文字列は持たない)`/`Absent`）/ `domain` / `path` / `expires` / `max_age` / `partitioned` / `unknown_attributes`（件数のみ） |
| `cookie.is_deletion` | 有効な Max-Age があれば 0 以下か、なければ Expires が観測時刻以前か。必要な時刻が不明なら unknown（**スキップせず**ライフサイクル検証に使う） |
| `outcome` | `stored` / `sent` レベルのみ: `accepted` / `blocked(reasons[])` / `included` / `excluded(reasons[])` |
| `sequence` | 同一フロー内の順序（ライフサイクル検証用） |

属性の明示・省略・不正・重複を区別し、実効値と分ける。Path 省略時に実効値が `/` でも、明示が必要な Prefix の条件は満たさない。観測できない属性を「省略」と扱わない。

partition key は非分割・既知の分割キー・不明を区別する。Partitioned フラグだけで同一視しない。キーの一部を確定できない場合、同一性に依存する判定は `unknown` とする。

### 4.2 証拠レベル

`THREAT_MODEL.md` 6 章の定義に従う。

| レベル | 意味 | 生成できるアダプター |
|---|---|---|
| `static` | コード・設定から「こう発行されうる」と推定 | IDE プラグイン、例示入力 |
| `issued` | サーバーが Set-Cookie を発行した | offline / http / server |
| `stored` | ブラウザが受理・保存した（または拒否した） | browser |
| `sent` | ブラウザが特定のリクエストに付けた（または付けなかった） | browser |

### 4.3 Finding（検出）

| フィールド | 内容 |
|---|---|
| `rule_id` | ルールID（5 章） |
| `verdict` | `violation` / `ok` / `unknown` / `not_applicable` |
| `severity` | `critical` / `high` / `medium` / `low` / `info`（`verdict` とは独立） |
| `claim` | `observed`（観測した事実）か `predicted`（仕様からの予測）か |
| `evidence_level` | 根拠となった観測のレベル |
| `basis` | 根拠文書と節（例: `rfc6265bis-22 §5.7 step 19`） |
| `browser_dependence` | ブラウザにより結果が変わる場合の説明（調査 02 §9） |
| `unknown_reason` / `needs` | `unknown` の理由と、解消に必要な情報 |
| `cookie` | Cookie名と一意性キー（name / 実効 domain / host_only / 実効 path / partition key） |
| `fix` | 修正の提案（属性を変えるとフローが壊れうる場合は注意書きつき） |

## 5. 基本機能: 基本診断ルール（案）

- 応答由来の行は `issued`、出所不明の例示入力は `static` とする。**削除Cookieも解析する**（競合はスキップ）。
- 「拒否される」系は `claim: predicted` で報告し、ブラウザ依存性を付ける（P3）。
- 用途に依存するルールは、用途が未宣言なら `unknown`（P4）。

### 5.1 属性

| ルールID | 条件 | 根拠 | 既定重大度 | 備考 |
|---|---|---|---|---|
| `secure-missing` | HTTPS の応答で Secure なし | ASVS 3.3.1 / OWASP CS | medium（用途 session は high） | スキーム不明なら `unknown` |
| `issued-over-insecure` | 非セキュアな応答で発行 | 6265bis §8.6 | medium | Secure つきなら `predicted`: 設定不可（§5.7 手順 13） |
| `httponly-missing` | 用途がスクリプト参照不要なのに HttpOnly なし | ASVS 3.3.4 | high | **用途未宣言なら `unknown`** |
| `samesite-absent` | SameSite 属性なし | OWASP CS（明示を推奨） | low | ブラウザ依存: Chromium は Lax 相当、ブラウザ別の根拠は調査 02 §9 |
| `samesite-invalid` | Strict/Lax/None 以外 | 6265bis §5.6.7（Default 扱い） | medium | |
| `samesite-none-insecure` | None かつ Secure なし | 6265bis §5.7 手順 19 | high | `predicted`。ブラウザ依存: 実際の受理は未判定 |
| `samesite-none` | None（cross-site 送信を許可） | 6265bis §8.8 | info | ポリシーで許可用途を宣言 |

### 5.2 Prefix

| ルールID | 条件 | 根拠 | 既定重大度 |
|---|---|---|---|
| `prefix-secure-violation` | `__Secure-` で Secure なし／非セキュア発行 | 6265bis §4.1.3.1, §5.7 手順 20 | high |
| `prefix-host-violation` | `__Host-` で Secure なし／Domain あり／`Path=/` でない | 6265bis §4.1.3.2（発行要件）。保存予測は §5.7 手順 21 を別途適用 | high |
| `prefix-case-mismatch` | Prefix の大文字小文字が正規形と異なる | 6265bis §4.1.3（case-sensitive）と §5.4（case-insensitive）の差 | medium |
| `prefix-http-violation` | `__Http-` / `__Host-Http-` の条件違反 | layered-cookies §4.1.3.3–4（**拡張**） | low |
| `nameless-cookie` | 名前が空（`=` なし、または `=value`） | 6265bis §5.6 | low |
| `nameless-prefix-spoof` | 名前が空で値が Prefix で始まる | 6265bis §5.7 手順 22 | high |

### 5.3 スコープ

| ルールID | 条件 | 根拠 | 既定重大度 |
|---|---|---|---|
| `domain-invalid` | 空または正規化できない Domain | 6265bis §5.6.3 | medium |
| `domain-duplicate` | 複数の Domain 指定 | 6265bis §4.1.1 | low |
| `domain-broad` | Domain が発行ホストの上位ドメイン | 6265bis §8.6 / ZAP 90033 | low（用途 session は medium） |
| `domain-present` | 用途 session で Domain 属性あり（自ホストでも全サブドメインに広がる） | OWASP CS | low |
| `domain-public-suffix` | Domain が public suffix | 6265bis §5.7 手順 9 | high（PSL が必要。12 章） |
| `domain-mismatch` | Domain が発行ホストと domain-match しない | 6265bis §5.7 手順 10 | medium（`predicted`） |
| `path-not-boundary` | 機密用途で Path による分離に依存 | 6265bis §8.5 | info |
| `scope-collision` | 同名 Cookie を異なる Domain/Path で発行 | 6265bis §5.8.3 / §8.6 | medium |
| `duplicate-in-response` | 同一応答で同じ一意性キーを複数回発行 | 6265bis §5.7 手順 23 | low |

### 5.4 寿命・サイズ・構文

| ルールID | 条件 | 根拠 | 既定重大度 |
|---|---|---|---|
| `lifetime-exceeds-cap` | 寿命が 400 日超 | 6265bis §5.5（短縮される） | low（`predicted`） |
| `expires-unparseable` | Expires を解釈できない | 6265bis §5.6.1 | low |
| `size-exceeds-limit` | 名前＋値が 4096 オクテット超 | 6265bis §5.6 / ASVS 3.3.5 | medium（`predicted`: 無視される） |
| `attribute-too-long` | 属性値が 1024 オクテット超 | 6265bis §5.6 | low |
| `control-character` | HTAB 以外の CTL 文字を含む | 6265bis §5.6 手順 1 | medium |
| `partitioned-insecure` | Partitioned かつ Secure なし | MDN（**拡張**） | low |

**実装メモ**
- 名前なしの Prefix 偽装はパース中に判定し、該当の有無のみ返す。値自体は残さない。
- ZAP の Alert ID / CWE（10010→1004、10011→614、10054→1275、90033→565）との対応表を出力に含め、既存運用からの移行を助ける。

## 6. 独自機能

### 6.1 用途別ポリシー（#6）

Cookie の**用途を宣言**し、用途ごとの要件と照合する。名前からの推定はしない（推定は「下書き生成」に限る。6.4）。

```toml
# cookie-inspector.toml
version = 1
default_mode = "report-only"      # 既定は Report-only（P5）

[[cookie]]
match = "__Host-session"          # 完全一致または glob
origin = "https://app.example.com"
purpose = "session"
owner = "auth-team"               # 任意
[cookie.require]
secure = true
http_only = true
same_site = ["Strict", "Lax"]
host_only = true                  # Domain 属性なし
prefix = "__Host-"
max_lifetime = "12h"

[[cookie]]
match = "csrf_token"
purpose = "csrf-token"
[cookie.require]
secure = true
http_only = false                 # スクリプトから読む設計を明示
same_site = ["Strict"]

[[suppress]]
rule = "samesite-none"
cookie = "embed_widget_*"
reason = "第三者埋め込みで必要。2027-03 に Partitioned へ移行予定"   # 必須（P7）
expires = "2027-03-31"            # 期限つき抑制
```

- 用途の語彙（案）: `session` / `auth-refresh` / `csrf-token` / `preference` / `analytics` / `third-party-embed` / `other`。
- **未宣言の Cookie** は `undeclared-cookie` として報告する（重大度は設定可能）。用途依存のルールは `unknown` を返す。
- 用途ごとの既定要件は OWASP Cheat Sheet / ASVS V3.3 を根拠にしたプリセットとして同梱する（調査 02 §10）。
- Discovery は観測一覧を作成する。下書きはレビュー後に明示的に設定へ取り込む。未確定の TODO、不正な設定、同一対象への矛盾する宣言は設定エラーとする。
- Origin 指定がある場合は完全一致を要求する。Origin 不明時は対象と断定しない。結果には一般診断とポリシー評価の区別、適用したポリシー版を付ける。
- **Report-only** はポリシー違反を報告する。MVP ではポリシーによる CI 失敗、Cookie の書き換え、Enforce を提供しない。

### 6.2 ライフサイクル・スコープ整合性（#8）

同一フロー内の観測の**順序**を使う検証。競合は削除Cookieを捨てているため、ここは空白地帯。

| ルールID（案） | 検出内容 | 必要な証拠レベル |
|---|---|---|
| `deletion-scope-mismatch` | 削除指示のキーが発行時と異なり、対象に作用しないと予測 | `issued`。残存の確認には削除後の `stored` 観測が必要 |
| `deletion-without-issue` | 観測範囲内で発行されていない Cookie を削除している | `issued` |
| `overwrite-weakens` | 同じ Cookie を、より弱い属性で再発行（Secure / HttpOnly の脱落、SameSite の緩和、寿命の延長） | `issued` |
| `session-reissue-not-observed` | 認証境界（ポリシーで指定したエンドポイント）の前後で、用途 session の Cookie が再発行されない | `issued`（値の同一性は比較しない。**再発行の有無**だけを見る） |
| `logout-deletion-not-observed` | ログアウト時に削除指示を観測できない | フロー全体の `issued`。観測が途中なら `unknown` |
| `storage-blocked` | 発行したがブラウザが拒否した（理由つき） | `stored` |
| `expected-but-not-sent` | 保存されているが、想定したリクエストに付かなかった（理由つき） | `sent` |

- 再発行から値の変更を推定しない。Cookie の削除からサーバー側セッションの無効化を推定しない。

### 6.3 Cookieインベントリ・退行差分（#9）

- **インベントリ**: 観測した Cookie のメタデータ一覧（値なし）。一意性キー、属性、用途、観測元、証拠レベル。
- **スナップショット**: インベントリを決定的な順序の JSON として保存。名前やホストにも機密情報が含まれうるため、共有前に確認する。
- **差分（退行）**: 2 つのスナップショットを比べ、次を報告する。

| 種別 | 例 |
|---|---|
| 追加 | 新しい Cookie が発行された（未宣言なら `undeclared-cookie`） |
| 未観測 | 前回の Cookie を今回観測できなかった。削除や解消を意味しない |
| **弱体化** | Secure / HttpOnly の脱落、SameSite `Strict→Lax→None`、Domain の拡大、host-only の喪失、Prefix の喪失、寿命の延長 |
| 強化 | 上記の逆（情報として報告） |
| 判定不能 | 観測条件（URL 集合・証拠レベル）が前回と違い比較できない → `unknown` |

違反は新規・継続・解消に分ける。解消には比較可能な条件での再評価が必要。ポリシー版の変更は属性の変更と分ける。Domain や Prefix の変更でキーが変わった場合、明示的な対応付けがなければ追加と未観測に分ける。

### 6.4 ポリシー下書き（#9）

インベントリから `cookie-inspector.toml` の下書きを生成する。用途は `purpose = "TODO"` で出力し、名前パターンや Open Cookie Database による**推定はコメントとして添えるだけ**にする（推定を事実として書かない）。

### 6.5 実行時観測（#11）

- サーバーMiddleware: `issued` レベル。フレームワークの Cookie 書き込み点にフックし、メタデータだけを記録する（ASP.NET Core の `OnAppendCookie` / `OnDeleteCookie` と同じ位置づけ。ただし書き換えはしない）。
- ブラウザ観測: `stored` / `sent` レベル。CDP の `responseReceivedExtraInfo.blockedCookies`（保存されなかった理由）と `requestWillBeSentExtraInfo.associatedCookies`（送らなかった理由）を一次情報とする。対応ブラウザ以外は `unknown`。
- どちらも**別アダプター**として扱い、コアに依存を持ち込まない（#1）。

## 7. Cookie値の取り扱い

| 場面 | 扱い |
|---|---|
| パース | 長さ（オクテット数）・空判定・名前なしの Prefix 判定後に値を**その場で捨てる** |
| HAR / ログの取り込み | アダプターは Set-Cookie 行だけを抽出してパーサーへ渡し、`Cookie`・`Authorization` 等は取り込まない。入力ファイルを書き換えたりコピーしたりしない |
| レポート・スナップショット | 値、生の Set-Cookie 行、リクエストの Cookie ヘッダーを含めない。`Invalid` な属性値や不明属性も**原文字列は出さない** |
| エラーメッセージ・デバッグログ | 入力行をそのまま出さない（位置と種別だけ） |
| 通信 | 既定でオフライン。HTTP 取得は明示した宛先のみ。Cookie の再送、認証情報の転送、自動リダイレクト、テレメトリなし |
| 値に依存する機能 | 既定でオフ。将来オプトインで追加する場合も、結果はメタデータ（例: 「JWT 形式」）に限る |

URL の userinfo・query・fragment は保持しない。出力には生のリクエストパスや個人識別子を含めず、観測箇所は設定上の識別子で示す。

根拠: #1 の方針、OWASP Cheat Sheet の「生のセッション ID をログに記録しない」、競合の JSON 出力に生の Set-Cookie が含まれる事実（調査 01 §3.1）。

## 8. 設定・抑制

- 設定は `cookie-inspector.toml` に集約する（6.1）。
- ルール別の重大度上書きと無効化。
- 抑制は `rule` × `cookie`（glob）× 任意の `url`、**`reason` 必須**、任意で `expires`。期限切れの抑制は警告する。
- 抑制された検出は件数と理由をレポートに残す（黙って消さない）。

## 9. レポート・CI

| 項目 | 仕様 |
|---|---|
| 形式 | text（既定）/ JSON（スキーマ版つき）/ SARIF 2.1.0 / Markdown（job summary 向け） |
| 終了コード | 既定は報告のみで `0`。一般診断で明示した `--fail-on` 以上の未抑制違反、または `--fail-on-unknown` 指定時の一般診断の UNKNOWN は `1`。入力・設定・実行エラーは `2` を優先 |
| UNKNOWN | 既定では終了コードに影響しない。件数と理由を必ず表示。`--fail-on-unknown` で失敗にできる |
| Report-only | ポリシーの違反・UNKNOWN は報告するが終了コードに影響しない |
| 決定性 | 同じ入力・設定・評価時刻なら同じ出力（並び順・時刻の扱いを固定）。差分レビューしやすくする |
| CI 連携 | MVP は CLI と JSON。SARIF は後続。GitHub Action 等のラッパーは #10 |

## 10. 配布・利用経路

| 経路 | 内容 | Issue |
|---|---|---|
| Rust crate | コア（parser / model / rules / policy / lifecycle / inventory） | #5, #4, #7 |
| CLI | オフライン入力・HTTP 取得、レポート出力、スナップショットと差分 | #10 |
| Wasm / JS | コアのバインディング | #10 |
| IntelliJ Platform プラグイン（Kotlin/JVM） | 設定・静的に解決できる記述の診断（`static`）、ポリシー編集、収集済みレポートの閲覧 | #13 |
| サーバーMiddleware / ブラウザ観測 | 別アダプター | #11 |

IDE プラグインは `static` レベルしか生成しない。受理・送信については「未観測」と表示し、収集済みレポートがあればそれを表示する（#1）。

## 11. MVP と段階

**MVP の範囲**

| 含める | 含めない（後続） |
|---|---|
| Set-Cookie パーサーとメタデータ正規化（#4） | ブラウザ観測（`stored` / `sent`） |
| 基本診断ルール 5.1〜5.4（#7）。初期版で対象外だった `domain-public-suffix` は第二段階で追加（D2） | サーバーMiddleware |
| オフライン入力（Set-Cookie 行）＋ HTTP 取得の 1 アダプター | IntelliJ プラグイン |
| 用途別ポリシーの最小版と Report-only（#6） | Wasm / JS |
| text / JSON 出力、終了コード | SARIF / Markdown |
| スナップショットと弱体化の差分（#9 の一部） | ポリシー下書き、フロー全体のライフサイクル検証 |

理由: ロードマップの完了条件にある「1 種類以上の検証済み観測アダプター」を HTTP 取得（`issued`）で先に満たし、独自性の核（用途別ポリシー・退行差分）を早く試せるため。

**段階と Issue の対応**

| 段階 | Issue | 本書の該当 |
|---|---|---|
| 03 基盤 | #5 | 3, 4 章 |
| 04 パーサー | #4 | 4.1, 7 章 |
| 05 基本診断 | #7 | 5 章 |
| 06 用途別ポリシー | #6 | 6.1, 8 章 |
| 07 ライフサイクル | #8 | 6.2 |
| 08 インベントリ・退行 | #9 | 6.3, 6.4 |
| 09 アダプター | #11 | 6.5 |
| 10 CLI・Wasm | #10 | 9, 10 章 |
| 11 IDE | #13 | 10 章 |
| 12 品質・リリース | #12 | 調査 02 §9 の実測 |

### MVP の受け入れ条件

- ローカル HTTP サーバーで複数の Set-Cookie 行を返し、同じコンテキストのオフライン入力と診断が一致する。Expires 内のカンマと削除指示も含める。
- 合成した秘密値が通常出力、JSON、エラー、デバッグ表示、スナップショットに残らないことを正常系・異常系で検証する。
- 用途未宣言、明示的な例外、ポリシー違反、一般診断の閾値超過、設定エラーについて判定と終了コードを検証する。
- 同じ条件での Secure 脱落、観測範囲の変更、未観測を区別する。同じ入力と評価時刻で再実行すると差分が空になる。

## 12. 設計判断

| ID | 採用方針 | 理由・後続作業 |
|---|---|---|
| D1 | 自作部分は MIT。パッケージ公開は保留 | 利用経路を問わず同一条件で配布する。[LICENSE](../../LICENSE) を参照。第三者コード・データは個別に帰属を確認 |
| D2 | 第二段階からエンジンが PSL を供給 | コア単体で PSL を渡さない場合は `psl_unavailable`。[更新・帰属手順](../research/07-scope-comparison.md) |
| D3 | rfc6265bis-22 に固定 | 判定を再現できるよう版と節を記録し、改版時は fixture の差分を確認 |
| D4 | Partitioned と HTTP 系 Prefix の拡張診断は既定で有効、low | 基準仕様と区別し、未検証の実装挙動は断定しない |
| D5 | TOML 1 ファイル、version 必須 | CLI と IDE が同じ設定・抑制を参照する |
| D6 | 値とそのハッシュを比較しない | 再発行の観測に限定し、相関用識別子を残さない |
| D7 | UNKNOWN は理由と必要情報を表示し既定で成功終了 | 情報不足と違反を区別する。一般診断のみ明示的な厳格化が可能 |
| D8 | HAR は MVP 外 | 認証情報の除去と異常系テストを導入条件にする |
| D9 | 開発名は cookie-inspector | 配布名の重複は #10・#13 で各レジストリへの公開前に確認 |
| D10 | #11 で Chromium CDP を先行検証 | 他ブラウザに結果を転用しない。対応範囲は #12 の実測に基づき記録 |

## 13. 競合との差分（まとめ）

| | cookie-sentinel | ZAP | cookie-inspector（本仕様） |
|---|---|---|---|
| 属性の基本診断 | ◯ | ◯（5 ルール） | ◯（根拠の節番号・ブラウザ依存性つき） |
| 用途の扱い | 名前から推定 | なし | **宣言**（未宣言は UNKNOWN） |
| Report-only | ✕ | ルール単位の WARN | ◯（ポリシー単位） |
| 削除Cookie | スキップ | スキップ | **検証対象** |
| ライフサイクル | ✕ | ✕ | ◯ |
| 退行差分 | ✕ | ✕ | ◯ |
| 受理・送信の主張 | 静的ルールから断定 | しない | **証拠レベルで分離**（観測 or 予測） |
| Cookie値 | 読む・JSON に出力 | — | **持たない** |
| IDE | ✕ | ✕ | ◯（`static` レベル） |

出典は [`docs/research/01-competitor-comparison.md`](../research/01-competitor-comparison.md)。
