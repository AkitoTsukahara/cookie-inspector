# 診断ルール

重大度は既定値です。session と auth-refresh では secure-missing の違反を High、domain-broad を Medium とします。
「発行のみ」は削除指示で対象外になります。「削除も対象」は各ルールの前提が成立する場合に評価します。
同名で異なる Path の削除だけなら衝突を報告しません。通常発行を含む場合は scope-collision、キー未確定なら UNKNOWN です。
同一キーの重複は duplicate-in-response です。削除指示にも Prefix と SameSite=None の拒否条件が適用されます。

| ID | 重大度 | 適用 | 根拠 | 集計単位 |
| --- | --- | --- | --- | --- |
| `attribute-too-long` | Low | 削除も対象 | rfc6265bis-22 §5.6 | attribute-too-long |
| `attributes-unknown` | Info | 削除も対象 | rfc6265bis-22 §5.6 | attributes-unknown |
| `control-character` | Medium | 削除も対象 | rfc6265bis-22 §5.6 step 1 | control-character |
| `domain-broad` | Low | 削除も対象 | rfc6265bis-22 §8.6 | domain-broad |
| `domain-duplicate` | Low | 削除も対象 | rfc6265bis-22 §4.1.1 | domain-duplicate |
| `domain-empty` | Info | 削除も対象 | rfc6265bis-22 §5.6.3, §5.7 step 10 | domain-empty |
| `domain-invalid` | Medium | 削除も対象 | rfc6265bis-22 §5.6.3 | domain-invalid |
| `domain-mismatch` | Medium | 削除も対象 | rfc6265bis-22 §5.7 step 10 | domain |
| `domain-present` | Low | 削除も対象 | OWASP Session Management | domain-present |
| `domain-public-suffix` | High | 削除も対象 | rfc6265bis-22 §5.7 step 9 | domain-public-suffix |
| `duplicate-in-response` | Low | 削除も対象 | rfc6265bis-22 §5.7 step 23 | duplicate-in-response |
| `expires-unparseable` | Low | 削除も対象 | rfc6265bis-22 §5.6.1 | expires-unparseable |
| `httponly-missing` | High | 発行のみ | ASVS 3.3.4 | httponly |
| `issued-over-insecure` | Medium | 削除も対象 | rfc6265bis-22 §8.6 | issued-over-insecure |
| `lifetime-exceeds-cap` | Low | 発行のみ | rfc6265bis-22 §5.5 | lifetime |
| `nameless-cookie` | Low | 削除も対象 | rfc6265bis-22 §5.6 | nameless-cookie |
| `nameless-prefix-spoof` | High | 削除も対象 | rfc6265bis-22 §5.7 step 22 | nameless-prefix-spoof |
| `partitioned-insecure` | Low | 削除も対象 | MDN Set-Cookie (CHIPS extension) | partitioned |
| `path-not-boundary` | Info | 削除も対象 | rfc6265bis-22 §8.5 | path-not-boundary |
| `policy-attributes` | Medium | 削除も対象 | Declared cookie policy | attributes |
| `policy-domain` | Medium | 削除も対象 | Declared cookie policy | domain |
| `policy-exception-expiry` | Medium | 削除も対象 | Declared cookie policy | exception-expiry |
| `policy-host-only` | Medium | 削除も対象 | Declared cookie policy | host-only |
| `policy-httponly` | Medium | 発行のみ | Declared cookie policy | httponly |
| `policy-lifetime` | Medium | 発行のみ | Declared cookie policy | lifetime |
| `policy-origin` | Medium | 削除も対象 | Declared cookie policy | origin |
| `policy-partitioned` | Medium | 削除も対象 | Declared cookie policy | partitioned |
| `policy-path` | Medium | 削除も対象 | Declared cookie policy | path |
| `policy-prefix` | Medium | 削除も対象 | Declared cookie policy | prefix |
| `policy-samesite` | Medium | 発行のみ | Declared cookie policy | samesite |
| `policy-secure` | Medium | 発行のみ | Declared cookie policy | secure |
| `prefix-case-mismatch` | Medium | 削除も対象 | rfc6265bis-22 §5.4 | prefix-case-mismatch |
| `prefix-host-violation` | High | 削除も対象 | rfc6265bis-22 §4.1.3.2 | prefix-host-violation |
| `prefix-http-violation` | Low | 削除も対象 | layered-cookies §4.1.3.3–4 | prefix-http-violation |
| `prefix-secure-violation` | High | 削除も対象 | rfc6265bis-22 §4.1.3.1 | prefix-secure-violation |
| `samesite-absent` | Low | 発行のみ | OWASP Session Management | samesite |
| `samesite-invalid` | Medium | 削除も対象 | rfc6265bis-22 §5.6.7 | samesite |
| `samesite-none` | Info | 発行のみ | rfc6265bis-22 §8.8 | samesite-none |
| `samesite-none-insecure` | High | 削除も対象 | rfc6265bis-22 §5.7 step 19 | samesite-none-insecure |
| `scope-collision` | Medium | 削除も対象 | rfc6265bis-22 §8.6 | scope-collision |
| `secure-missing` | Medium | 発行のみ | ASVS 3.3.1 | secure |
| `secure-over-http` | Medium | 削除も対象 | rfc6265bis-22 §5.7 step 13 | secure-over-http |
| `size-exceeds-limit` | Medium | 削除も対象 | rfc6265bis-22 §5.6 | size-exceeds-limit |
| `undeclared-cookie` | Medium | 削除も対象 | Declared cookie policy | undeclared-cookie |
| `unparseable-field` | Low | 削除も対象 | Set-Cookie | unparseable-field |
