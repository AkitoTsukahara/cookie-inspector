"""Check the implementation, reference and IDE against core's rule definitions."""
from pathlib import Path
import re
import sys

src = Path("crates/core/src")
rules = re.findall(r'entry!\("([^"]+)", (\w+), "([^"]+)", (true|false), "([^"]+)"\)',
                   (src / "catalog.rs").read_text())
ids = [row[0] for row in rules]
if sorted(set(ids)) != ids:
    sys.exit("Duplicate or unsorted rule IDs")
implementation = (src / "rules.rs").read_text() + (src / "policy.rs").read_text()
implementation += Path("crates/engine/src/lib.rs").read_text().split("pub fn add_bytes")[1].split("pub fn add_input")[0]
implemented = set(re.findall(r'"([a-z]+(?:-[a-z]+)+)"', implementation))
if set(ids) != implemented:
    sys.exit(f"Rule implementation mismatch: {set(ids)^implemented}")
reference = """# 診断ルール

重大度は既定値です。session と auth-refresh では secure-missing の違反を High、domain-broad を Medium とします。
「発行のみ」は削除指示で対象外になります。「削除も対象」は各ルールの前提が成立する場合に評価します。
同名で異なる Path の削除だけなら衝突を報告しません。通常発行を含む場合は scope-collision、キー未確定なら UNKNOWN です。
同一キーの重複は duplicate-in-response です。削除指示にも Prefix と SameSite=None の拒否条件が適用されます。

| ID | 重大度 | 適用 | 根拠 | 集計単位 |
| --- | --- | --- | --- | --- |
"""
for name, severity, basis, only, subject in rules:
    applies = "発行のみ" if only == "true" else "削除も対象"
    reference += f"| `{name}` | {severity} | {applies} | {basis} | {subject} |\n"

for file, expected in [
    ("docs/RULES.md", reference),
    ("ide/src/main/resources/cookie-rules.txt", "\n".join(ids) + "\n"),
]:
    path = Path(file)
    if "--update" in sys.argv:
        path.write_text(expected)
    if path.read_text() != expected:
        sys.exit(f"Regenerate {file} with scripts/check-rules.py --update")
