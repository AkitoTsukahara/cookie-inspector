"""Review public declarations and inherent method signatures from stable rustdoc."""
from pathlib import Path
import difflib
import html
import re
import sys


def signature(fragment):
    return " ".join(html.unescape(re.sub(r"<[^>]*>", "", fragment)).split())


lines = []
for crate in ["core", "observe", "report", "engine"]:
    root = Path("target/doc/cookie_inspector_" + crate)
    lines.append(f"[{crate}]")
    declarations = []
    for page in sorted(root.glob("*.*.html")):
        source = page.read_text()
        item = re.search(r'<pre class="rust item-decl">(.*?)</pre>', source, re.S)
        if not item:
            continue
        declarations.append(signature(item[1]))
        methods = re.findall(r'<h4 class="code-header">(.*?)</h4>', source, re.S)
        for method in sorted(map(signature, methods)):
            if method.startswith("pub "):
                declarations.append(f"  {method}")
    if not declarations:
        sys.exit(f"Missing rustdoc declarations for {crate}")
    lines.extend(declarations)

path = Path("docs/development/rust-api.txt")
expected = "\n".join(lines) + "\n"
if "--update" in sys.argv:
    path.write_text(expected)
actual = path.read_text()
if expected != actual:
    print("".join(difflib.unified_diff(actual.splitlines(True), expected.splitlines(True))))
    sys.exit("Review compatibility before running scripts/check-api.py --update")
