"""Check checkout links, anchors and shared quickstart commands offline."""
from pathlib import Path
import re
from urllib.parse import urlsplit

docs = [Path(p) for p in ("QUICKSTART.ja.md", "QUICKSTART.md", "README.md", "README.ja.md", "UPGRADING.md", "SECURITY.md", "ide/README.md")]
docs.extend(Path("crates").glob("*/README.md"))
for page in docs:
    for href in re.findall(r'\[[^\]]+\]\(([^)]+)\)', page.read_text(encoding="utf-8")):
        url = urlsplit(href)
        if url.scheme:
            assert url.scheme == "https" and url.hostname, page
            continue
        file = page.parent / url.path if url.path else page
        assert file.is_file() and Path.cwd() in file.resolve().parents, (page, href)
        if url.fragment:
            headings = re.findall(r'^#+ (.+)$', file.read_text(encoding="utf-8"), re.M)
            assert url.fragment in {re.sub(r'[^\w -]', '', h.lower()).replace(' ', '-') for h in headings}, href

examples = [re.search(r'```sh\n(.*?)```', page.read_text(encoding="utf-8"), re.S)[1] for page in docs[:2]]
assert examples[0] == examples[1] and "cookie-inspector diff before.json after.json" in examples[0]
for language in ("rust", "toml", "sh", "js"):
    blocks = [re.findall(r"```" + language + r"\n(.*?)```", page.read_text(encoding="utf-8"), re.S)
              for page in docs[2:4]]
    assert blocks[0] and blocks[0] == blocks[1], language
for page in [*docs[2:4], Path("site/index.html")]:
    content = page.read_text(encoding="utf-8")
    for expected in ('npm install @akito_tsukahara/cookie-inspector-wasm@0.1.0', 'https://www.npmjs.com/package/@akito_tsukahara/cookie-inspector-wasm',
                     'cookie-inspector-core = "0.1.0"', 'cargo add cookie-inspector-core@0.1.0',
                     'https://crates.io/crates/cookie-inspector-core/0.1.0', 'https://docs.rs/cookie-inspector-core/0.1.0/cookie_inspector_core/', '/releases/tag/v0.1.0'):
        assert expected in content, (page, expected)
print("Guide paths, anchors and bilingual commands checked")
