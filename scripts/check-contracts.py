"""Guard the offline core boundary and read-only validation workflows."""
from pathlib import Path
import json
import re
import subprocess

metadata = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--no-deps", "--locked", "--format-version=1"]))
core = next(p for p in metadata["packages"] if p["name"] == "cookie-inspector-core")
if [(d["name"], d["optional"], d["source"]) for d in core["dependencies"]] != [
        ("serde", True, "registry+https://github.com/rust-lang/crates.io-index")]:
    raise SystemExit("Review core dependencies, including build and target-specific dependencies")
if any(t["kind"] != ["lib"] and "test" not in t["kind"] for t in core["targets"]):
    raise SystemExit("Review new core target")
for path in Path("crates/core/src").rglob("*.rs"):
    text = path.read_text()
    if re.search(r'\bstd\s*::\s*(?!collections\b|error\b|fmt\b|net::Ip(?:v6)?Addr\b)\S|\b(?:print|println|eprint|eprintln|dbg|env|option_env)!', text):
        raise SystemExit(f"Review offline boundary in {path}")
for path in Path(".github/workflows").glob("*.yml"):
    text = path.read_text()
    if "pull_request_target" in text or "write" in text or "contents: read" not in text:
        raise SystemExit(f"Unexpected permissions in {path}")
    for action in re.findall(r'uses:\s*(\S+)', text):
        if not re.fullmatch(r'[\w./-]+@[a-f0-9]{40}', action):
            raise SystemExit(f"Unpinned action in {path}")
print("Offline core and workflow checks passed")
if any(package["rust_version"] != "1.100" for package in metadata["packages"]):
    raise SystemExit("Review MSRV and CI matrix")
for name, package in json.loads(Path("scripts/package-lock.json").read_text())["packages"].items():
    if name and package.get("license") != "Apache-2.0":
        raise SystemExit(f"Review npm license for {name}")
