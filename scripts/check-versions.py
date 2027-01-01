"""Keep the distribution version aligned across the workspace and IDE."""
import json
import re
import subprocess
from pathlib import Path

metadata = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--format-version", "1", "--locked", "--no-deps"]
))
versions = {package["version"] for package in metadata["packages"]}
plugin = Path("ide/build.gradle.kts").read_text(encoding="utf-8")
versions.update(re.findall(r'^version = "([^"]+)"$', plugin, flags=re.MULTILINE))
if len(versions) != 1 or not re.search(r'^version = "', plugin, flags=re.MULTILINE):
    raise SystemExit("Workspace and IDE versions must match")

# The preview channel table is reviewed alongside changes to packaging.
channels = Path("docs/development/CHANNELS.md").read_text(encoding="utf-8")
core = "cookie-inspector-core"
if core not in {p["name"] for p in metadata["packages"]}:
    raise SystemExit("Missing release crate")
for package in metadata["packages"]:
    if f'`{package["name"]}`' not in channels or f'`{package["version"]}`' not in channels:
        raise SystemExit("Update candidate names and versions in CHANNELS.md")
    allowed = ["crates-io"] if package["name"] == core else []
    if package["publish"] != allowed:
        raise SystemExit(f"Unexpected registry permissions for {package['name']}")
descriptor = Path("ide/src/main/resources/META-INF/plugin.xml").read_text(encoding="utf-8")
plugin_id = re.search(r"<id>([^<]+)</id>", descriptor)
if not plugin_id or f"`{plugin_id[1]}`" not in channels:
    raise SystemExit("Review plugin identity in CHANNELS.md")
npm = json.loads(Path("crates/wasm/package.json").read_text(encoding="utf-8"))
if npm["name"] != "@akito_tsukahara/cookie-inspector-wasm" or npm["version"] not in versions or npm["private"] is not True:
    raise SystemExit("Review npm identity and private packaging")
if any(key in npm for key in ("scripts", "dependencies", "optionalDependencies", "peerDependencies",
                              "bundleDependencies", "bundledDependencies", "publishConfig")):
    raise SystemExit("Review npm install behavior and registry settings")
if json.loads(Path("scripts/package.json").read_text())["private"] is not True:
    raise SystemExit("Validation tools must remain private")
print("Distribution version", versions.pop())
