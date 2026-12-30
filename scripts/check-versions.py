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
print("Distribution version", versions.pop())
