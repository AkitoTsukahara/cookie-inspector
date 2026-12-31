"""Make updates reviewable, including rules newly matching private domains."""
import json
from pathlib import Path
import subprocess

packages = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--format-version", "1", "--locked"]))["packages"]
psl, = [p for p in packages if p["name"] == "psl"]
notice = Path("THIRD_PARTY.md").read_text()
if f'psl {psl["version"]}]' not in notice:
    raise SystemExit("Review PSL data/rules.txt, update attribution and comparison cases")
for domain in ["appmedo.com", "previewship.net", "poehali.ws", "apps.redo.cloud",
               "hosting.agentlab.page", "github.io", "co.uk", "example.org"]:
    report = json.loads(subprocess.check_output(
        ["cargo", "run", "--locked", "--quiet", "-p", "cookie-inspector-cli", "--",
         "inspect", "--format", "json", "--url", f"https://app.{domain}/"],
        input=f"sid=demo; Secure; HttpOnly; Domain={domain}".encode()))
    matched = any(f["rule"] == "domain-public-suffix" and f["verdict"] == "violation"
                  for f in report["findings"])
    if matched != (domain != "example.org"):
        raise SystemExit(f"Review PSL decision for {domain}")
