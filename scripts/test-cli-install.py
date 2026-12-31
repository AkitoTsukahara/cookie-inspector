"""Exercise an installed CLI outside the workspace, including the two quickstarts."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

root = Path.cwd()
with tempfile.TemporaryDirectory() as directory:
    dest = Path(directory)
    subprocess.run(["cargo", "install", "--locked", "--debug", "--path", "crates/cli",
                    "--root", directory], check=True)
    exe = dest / "bin" / ("cookie-inspector.exe" if os.name == "nt" else "cookie-inspector")

    def run(*args, expected=0):
        p = subprocess.run([exe, *args], cwd=dest, capture_output=True)
        if p.returncode != expected or b"fixture-secret" in p.stdout + p.stderr:
            raise SystemExit("Unexpected CLI result")
        return p.stdout

    run("--version")
    for guide in ["README.md", "QUICKSTART.md"]:
        examples = re.findall(r"printf '%s\\n' '([^']+)' > (before|after).txt",
                              (root / guide).read_text(encoding="utf-8"))
        assert [label for _, label in examples] == ["before", "after"]
        for field, label in examples:
            (dest / (label + ".txt")).write_text(field + "\n", encoding="utf-8")
            args = ["inspect", label + ".txt", "--url", "https://example.org/login",
                    "--evidence", "static"]
            run(*args, "--fail-on", "high", expected=1 if label == "before" else 0)
            (dest / (label + ".json")).write_bytes(run(*args, "--format", "snapshot"))
        assert b"resolved_violation" in run("diff", "before.json", "after.json", "--format", "json")
        ci = run("diff", "after.json", "before.json", "--format", "json",
                 "--fail-on-new-violation", expected=1)
        assert json.loads(ci)["ci"]["failed"]
    run("validate", root / "fixtures/policy.toml")
    assert b"deletion_issued" in run("lifecycle", root / "fixtures/lifecycle.json")
    print("Installed CLI checks passed")
