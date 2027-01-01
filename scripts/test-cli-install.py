"""Exercise source installation and use it as the rollback baseline in CI."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from quickstarts import quickstarts

if __name__ == "__main__":
    root = Path.cwd()
    with tempfile.TemporaryDirectory() as directory:
        dest = Path(directory)
        subprocess.run(["cargo", "install", "--locked", "--debug", "--path", "crates/cli",
                        "--root", directory], check=True)
        exe = dest / "bin" / ("cookie-inspector.exe" if os.name == "nt" else "cookie-inspector")

        def run(*args, expected=0, data=b""):
            p = subprocess.run([exe, *args], cwd=dest, input=data, capture_output=True, timeout=25)
            if p.returncode != expected or b"fixture-secret" in p.stdout + p.stderr:
                raise SystemExit("Unexpected CLI result")
            return p.stdout

        version = subprocess.check_output([sys.executable, "scripts/check-versions.py"]).split()[-1]
        if run("--version").strip() != b"cookie-inspector " + version:
            raise SystemExit("Unexpected installed CLI version")
        # Reproduce the standalone macOS CLI smoke test independently of the IDE.
        for secure in (False, True):
            field = b"sid=fixture-secret; SameSite=None" + (b"; Secure" if secure else b"")
            report = json.loads(run("inspect", "--evidence", "static", "--format", "json",
                                    data=field + b"\n"))
            found = any(f["rule"] == "samesite-none-insecure" for f in report["findings"])
            if not report["complete"] or found == secure:
                raise SystemExit("Unexpected installed CLI finding")
        quickstarts(root, dest, run)
        run("validate", root / "fixtures/policy.toml")
        assert b"deletion_issued" in run("lifecycle", root / "fixtures/lifecycle.json")
        print("Installed CLI checks passed")
        subprocess.run([sys.executable, "scripts/test-cli-archive.py", exe], check=True)
