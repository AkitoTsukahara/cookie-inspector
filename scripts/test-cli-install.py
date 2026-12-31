"""Exercise source installation and use it as the rollback baseline in CI."""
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

        def run(*args, expected=0):
            p = subprocess.run([exe, *args], cwd=dest, capture_output=True)
            if p.returncode != expected or b"fixture-secret" in p.stdout + p.stderr:
                raise SystemExit("Unexpected CLI result")
            return p.stdout

        run("--version")
        quickstarts(root, dest, run)
        run("validate", root / "fixtures/policy.toml")
        assert b"deletion_issued" in run("lifecycle", root / "fixtures/lifecycle.json")
        print("Installed CLI checks passed")
        subprocess.run([sys.executable, "scripts/test-cli-archive.py", exe], check=True)
