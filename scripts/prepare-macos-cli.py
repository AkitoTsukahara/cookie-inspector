"""Build an isolated ARM64 CLI candidate. Only --sign uses a local identity. Never notarizes."""
import argparse
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import zipfile

from notices import ROOT, checksum, guide, notices, output, sha

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--sign", action="store_true", help="Use approved APPLE_CLI_IDENTITY and APPLE_TEAM_ID")
args = parser.parse_args()
if platform.system() != "Darwin" or Path.cwd() != ROOT:
    parser.error("Run from the repository root on macOS")
if args.sign:
    identity = os.environ.get("APPLE_CLI_IDENTITY", "")
    team = os.environ.get("APPLE_TEAM_ID", "")
    if not (re.fullmatch(r"[A-Z0-9]{10}", team) and identity.startswith("Developer ID Application: ")
            and identity.endswith(f"({team})")):
        parser.error("Select the approved Developer ID Application identity and matching Apple team")
    if output("git", "status", "--porcelain"):
        parser.error("Use a clean checkout")

target = "aarch64-apple-darwin"
name = "cookie-inspector"
version = output(sys.executable, "scripts/check-versions.py").split()[-1]
env = dict(os.environ, CARGO_ENCODED_RUSTFLAGS=f"--remap-path-prefix={Path.home()}=/build")
subprocess.run(["cargo", "+stable", "build", "--release", "--locked", "--target", target,
                "--target-dir", "target", "-p", "cookie-inspector-cli"], env=env, check=True)
source = ROOT / "target" / target / "release" / name
if output("lipo", "-archs", str(source)) != "arm64" or any(
        path in source.read_bytes() for path in (b"/Users/", b"/home/")):
    raise SystemExit("Review CLI target and embedded build paths")
files = notices("cookie-inspector-cli", target)
files["INSTALL.md"] = Path("docs/CLI-ARCHIVE.md").read_bytes()
for path in ("README.md", "README.ja.md", "QUICKSTART.md", "QUICKSTART.ja.md", "UPGRADING.md", "crates/cli/README.md"):
    files["CLI.md" if path.startswith("crates") else path] = guide(path)

stage = Path(tempfile.mkdtemp(prefix="cli-arm64-", dir=ROOT / "target"))
binary = stage / name
binary.write_bytes(source.read_bytes())
binary.chmod(0o755)
print("Revision", output("git", "rev-parse", "HEAD"), "staging", stage.relative_to(ROOT))
if args.sign:
    subprocess.run(["codesign", "--force", "--sign", identity, "--options", "runtime",
                    "--timestamp", binary], check=True)
    subprocess.run([sys.executable, "scripts/check-macos-cli.py", str(binary),
                    "--team", team, "--before-notarization"], check=True)
else:
    print("Local rehearsal only. No Developer ID signing, notarization or publication.")

files[name] = binary.read_bytes()
prefix = "" if args.sign else "LOCAL-ONLY-"
archive = stage / f"{prefix}{name}-{version}-{target}.zip"
with zipfile.ZipFile(archive, "x", zipfile.ZIP_DEFLATED) as z:
    for filename, data in files.items():
        entry = zipfile.ZipInfo(filename)
        entry.create_system = 3
        entry.external_attr = (0o100755 if filename == name else 0o100644) << 16
        z.writestr(entry, data, zipfile.ZIP_DEFLATED)
with zipfile.ZipFile(archive) as z:
    if (z.namelist() != list(files) or any(z.read(k) != v for k, v in files.items())
            or z.getinfo(name).external_attr >> 16 != 0o100755):
        raise SystemExit("Archive verification failed")
checksum(archive)
print(archive.name, sha(archive.read_bytes()))
