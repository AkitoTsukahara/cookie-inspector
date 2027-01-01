"""Check a trusted local ARM64 CLI before notarization or after download. Never executes it."""
import argparse
from pathlib import Path
import re
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("binary", type=Path)
parser.add_argument("--team", required=True, help="Approved Apple Team ID")
parser.add_argument("--before-notarization", action="store_true", help="Only check CPU and Developer ID signature")
args = parser.parse_args()
binary = args.binary.resolve(strict=True)
if not binary.is_file() or binary.name != "cookie-inspector":
    parser.error("Expected the standalone cookie-inspector executable")
if subprocess.check_output(["lipo", "-archs", binary]).strip() != b"arm64":
    parser.error("Expected arm64")
if any(prefix in binary.read_bytes() for prefix in (b"/Users/", b"/home/")):
    parser.error("Review embedded build paths")
if not re.fullmatch(r"[A-Z0-9]{10}", args.team):
    parser.error("Invalid Apple Team ID")
# Apple Developer ID intermediate, Developer ID Application leaf and approved team.
requirement = ('anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists '
               'and certificate leaf[field.1.2.840.113635.100.6.1.13] exists '
               f'and certificate leaf[subject.OU] = "{args.team}"')
if subprocess.run(["codesign", "--verify", "--strict", "-R=" + requirement, binary]).returncode:
    parser.error("Expected a valid Developer ID Application signature from the approved team")
details = subprocess.run(["codesign", "-dvvv", binary], check=True, capture_output=True).stderr
if b"runtime" not in next((s for s in details.splitlines() if s.startswith(b"CodeDirectory ")), b""):
    parser.error("Hardened Runtime required")
if not any(line.startswith(b"Timestamp=") for line in details.splitlines()):
    parser.error("Secure timestamp required")
if args.before_notarization:
    print("Signature preflight only. Notarization and Gatekeeper assessment pending.")
else:
    subprocess.run(["spctl", "--assess", "--type", "execute", binary], check=True)
    print("Local execution assessment passed. Confirm the Apple submission and test first launch on M4.")
