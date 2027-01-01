"""Compare an isolated core 0.1.0 candidate to the original GitHub source release."""
import argparse
import json
from pathlib import Path
import tarfile
import zipfile

from notices import output, sha

NAME = "cookie-inspector-core-0.1.0"
BASE = "adc05979622ed0bf604380439438d3e6b0668556"
HASHES = {
    NAME + ".crate": "f9a9fa76fd319ed7a7f5084546432c0d4674b5538865afa00f0fabcbabfc13b4",
    NAME + ".zip": "26d16456222bfc14e697934ced773cd6ab02c4555e69dacb631af5cd67af44b0",
}


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def files(archive):
    result = {}
    with tarfile.open(archive) as package:
        for item in package:
            require(item.isfile() and item.name.startswith(NAME + "/") and item.name not in result,
                    "Unexpected archive member")
            result[item.name] = package.extractfile(item).read()
    return result


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("github", type=Path, help="directory with the three v0.1.0 release assets")
parser.add_argument("--dry-run-dir", required=True, type=Path, help="fresh target directory used for cargo publish --dry-run")
args = parser.parse_args()
for name, digest in HASHES.items():
    require(sha((args.github / name).read_bytes()) == digest, "GitHub asset checksum changed")
require((args.github / "SHA256SUMS").read_text().splitlines() ==
        [f"{digest}  {name}" for name, digest in HASHES.items()], "Unexpected checksum file")
reference = files(args.github / (NAME + ".crate"))
with zipfile.ZipFile(args.github / (NAME + ".zip")) as z:
    require(len(z.namelist()) == len(reference) and {n: z.read(n) for n in z.namelist()} == reference,
            "GitHub ZIP and crate differ")

root = Path("target/candidates")
receipt = json.loads((root / "core.json").read_text())
head = output("git", "rev-parse", "HEAD")
require(receipt["commit"] == head and receipt["channel"] == "core", "Stale rehearsal")
candidate = root / "core" / (NAME + ".crate")
digest = sha(candidate.read_bytes())
require(digest == receipt["sha256"][candidate.name], "Candidate changed after rehearsal")
stage = args.dry_run_dir.resolve()
require(stage.parent == Path("target").resolve() and stage.name.startswith("publish-dry-run."),
        "Expected an isolated dry-run target")
archives = sorted((stage / "package").rglob("*.crate"))
require(archives, "Cargo did not retain a dry-run archive")
for archive in archives:
    require(archive.name == candidate.name and archive.resolve().is_relative_to(stage),
            "Unexpected dry-run archive")
    require(sha(archive.read_bytes()) == digest, "Dry run and rehearsal archives differ")
print("Verified dry-run outputs:", *(str(a.relative_to(stage)) for a in archives))

# Permit only the exact registry opt-in and clean VCS commit change.
for suffix, before in [("Cargo.toml", b"publish = false"), ("Cargo.toml.orig", b"publish.workspace = true")]:
    key = NAME + "/" + suffix
    require(reference[key].count(before) == 1, "Unrecognized reference manifest")
    reference[key] = reference[key].replace(before, b'publish = ["crates-io"]')
vcs = NAME + "/.cargo_vcs_info.json"
require(json.loads(reference[vcs]) == {"git": {"sha1": BASE}, "path_in_vcs": "crates/core"},
        "Unexpected release provenance")
reference[vcs] = reference[vcs].replace(BASE.encode(), head.encode())
require(files(candidate) == reference, "Review unexpected changes to the core 0.1.0 payload")
print("Verified GitHub assets, core payload and registry settings", head, digest)
