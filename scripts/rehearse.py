"""Generate fresh local candidates, record provenance and exercise fail-closed recovery."""
import base64
import hashlib
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

from notices import host, output, sha

COMMANDS = {
    "core": [sys.executable, "scripts/test-core-package.py"],
    "crates": [sys.executable, "scripts/test-crates.py"],
    "npm": ["scripts/test-consumers.sh"],
    "npm-public": ["scripts/test-consumers.sh", "npm-public"],
    "cli": [sys.executable, "scripts/test-cli-install.py"],
    "ide": [sys.executable, "scripts/check-plugin.py"],
}


def digests(folder):
    return {p.name: sha(p.read_bytes()) for p in sorted(folder.iterdir()) if p.is_file()}


def verify(folder, expected):
    if {p.name for p in folder.iterdir()} != set(expected) or digests(folder) != expected:
        raise ValueError("Candidate set changed")


def recover(folder, expected, archive):
    # A fresh copy stands in for the last approved set on a first release.
    with tempfile.TemporaryDirectory() as tmp:
        backup = shutil.copytree(folder, Path(tmp) / "backup")
        active = shutil.copytree(folder, Path(tmp) / "active")
        verify(active, expected)
        for failure in ("changed", "missing"):
            item = active / archive
            if failure == "changed":
                with item.open("ab") as f:
                    f.write(b"corrupt")
                # Even replacing the adjacent checksum must not bypass the receipt.
                (active / (archive + ".sha256")).write_text(f"{sha(item.read_bytes())}  {archive}\n")
            else:
                item.unlink()
            try:
                verify(active, expected)
            except ValueError:
                verify(backup, expected)
                active.rename(Path(tmp) / failure)
                shutil.copytree(backup, active)
                verify(active, expected)
            else:
                raise RuntimeError("Failed to stop a partial rollout")


def members(path):
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as z:
            return sorted(i.filename for i in z.infolist() if not i.is_dir())
    with tarfile.open(path) as t:
        return sorted(i.name for i in t if i.isfile())


def record(channel, folder, revision):
    version = output(sys.executable, "scripts/check-versions.py").split()[-1]
    tools = {"rust": output("rustc", "--version"), "cargo": output("cargo", "--version"),
             "python": platform.python_version()}
    target = host()
    if channel in ("npm", "npm-public"):
        target = "wasm32-unknown-unknown"
        for name in ("node", "npm", "wasm-bindgen"):
            tools[name] = output(name, "--version")
        archives = [f"akito_tsukahara-cookie-inspector-wasm-{version}.tgz"]
    elif channel in ("core", "crates"):
        tools["minimum"] = output("rustc", "+1.100.0", "--version")
        crates = ("core",) if channel == "core" else ("core", "report", "observe", "engine", "cli")
        archives = [f"cookie-inspector-{name}-{version}.crate" for name in crates]
    elif channel == "ide":
        tools["java"] = output("java", "--version").splitlines()[0]
        tools["gradle"] = next(line.split("=", 1)[1].split("/")[-1] for line in
                               Path("ide/gradle/wrapper/gradle-wrapper.properties").read_text().splitlines()
                               if line.startswith("distributionUrl="))
        tools["gradle_wrapper"] = sha(Path("ide/gradle/wrapper/gradle-wrapper.properties").read_bytes())
        archives = [p.name for p in folder.glob(f"cookie-inspector-{version}-*.zip")]
        if len(archives) != 1:
            raise ValueError("Expected one host plugin")
    else:
        archives = [f"cookie-inspector-{version}-{target}.zip"]
    expected = digests(folder)
    names = set(archives) | {a + ".sha256" for a in archives}
    if channel == "crates":
        names.add("DEPENDENCIES.json")
    if set(expected) != names:
        raise ValueError("Unexpected candidate set")
    for archive in archives:
        if (folder / (archive + ".sha256")).read_text().strip() != f"{expected[archive]}  {archive}":
            raise ValueError("Incorrect archive checksum")
    receipt = dict(channel=channel, version=version, commit=revision, target=target,
                   system=platform.system(), release=platform.release(), host=host(), tools=tools,
                   cargo_lock=sha(Path("Cargo.lock").read_bytes()), unsigned=True,
                   sha256=expected, contents={a: members(folder / a) for a in archives})
    if channel in ("npm", "npm-public"):
        archive = archives[0]
        expected_files = {"package/" + name for name in (
            "package.json", "LICENSE", "README.md", "DEPENDENCIES.json", "THIRD_PARTY.md",
            "UPGRADING.md", "LICENSES.txt", "MPL-2.0", "COPYRIGHT-library.html", "web/package.json")}
        expected_files.update(f"package/{mode}/{name}" for mode in ("node", "web")
                              for name in ("index.js", "index.d.ts", "index_bg.wasm", "index_bg.wasm.d.ts"))
        with tarfile.open(folder / archive) as package:
            if (not all(item.isfile() for item in package) or
                    sorted(package.getnames()) != sorted(expected_files)):
                raise ValueError("Review npm tarball contents")
            manifest = json.loads(Path("crates/wasm/package.json").read_text())
            if channel == "npm-public":
                del manifest["private"]
                manifest["publishConfig"] = dict(registry="https://registry.npmjs.org/",
                                                 access="public", tag="latest")
            if json.load(package.extractfile("package/package.json")) != manifest:
                raise ValueError("Unexpected npm package metadata")
            receipt["package"] = manifest["name"]
            receipt["private"] = manifest.get("private", False)
        digest = hashlib.sha512((folder / archive).read_bytes()).digest()
        receipt["integrity"] = "sha512-" + base64.b64encode(digest).decode("ascii")
    verify(folder, expected)
    recover(folder, expected, archives[-1])
    verify(folder, expected)
    return receipt


def clean_revision():
    if output("git", "status", "--porcelain", "--untracked-files=normal"):
        raise RuntimeError("Use a clean checkout for rehearsal")
    return output("git", "rev-parse", "HEAD")


if __name__ == "__main__":
    channel, = sys.argv[1:]
    command = COMMANDS[channel]
    revision = clean_revision()
    folder = Path("target/candidates") / channel
    if folder.exists():
        raise SystemExit("Preserve the previous candidates and use a fresh checkout")
    subprocess.run(command, check=True)
    receipt = record(channel, folder, revision)
    if clean_revision() != revision:
        raise RuntimeError("Revision changed during generation")
    data = json.dumps(receipt, sort_keys=True, indent=2)
    (folder.parent / (channel + ".json")).write_text(data + "\n", encoding="utf-8")
    print(data)
    print(channel, "tamper, missing file and restore checks passed")
