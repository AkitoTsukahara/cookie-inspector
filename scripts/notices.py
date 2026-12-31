"""Generate candidate inventories from locked graphs and actual bundled JARs."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
JARS = {
    "gson-2.13.2.jar": ("com.google.code.gson:gson:2.13.2",
                        "dd0ce1b55a3ed2080cb70f9c655850cda86c206862310009dcb5e5c95265a5e0"),
    "error_prone_annotations-2.41.0.jar": ("com.google.errorprone:error_prone_annotations:2.41.0",
                                            "a56e782b5b50811ac204073a355a21d915a2107fce13ec711331ad036f660fcc"),
}

def sha(data):
    return hashlib.sha256(data).hexdigest()

def output(*args):
    return subprocess.check_output(args, cwd=ROOT, encoding="utf-8").strip()

def notices(crate, target, jars=None):
    # Include build dependencies conservatively. This is not a linker map.
    tree = output("cargo", "tree", "--locked", "-p", crate, "--target", target,
                  "-e", "normal,build", "--prefix", "none", "--charset", "ascii")
    selected = {tuple(line.split()[:2]) for line in tree.splitlines()}
    packages = json.loads(output("cargo", "metadata", "--format-version", "1",
                                 "--locked", "--filter-platform", target))["packages"]
    inventory, texts = [], []
    for p in sorted(packages, key=lambda p: (p["name"], p["version"])):
        name, version = p["name"], p["version"]
        key = (name, "v" + version)
        if key not in selected:
            continue
        selected.remove(key)
        directory = Path(p["manifest_path"]).parent
        files = sorted(f for f in directory.iterdir() if f.is_file()
                       and re.match(r"^(LICENSE|NOTICE|COPYING|UNLICENSE|COPYRIGHT|MPL-2.0)", f.name, re.I))
        if p["source"] is None:
            files = [ROOT / "LICENSE"]
        if p["license_file"]:
            files.append(directory / p["license_file"])
        if not files or not p["license"]:
            raise ValueError("Review license for " + name)
        record = dict(name=name, version=version, license=p["license"], source=p["repository"] or p["source"])
        record["files"] = {f.name: sha(f.read_bytes()) for f in files}
        inventory.append(record)
        for f in sorted(set(files)):
            texts.append(f"--- {name} {version} / {f.name} ---\n" + f.read_text(encoding="utf-8"))
    if selected:
        raise ValueError(f"Unresolved dependency inventory: {selected}")
    if jars is not None:
        if set(jars) != set(JARS):
            raise ValueError("Review platform dependencies")
        for filename, (coord, expected) in JARS.items():
            if sha(jars[filename]) != expected:
                raise ValueError("Review changed JAR " + filename)
            group, name, version = coord.split(":")
            inventory.append(dict(name=name, version=version, license="Apache-2.0",
                                  source="https://repo.maven.apache.org/maven2/" +
                                  group.replace(".", "/") + f"/{name}/{version}/", sha256=expected))
        texts.append((ROOT / "licenses/Apache-2.0").read_text())
    rust = Path(output("rustc", "--print", "sysroot")) / "share/doc/rust/COPYRIGHT-library.html"
    if not rust.exists():
        raise RuntimeError("Install rust-docs for the selected toolchain")
    info = dict(target=target, rust=output("rustc", "--version"), packages=inventory)
    print(crate, target, len(inventory), "packages including build tools")
    return {"DEPENDENCIES.json": (json.dumps(info, indent=2) + "\n").encode(),
            "LICENSES.txt": "\n\n".join(texts).encode(), "COPYRIGHT-library.html": rust.read_bytes(),
            "LICENSE": (ROOT / "LICENSE").read_bytes(), "THIRD_PARTY.md": (ROOT / "THIRD_PARTY.md").read_bytes(),
            "MPL-2.0": (ROOT / "licenses/MPL-2.0").read_bytes()}

def guide(source):
    """Resolve checkout-relative links from outside the source tree."""
    path = ROOT / source
    revision = output("git", "rev-parse", "HEAD")
    def link(match):
        href = match[1]
        if href.startswith(("https://", "#")):
            return match[0]
        name, sep, anchor = href.partition("#")
        target = (path.parent / name).resolve(strict=True).relative_to(ROOT).as_posix()
        return f"](https://github.com/AkitoTsukahara/cookie-inspector/blob/{revision}/{target}{sep}{anchor})"
    return re.sub(r"\]\(([^)]+)\)", link, path.read_text(encoding="utf-8")).encode()


def host():
    return output("rustc", "--print", "host-tuple")

def checksum(archive):
    digest = sha(archive.read_bytes())
    path = archive.with_name(archive.name + ".sha256")
    path.write_text(f"{digest}  {archive.name}\n")
    return path

if __name__ == "__main__":
    (Path(sys.argv[1]) / "README.md").write_bytes(guide("crates/wasm/README.md"))
    (Path(sys.argv[1]) / "UPGRADING.md").write_bytes(guide("UPGRADING.md"))
    for file, data in notices("cookie-inspector-wasm", "wasm32-unknown-unknown").items():
        (Path(sys.argv[1]) / file).write_bytes(data)
