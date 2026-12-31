"""Check the normalized .crate contents without registry writes or local source paths."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
from notices import checksum

root = Path.cwd()
names = ["core", "report", "observe", "engine", "cli"]
packages = ["cookie-inspector-" + name for name in names]
version = subprocess.check_output([sys.executable, "scripts/check-versions.py"], text=True).split()[-1]
out = root / "target/candidates/crates"
out.mkdir(parents=True, exist_ok=True)

with tempfile.TemporaryDirectory() as temp:
    work = Path(temp)
    patches = []
    for name in packages:
        # Resolve the dependency graph below, after all unpublished archives exist.
        subprocess.run(["cargo", "package", "--locked", "--offline", "--allow-dirty",
                        "--no-verify", "--exclude-lockfile", "-p", name], check=True)
        folder = f"{name}-{version}"
        archive = shutil.copy2(root / "target/package" / (folder + ".crate"), out)
        checksum(Path(archive))
        with tarfile.open(archive) as bundle:
            for entry in bundle:
                path = Path(entry.name)
                assert entry.isfile() and path.parts[0] == folder and ".." not in path.parts
                assert "cookie-inspector-ide" not in entry.name
                if name in packages[-2:]:
                    assert path.parts[1] != "tests"
                target = work / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(bundle.extractfile(entry).read())
        crate = work / folder
        for file in ["LICENSE", "README.md", "Cargo.toml"]:
            assert (crate / file).stat().st_size
        assert (crate / "LICENSE").read_bytes() == (root / "LICENSE").read_bytes()
        if name in packages[-2:]:
            assert (crate / "MPL-2.0").read_bytes() == (root / "licenses/MPL-2.0").read_bytes()
            assert (crate / "THIRD_PARTY.md").read_bytes() == (root / "THIRD_PARTY.md").read_bytes()
        patches.append(f'{name} = {{ path = "{folder}" }}')
    # Patch the isolated consumer only. Unpacked manifests remain byte-identical.
    manifest = ('[package]\nname="consumer"\nversion="0.0.0"\nedition="2024"\n'
                '[workspace]\nresolver="3"\nmembers=["cookie-inspector-*"]\n'
                '[dependencies]\nhttp="1"\nserde_json="1"\n')
    manifest += "".join(f'{p} = "={version}"\n' for p in packages[:-1])
    (work / "Cargo.toml").write_text(manifest + "[patch.crates-io]\n" + "\n".join(patches))
    shutil.copy2("Cargo.lock", work)
    (work / "src").mkdir()
    (work / "fixtures").mkdir()
    for file in ["snapshot-v1-null.json", "snapshot-v2.json", "lifecycle.json"]:
        shutil.copy2(root / "fixtures" / file, work / "fixtures")
    for file in ["contracts", "response"]:
        # Preserve the examples' relative fixture paths.
        shutil.copy2(root / "examples" / (file + ".rs"), work / "src" / (file + ".rs"))
        with (work / "Cargo.toml").open("a") as f:
            f.write(f'\n[[bin]]\nname="{file}"\npath="src/{file}.rs"\n')
    def cargo(toolchain, *args):
        return ["cargo", "+" + toolchain, *args, "--offline"]
    graph = json.loads(subprocess.check_output(cargo("stable", "metadata", "--format-version", "1"), cwd=work))
    local = {p["name"]: Path(p["manifest_path"]) for p in graph["packages"] if p["source"] is None}
    assert set(local) == set(packages + ["consumer"])
    assert all(work.resolve() in path.resolve().parents for path in local.values())
    dependencies = {p["name"]: [{k: d[k] for k in ("name", "req", "kind", "optional")}
                                 for d in p["dependencies"]]
                    for p in graph["packages"] if p["name"] in packages}
    resolved = [{k: p[k] for k in ("name", "version", "license", "repository")}
                for p in graph["packages"] if p["name"] != "consumer"]
    inventory = dict(requirements=dependencies, isolated_workspace=resolved)
    (out / "DEPENDENCIES.json").write_text(json.dumps(inventory, indent=2) + "\n")
    for toolchain in ["1.100.0", "stable"]:
        for args in [
            ["test", "-p", packages[0]], ["test", "-p", packages[0], "--features", "serde"],
            ["test", "--workspace"], ["doc", "--workspace", "--no-deps"],
            ["run", "--bin", "contracts"], ["run", "--bin", "response"],
        ]:
            subprocess.run(cargo(toolchain, *args, "--locked"), cwd=work, check=True)
        print(toolchain, "isolated crate checks passed")
