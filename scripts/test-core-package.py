"""Verify the standalone core archive, including its lockfile and consumer examples."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

from notices import checksum, output

name = "cookie-inspector-core"
version = output(sys.executable, "scripts/check-versions.py").split()[-1]
folder = f"{name}-{version}"
out = Path("target/candidates/core")
out.mkdir(parents=True, exist_ok=False)
subprocess.run(["cargo", "+stable", "package", "--offline", "--locked", "-p", name], check=True)
archive = out / (folder + ".crate")
shutil.copyfile(Path("target/package") / archive.name, archive)

with tempfile.TemporaryDirectory() as temp:
    work = Path(temp)
    crate = work / folder
    with tarfile.open(archive) as package:
        for entry in package:
            path = Path(entry.name)
            if not entry.isfile() or path.parts[0] != folder or ".." in path.parts:
                raise ValueError("Unexpected archive member")
            target = work / path
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as dest:
                shutil.copyfileobj(package.extractfile(entry), dest)

    vcs = json.loads((crate / ".cargo_vcs_info.json").read_text())
    assert vcs["git"] == {"sha1": output("git", "rev-parse", "HEAD")}
    assert vcs["path_in_vcs"] == "crates/core"
    assert (crate / "LICENSE").read_bytes() == Path("LICENSE").read_bytes()
    readme = (crate / "README.md").read_text(encoding="utf-8")
    examples = re.findall(r"```rust\n(.*?)```", readme, re.S)
    if not examples:
        raise ValueError("No core usage examples")
    consumer = work / "consumer"
    (consumer / "src").mkdir(parents=True)
    (consumer / "Cargo.toml").write_text(
        '[package]\nname="consumer"\nversion="0.0.0"\nedition="2024"\n'
        f'[dependencies]\n{name} = {{ path = "../{folder}", version = "={version}" }}\n')
    (consumer / "src/main.rs").write_text(
        "fn main() {\n" + "\n".join("{" + block + "}" for block in examples) + "\n}\n")
    for toolchain in ["1.100.0", "stable"]:
        cargo = ["cargo", "+" + toolchain, "--offline"]
        for flags in [[], ["--features", "serde"]]:
            subprocess.run([*cargo, "test", "--locked", *flags], cwd=crate, check=True)
        subprocess.run([*cargo, "doc", "--locked", "--all-features", "--no-deps"], cwd=crate, check=True)
        subprocess.run([*cargo, "run"], cwd=consumer, check=True)
        print(toolchain, len(examples), "standalone core examples passed")
checksum(archive)
