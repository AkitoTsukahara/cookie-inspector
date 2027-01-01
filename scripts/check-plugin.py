"""Check the classifier and packaged executable in a disposable plugin directory."""
import io
import json
import platform
import shutil
import subprocess
import sys
import tempfile
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
from notices import checksum, host, notices, sha

system = {"Darwin":"mac", "Linux":"linux", "Windows":"windows"}[platform.system()]
cpu = {"amd64":"x86_64", "arm64":"aarch64"}.get(platform.machine().lower(), platform.machine().lower())
if cpu == "x86_64" and system != "mac":
    cpu = "amd64"
target = f"{system}-{cpu}"
name = "cookie-inspector-ide" + (".exe" if system == "windows" else "")
version = subprocess.check_output([sys.executable, "scripts/check-versions.py"], text=True).split()[-1]
archive, = Path("ide/build/distributions").glob(f"*-{target}.zip")
# Keep the Gradle output intact. Only the inspected candidate ZIP is distributable.
output = Path("target/candidates/ide")
output.mkdir(parents=True, exist_ok=True)
candidate = output / archive.name
with zipfile.ZipFile(archive) as source:
    jars = {Path(n).name: source.read(n) for n in source.namelist()
            if n.endswith(".jar") and not Path(n).name.startswith("cookie-inspector-")}
    files = notices("cookie-inspector-engine", host(), jars)
    with zipfile.ZipFile(candidate, "w", zipfile.ZIP_DEFLATED) as z:
        for item in source.infolist():
            z.writestr(item, source.read(item))
        for filename, contents in files.items():
            z.writestr("cookie-inspector/notices/" + filename, contents)
digest = checksum(candidate)
assert digest.read_text().split()[0] == sha(candidate.read_bytes())
with tempfile.TemporaryDirectory() as temp:
    plugins = Path(temp)/"plugins"
    folder = plugins/"cookie-inspector"
    for stage in ("install", "replace"):
        if folder.exists():
            shutil.rmtree(folder)
        with zipfile.ZipFile(candidate) as z:
            z.extractall(plugins)
        for filename, contents in files.items():
            assert (folder/"notices"/filename).read_bytes() == contents
        jar, = (folder/"lib").glob("cookie-inspector-*.jar")
        with zipfile.ZipFile(io.BytesIO(jar.read_bytes())) as z:
            path = f"native/{target}/{name}"
            assert [entry for entry in z.namelist() if entry.startswith("native/") and not entry.endswith("/")] == [path]
            descriptor = ET.fromstring(z.read("META-INF/plugin.xml"))
            assert descriptor.findtext("id") == "dev.cookieinspector"
            assert descriptor.findtext("name") == "Cookie Inspector"
            assert descriptor.findtext("vendor") == "AkitoTsukahara"
            assert descriptor.findtext("version") == version
            assert descriptor.find("idea-version").attrib == {"since-build": "261", "until-build": "261.*"}
            assert descriptor.findtext("description", "").strip()
            assert z.read("META-INF/THIRD_PARTY.md") == Path("THIRD_PARTY.md").read_bytes()
            binary = Path(temp)/name
            binary.write_bytes(z.read(path))
            binary.chmod(0o700)
        for protocol in (2, 3):
            request = json.dumps({"protocol":protocol,"fields":["sid=fixture-secret; SameSite=None"]}).encode()
            response = subprocess.check_output([str(binary)],input=request,timeout=10,cwd=temp)
            assert b"fixture-secret" not in response
            assert any(r["rule"]=="samesite-none-insecure" for r in json.loads(response)["rows"][0])
        binary.unlink()
        print(target, stage, "helper passed")
    shutil.rmtree(folder)
    assert not list(plugins.iterdir())
