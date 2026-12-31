"""Check the classifier and packaged executable in a disposable plugin directory."""
import io
import json
import platform
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

system = {"Darwin":"mac", "Linux":"linux", "Windows":"windows"}[platform.system()]
cpu = {"amd64":"x86_64", "arm64":"aarch64"}.get(platform.machine().lower(), platform.machine().lower())
if cpu == "x86_64" and system != "mac":
    cpu = "amd64"
target = f"{system}-{cpu}"
name = "cookie-inspector-ide" + (".exe" if system == "windows" else "")
archive, = Path("ide/build/distributions").glob(f"*-{target}.zip")
with tempfile.TemporaryDirectory() as temp:
    plugins = Path(temp)/"plugins"
    folder = plugins/"cookie-inspector"
    for stage in ("install", "replace"):
        if folder.exists():
            shutil.rmtree(folder)
        with zipfile.ZipFile(archive) as z:
            z.extractall(plugins)
        jar, = (folder/"lib").glob("cookie-inspector-*.jar")
        with zipfile.ZipFile(io.BytesIO(jar.read_bytes())) as z:
            path = f"native/{target}/{name}"
            assert [entry for entry in z.namelist() if entry.startswith("native/") and not entry.endswith("/")] == [path]
            assert b"dev.cookieinspector" in z.read("META-INF/plugin.xml")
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
