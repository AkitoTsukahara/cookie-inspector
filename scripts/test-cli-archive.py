"""Build and exercise the release archive without exposing Rust tools at runtime."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import platform
import shutil
import ssl
import subprocess
import sys
import tempfile
from threading import Thread
import zipfile
from notices import guide as packaged_guide, checksum, host, notices, output, sha
from quickstarts import quickstarts

name = "cookie-inspector.exe" if os.name == "nt" else "cookie-inspector"
target = host()
version = output(sys.executable, "scripts/check-versions.py").split()[-1]
out = Path("target/candidates/cli")
out.mkdir(exist_ok=True, parents=True)
archive = out / f"cookie-inspector-{version}-{target}.zip"
subprocess.run(["cargo", "build", "--locked", "--release", "-p", "cookie-inspector-cli"], check=True)
files = notices("cookie-inspector-cli", target)
files["INSTALL.md"] = Path("docs/CLI-ARCHIVE.md").read_bytes()
files[name] = (Path("target/release") / name).read_bytes()
for guide in ["README.md", "README.ja.md", "QUICKSTART.ja.md", "QUICKSTART.md", "UPGRADING.md", "crates/cli/README.md"]:
    files["CLI.md" if guide.startswith("crates") else guide] = packaged_guide(guide)
with tempfile.TemporaryDirectory(dir=out) as staging:
    staged = Path(staging) / archive.name
    with zipfile.ZipFile(staged, "w", zipfile.ZIP_DEFLATED) as z:
        for filename, contents in files.items():
            z.writestr(filename, contents)
    staged.replace(archive)
digest = checksum(archive)

class Response(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.requests.append(self.path)
        self.send_response(302 if self.path == "/" else 200)
        self.send_header("Location", "/other")
        self.send_header("Set-Cookie", "sid=fixture-secret; HttpOnly")
        self.end_headers()

def test_network(run, dest):
    with HTTPServer(("127.0.0.1", 0), Response) as server:
        server.requests = []
        endpoint = f"127.0.0.1:{server.server_port}/"
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            data = run("inspect", "--fetch", "http://" + endpoint, "--format", "json")
            assert json.loads(data)["evidence"] == "issued"
            assert server.requests == ["/"]
        finally:
            server.shutdown()
            thread.join()
    # No custom trust anchors. A self-signed server must be rejected.
    key, cert = dest / "key.pem", dest / "cert.pem"
    openssl = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"
    subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-days", "1", "-subj", "/CN=localhost", "-keyout", key, "-out", cert],
                   capture_output=True, check=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    with HTTPServer(("127.0.0.1", 0), Response) as server:
        server.requests = []
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            assert not run("inspect", "--fetch", f"https://127.0.0.1:{server.server_port}/", expected=2)
            assert not server.requests
        finally:
            server.shutdown()
            thread.join()

with tempfile.TemporaryDirectory() as temp:
    dest = Path(temp)
    current = dest / "current"
    current.mkdir()
    exe = current / name
    previous = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("target/debug") / name
    shutil.copy2(previous, exe)
    env = {k: os.environ[k] for k in ["SystemRoot", "SYSTEMROOT", "WINDIR"] if k in os.environ}
    env.update(PATH=str(current), HOME=temp, TMPDIR=temp, TEMP=temp, TMP=temp)
    assert not shutil.which("cargo", path=env["PATH"])
    def run(*args, expected=0, data=b""):
        p = subprocess.run([exe, *args], env=env, cwd=dest, capture_output=True, input=data, timeout=25)
        if p.returncode != expected or b"fixture-secret" in p.stdout + p.stderr:
            raise RuntimeError("Unexpected installed CLI result")
        return p.stdout
    before = run("--version")
    assert sha(archive.read_bytes()) == digest.read_text().split()[0]
    stage = dest / "stage"
    with zipfile.ZipFile(archive) as z:
        assert set(z.namelist()) == set(files)
        z.extractall(stage)
    for filename, contents in files.items():
        assert (stage / filename).read_bytes() == contents
    (stage / name).chmod(0o755)
    backup = dest / "previous"
    current.rename(backup)
    stage.rename(current)
    assert run("--version").decode().strip() == "cookie-inspector " + version
    quickstarts(current, dest, run)
    run("inspect", "--fail-on", "high", expected=1, data=b"sid=fixture-secret; SameSite=None")
    run("inspect", expected=2, data=b"")
    test_network(run, dest)
    current.rename(stage)
    backup.rename(current)
    assert run("--version") == before and exe.read_bytes() == previous.read_bytes()
    print(target, platform.release(), "release install, negative TLS, redirect and rollback passed")
