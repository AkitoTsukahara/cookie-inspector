"""Build or check a macOS Marketplace variant. Signing is a separate local step."""
import argparse
import io
import json
import os
import platform
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

from notices import JARS, checksum, notices, output, sha

ARCHES = {"x86_64": "x86_64", "arm64": "aarch64"}
HELPER = "cookie-inspector-ide"
XML = "META-INF/plugin.xml"
ROOT = "cookie-inspector/"
LIB = ROOT + "lib/"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def entries(archive):
    files = {}
    with ZipFile(archive) as z:
        for item in z.infolist():
            if item.is_dir():
                continue
            name = item.filename
            require(name not in files and not name.startswith("/") and ".." not in name.split("/"),
                    "Unexpected archive path")
            files[name] = z.read(item)
    return files


def pack(files, stream):
    with ZipFile(stream, "w", ZIP_DEFLATED) as z:
        for name, data in sorted(files.items()):
            z.writestr(name, data)


def build(version, arch, target):
    host = ARCHES[platform.machine()]
    source = Path(f"ide/build/distributions/cookie-inspector-{version}-mac-{host}.zip")
    jar = LIB + f"cookie-inspector-{version}.jar"
    files = entries(source)
    require(set(files) == {jar, *(LIB + name for name in JARS)}, "Review Gradle distribution")
    plugin = entries(io.BytesIO(files[jar]))
    old = f"native/mac-{host}/{HELPER}"
    require([n for n in plugin if n.startswith("native/")] == [old], "Unexpected native files")
    del plugin[old]
    env = os.environ.copy()
    # Cargo gives encoded flags precedence over RUSTFLAGS.
    flags = env.get("CARGO_ENCODED_RUSTFLAGS")
    if flags is None:
        flags = "\x1f".join(env.get("RUSTFLAGS", "").split())
    remap = f"--remap-path-prefix={Path.home()}=/build"
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(filter(None, (flags, remap)))
    subprocess.run(["cargo", "build", "--release", "--locked", "--target", target,
                    "--bin", HELPER], check=True, env=env)
    plugin[f"native/mac-{ARCHES[arch]}/{HELPER}"] = Path("target", target, "release", HELPER).read_bytes()
    xml = ET.fromstring(plugin[XML])
    require(xml.findtext("version") == version, "Stale Gradle archive")
    xml.find("version").text = f"{version}-mac-{arch}"
    ET.SubElement(xml, "depends").text = "com.intellij.modules.idea"
    deps = ET.SubElement(xml, "dependencies")
    for module in ("os.mac", "arch." + arch):
        ET.SubElement(deps, "plugin", id="com.intellij.modules." + module)
    plugin[XML] = ET.tostring(xml, encoding="utf-8")
    buf = io.BytesIO()
    pack(plugin, buf)
    files[jar] = buf.getvalue()
    for name, data in notices("cookie-inspector-engine", target, {n: files[LIB+n] for n in JARS}).items():
        files[ROOT + "notices/" + name] = data
    return files


def check(files, version, arch, target, *, exercise=False):
    jar = LIB + f"cookie-inspector-{version}.jar"
    plugin = entries(io.BytesIO(files[jar]))
    xml = ET.fromstring(plugin[XML])
    expected = {"id": "dev.cookieinspector", "version": f"{version}-mac-{arch}",
                "name": "Cookie Inspector", "vendor": "AkitoTsukahara"}
    for key, value in expected.items():
        require(xml.findtext(key) == value, "Unexpected " + key)
    require(xml.find("idea-version").attrib == {"since-build": "263", "until-build": "263.*"},
            "Review supported builds")
    modules = ["com.intellij.modules.platform", "com.intellij.modules.idea"]
    require([d.text for d in xml.findall("depends") if not d.attrib] == modules
            and len(xml.findall("depends")) == len(modules)
            and len(xml.findall("dependencies")) == 1
            and not xml.find("dependencies").attrib
            and [d.tag for d in xml.find("dependencies")] == ["plugin", "plugin"]
            and [d.attrib for d in xml.findall("dependencies/plugin")] == [
                {"id": "com.intellij.modules.os.mac"}, {"id": "com.intellij.modules.arch." + arch}],
            "Wrong IDE, OS or architecture dependency")
    require(xml.findtext("description", "").strip() and plugin["META-INF/pluginIcon.svg"], "Missing listing")
    require({n for n in files if n.startswith(LIB)} == {jar, *(LIB + n for n in JARS)}, "Unknown JAR")
    for name, (_, digest) in JARS.items():
        require(sha(files[LIB + name]) == digest, "Unexpected dependency")
    notices_dir = ROOT + "notices/"
    expected_notices = {notices_dir + n for n in ("DEPENDENCIES.json", "LICENSE", "THIRD_PARTY.md",
                                         "LICENSES.txt", "MPL-2.0", "COPYRIGHT-library.html")}
    require(set(files) == expected_notices | {jar, *(LIB + n for n in JARS)}, "Unexpected ZIP contents")
    inventory = json.loads(files[notices_dir + "DEPENDENCIES.json"])
    require(inventory["target"] == target, "Wrong dependency inventory")
    require(all(files[name] for name in expected_notices), "Missing notice")
    for name in ("LICENSE", "THIRD_PARTY.md"):
        require(files[notices_dir + name] == Path(name).read_bytes(), "Stale notice")
    resource = f"native/mac-{ARCHES[arch]}/{HELPER}"
    require([n for n in plugin if n.startswith("native/")] == [resource], "Incorrect native path")
    data = plugin[resource]
    require(b"/Users/" not in data and b"/home/" not in data, "Local home path in helper")
    with tempfile.TemporaryDirectory() as folder:
        binary = Path(folder, HELPER)
        binary.write_bytes(data)
        require(output("lipo", "-archs", str(binary)) == arch, "Wrong Mach-O architecture")
        if exercise and platform.machine() == arch:
            binary.chmod(0o700)
            result = subprocess.run([binary], input=b'{"protocol":3,"fields":["sid=demo; SameSite=None"]}',
                                    capture_output=True, timeout=5, check=True)
            require(b"samesite-none-insecure" in result.stdout and b"demo" not in result.stdout,
                    "Unexpected helper response")
    print(expected["version"], "helper SHA-256", sha(data), "host-tested" if exercise and platform.machine() == arch
          else "static check")


def check_ide(idea, arch):
    info = json.loads((idea / "Resources/product-info.json").read_text())
    build = info["buildNumber"]
    require(info["productCode"] == "IU" and build.startswith("263."), "Expected IDEA 2026.3")
    cpu = {"arm64": "aarch64", "x86_64": "amd64"}[arch]
    require(any(p["os"] == "macOS" and p["arch"] == cpu for p in info["launch"]),
            "Wrong IDE operating system or CPU")
    require(arch in output("lipo", "-archs", str(idea / "MacOS/idea")).split(),
            "Wrong IDEA launcher architecture")
    return "IU-" + build


def check_report(reports, build, variant):
    folder = reports / build / "plugins/dev.cookieinspector" / variant
    verdict = folder / "verification-verdict.txt"
    require(list(reports.rglob(verdict.name)) == [verdict], "Missing or unexpected verifier report")
    require(verdict.read_text().strip() == "Compatible", "Plugin Verifier did not report Compatible")
    dependencies = (folder / "dependencies.txt").read_text().splitlines()
    require(dependencies and dependencies[0] == "dev.cookieinspector:" + variant
            and any("declaring module com.intellij.modules.platform" in line for line in dependencies)
            and not any(line.startswith(("+--- (failed)", "\\--- (failed)")) for line in dependencies),
            "Missing platform or unresolved direct dependency")


def verify(archive, arch, version, idea, verifier, reports):
    # Marketplace selectors are checked against plugin.xml, the helper and
    # the target IDE above, not resolved as installable plugin dependencies.
    build = check_ide(idea, arch)
    reports.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory() as home:
        subprocess.run(["java", f"-Dplugin.verifier.home.dir={home}", "-Xmx1600m",
                        "-jar", str(verifier), "check-plugin", str(archive), str(idea),
                        "-offline", "-ignore-os-arch", "-verification-reports-dir", str(reports)],
                       check=True)
    check_report(reports, build, f"{version}-mac-{arch}")
    print(build, arch, "Compatible (OS and CPU checked separately)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arch", choices=ARCHES)
    parser.add_argument("--check", type=Path, help="Inspect an already trusted ZIP, without rebuilding")
    parser.add_argument("--verify", type=Path, nargs=3, metavar=("IDE_CONTENTS", "VERIFIER_JAR", "NEW_REPORT_DIR"))
    args = parser.parse_args()
    if args.verify and not args.check:
        parser.error("--verify requires --check")
    version = output("python3", "scripts/check-versions.py").split()[-1]
    target = ARCHES[args.arch] + "-apple-darwin"
    archive = args.check
    if archive is None:
        files = build(version, args.arch, target)
        archive = Path(f"target/marketplace/unsigned/cookie-inspector-{version}-mac-{args.arch}.zip")
        archive.parent.mkdir(parents=True, exist_ok=True)
        with archive.open("xb") as stream:
            pack(files, stream)
        checksum(archive)
    check(entries(archive), version, args.arch, target, exercise=args.check is None)
    print(archive.name, "SHA-256", sha(archive.read_bytes()))
    if args.verify:
        verify(archive, args.arch, version, *args.verify)
