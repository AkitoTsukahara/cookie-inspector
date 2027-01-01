"""Exercise trusted local ZIPs with the macOS IDEA 263 inspection runner."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile
from notices import sha

idea = Path(sys.argv[1]).resolve()
previous = None if sys.argv[2] == "-" else Path(sys.argv[2]).resolve()
archives = [Path(p).resolve() for p in sys.argv[3:]]
if archives:
    candidate, = archives
else:
    candidate, = Path("target/candidates/ide").glob("*-mac-x86_64.zip")
assert sha(candidate.read_bytes()) == candidate.with_suffix(".zip.sha256").read_text().split()[0]
info = json.loads((idea / "Resources/product-info.json").read_text())
assert info["buildNumber"].startswith("263.")
launch = info["launch"][0]
with tempfile.TemporaryDirectory() as temp:
    base = Path(temp).resolve()
    project = base / "demo"
    for name in ["plugins", "config", "system", "log", "demo/.idea", "demo/src"]:
        (base / name).mkdir(parents=True)
    (project / ".idea/modules.xml").write_text('<project version="4"><component name="ProjectModuleManager"><modules><module fileurl="file://$PROJECT_DIR$/demo.iml" filepath="$PROJECT_DIR$/demo.iml"/></modules></component></project>')
    (project / "demo.iml").write_text('<module type="JAVA_MODULE" version="4"><component name="NewModuleRootManager"><content url="file://$MODULE_DIR$/src"/><orderEntry type="sourceFolder" forTests="false"/></component></module>')
    (project / "src/example.txt").write_text("Set-Cookie: sid=fixture-secret; SameSite=None\n")
    profile = base / "profile.xml"
    profile.write_text('<profile version="1.0"><option name="myName" value="Cookies"/><inspection_tool class="CookieInspector" enabled="true" level="WARNING" enabled_by_default="true"/></profile>')
    vm = base / "idea.vmoptions"
    vm.write_text((idea / "bin/idea.vmoptions").read_text() +
                  "\n-Djava.awt.headless=true\n-Didea.is.internal=false\n-Didea.trust.all.projects=true\n" +
                  "".join(f"-Didea.{d}.path={base/d}\n" for d in ["plugins","config","system","log"]))
    java = idea / "jbr/Contents/Home"
    env = dict(os.environ, IDEA_VM_OPTIONS=str(vm), IDEA_JDK=str(java))
    command = [str(java/"bin/java"), *filter(bool, vm.read_text().splitlines()),
               *[a.replace("$APP_PACKAGE/Contents", str(idea)) for a in launch["additionalJvmArguments"]],
               "-Didea.home.path=" + str(idea), "-cp",
               ":".join(str(idea/"lib"/j) for j in launch["bootClassPathJarNames"]),
               launch["mainClass"], "inspect", str(project), str(profile)]
    plugin = base / "plugins/cookie-inspector"
    disabled = base / "config/disabled_plugins.txt"
    steps = [("install", previous or candidate)]
    if previous:
        steps.append(("update", candidate))
    steps.extend([("restart", None), ("disable", None), ("enable", None)])
    if previous:
        steps.append(("rollback", previous))
    steps.append(("remove", None))
    for step, archive in steps:
        if archive or step == "remove":
            if plugin.exists():
                shutil.rmtree(plugin)
            if archive:
                with zipfile.ZipFile(archive) as z:
                    assert all(p.startswith("cookie-inspector/") and ".." not in Path(p).parts for p in z.namelist())
                    z.extractall(plugin.parent)
        if step == "disable":
            disabled.write_text("dev.cookieinspector\n")
        elif step == "enable":
            disabled.unlink(missing_ok=True)
        dest = base / step
        with (base / "process.log").open("w") as log:
            subprocess.run(command + [str(dest), "-v2"], env=env, stdout=log, stderr=subprocess.STDOUT,
                           check=True, timeout=180)
        xml = dest / "CookieInspector.xml"
        text = xml.read_text() if xml.exists() else ""
        active = step not in ("disable", "remove")
        if ("samesite-none-insecure" in text) != active:
            print([p.name for p in dest.glob("*.xml")])
            print([p.name for p in (base / "config").rglob("*") if "disable" in p.name])
            for line in (base / "log/idea.log").read_text().splitlines()[-350:]:
                if "cookieinspector" in line.lower() or "Cookie Inspector" in line:
                    print(line[:180].replace("fixture-secret", "[redacted]"))
            raise RuntimeError(step)
        assert "fixture-secret" not in text
        if active:
            assert "<highlighted_element>Set-Cookie</highlighted_element>" in text
        print(info["buildNumber"], step, "passed", flush=True)
