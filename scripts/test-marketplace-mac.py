"""Negative checks for the unsigned macOS variants built by CI."""
import io
import runpy
import tempfile
import unittest
from pathlib import Path

mac = runpy.run_path(str(Path(__file__).with_name("marketplace-mac.py")))
version = mac["output"]("python3", "scripts/check-versions.py").split()[-1]


class MarketplaceTest(unittest.TestCase):
    def test_selectors_and_binary(self):
        for arch, cpu in mac["ARCHES"].items():
            variant = f"{version}-mac-{arch}"
            files = mac["entries"](Path(f"target/marketplace/unsigned/cookie-inspector-{variant}.zip"))
            jar = f"cookie-inspector/lib/cookie-inspector-{version}.jar"
            plugin = mac["entries"](io.BytesIO(files[jar]))
            target = cpu + "-apple-darwin"
            mac["check"](files, version, arch, target)
            for field, old, new, reason in [
                (mac["XML"], b"modules.os.mac", b"modules.os.linux", "dependency"),
                (mac["XML"], b"modules.arch." + arch.encode(), b"modules.arch.invalid", "dependency"),
                (f"native/mac-{cpu}/cookie-inspector-ide", b"", b"/Users/example/", "home path"),
            ]:
                with self.subTest(arch=arch, field=field, old=old):
                    stream = io.BytesIO()
                    mac["pack"]({**plugin, field: plugin[field].replace(old, new, 1)}, stream)
                    with self.assertRaisesRegex(ValueError, reason):
                        mac["check"]({**files, jar: stream.getvalue()}, version, arch, target)

    def test_verdict_is_required_even_when_cli_exits_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            reports = Path(tmp)
            build = "IU-263.1"
            variant = version + "-mac-arm64"
            folder = reports / build / "plugins/dev.cookieinspector" / variant
            folder.mkdir(parents=True)
            args = (reports, build, variant)
            with self.assertRaises(ValueError):
                mac["check_report"](*args)
            deps = folder / "dependencies.txt"
            deps.write_text(f"dev.cookieinspector:{variant}\n"
                            "\\--- com.intellij:263.1 [declaring module com.intellij.modules.platform]\n")
            verdict = folder / "verification-verdict.txt"
            verdict.write_text("2 missing mandatory dependencies")
            with self.assertRaises(ValueError):
                mac["check_report"](*args)
            verdict.write_text("Compatible\n")
            mac["check_report"](*args)
            deps.write_text(deps.read_text() + "+--- (failed) unexpected.plugin\n")
            with self.assertRaises(ValueError):
                mac["check_report"](*args)


if __name__ == "__main__":
    unittest.main()
