import json
import re

def quickstarts(root, dest, run):
    for guide in ["QUICKSTART.ja.md", "QUICKSTART.md"]:
        examples = re.findall(r"printf '%s\\n' '([^']+)' > (before|after).txt",
                              (root / guide).read_text(encoding="utf-8"))
        assert [label for _, label in examples] == ["before", "after"]
        for field, label in examples:
            (dest / (label + ".txt")).write_text(field + "\n", encoding="utf-8")
            args = ["inspect", label + ".txt", "--url", "https://example.org/login",
                    "--evidence", "static"]
            run(*args, "--fail-on", "high", expected=1 if label == "before" else 0)
            (dest / (label + ".json")).write_bytes(run(*args, "--format", "snapshot"))
        assert b"resolved_violation" in run("diff", "before.json", "after.json", "--format", "json")
        ci = run("diff", "after.json", "before.json", "--format", "json",
                 "--fail-on-new-violation", expected=1)
        assert json.loads(ci)["ci"]["failed"]
