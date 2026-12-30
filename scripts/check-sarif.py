"""Validate synthetic CLI output without uploading source or results."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from jsonschema import Draft7Validator
from sarif.loader import load_sarif_file

schema = Path(sys.argv[1]).read_bytes()
assert hashlib.sha256(schema).hexdigest() == "c96eb2d311c37b0a38cbd18c52d79a68f778bbd2d831abed7412d9850740f785"
validator = Draft7Validator(json.loads(schema))
with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    source = root / "sample.txt"
    data = b"sid=fixture-secret; SameSite=None\r\n\r\nother=fixture-secret; SameSite=None\n"
    source.write_bytes(data)
    policy = root / "policy.toml"
    policy.write_text("version=1\n[[suppress]]\nrule='samesite-none-insecure'\ncookie='sid'\nreason='fixture-secret'\n")
    for file_input in [True, False]:
        args = ["target/debug/cookie-inspector", "inspect", "--format", "sarif", "--policy", str(policy)]
        if file_input:
            args.append(str(source))
        output = subprocess.check_output(args, input=None if file_input else data)
        assert b"fixture-secret" not in output and str(root).encode() not in output
        doc = json.loads(output)
        validator.validate(doc)
        results = doc["runs"][0]["results"]
        assert any(r["suppressions"][0]["kind"] == "external" for r in results if r.get("suppressions"))
        assert any("Unknown" in r["message"]["text"] for r in results)
        report = root / "result.sarif"
        report.write_bytes(output)
        records = load_sarif_file(str(report)).get_records()
        assert len(records) == len(results)
        if file_input:
            assert {r["Location"] for r in records} == {"sample.txt"}
            assert sorted(int(r["Line"]) for r in records if r["Code"] == "samesite-none-insecure") == [1, 3]
        else:
            assert all("locations" not in r for r in results)
        print("file" if file_input else "stdin", len(records), "results validated and imported")
