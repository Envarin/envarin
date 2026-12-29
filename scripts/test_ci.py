"""Exercise the installed native diff command with synthetic repository files."""
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def compare(base, candidate, expected, code):
    with tempfile.TemporaryDirectory() as directory:
        files = [Path(directory) / name for name in ("base.json", "next.json")]
        for path, data in zip(files, (base, candidate)):
            path.write_text(json.dumps(data), encoding="utf-8")
        result = subprocess.run([ROOT / "scripts/ci.sh", "diff", *files], capture_output=True,
                                text=True, timeout=15, check=False)
        if result.returncode != code or "PRIVATE" in result.stdout + result.stderr:
            raise RuntimeError("Unexpected diff status or disclosed fixture data")
        if expected is None:
            if result.stdout:
                raise RuntimeError("Malformed contract produced a report")
        elif json.loads(result.stdout)["compatibility"] != expected:
            raise RuntimeError("Unexpected compatibility")


def contract(limit):
    return dict(schemaVersion=1, application="PRIVATE_APP",
                variables={"PRIVATE_POOL": dict(type="integer", maximum=limit)})


compare(contract(50), contract(50), "identical", 0)
compare(contract(50), contract(70), "compatible", 0)
compare(contract(50), contract(10), "incompatible", 3)
compare(contract(50), {"PRIVATE_INVALID": "PRIVATE_VALUE"}, None, 1)
print("PASS  Offline compatibility, redaction and exit codes")
