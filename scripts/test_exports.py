"""Round-trip synthetic inputs through the target tools without a cluster or remote daemon."""
import base64
import io
import json
import os
from pathlib import Path
import subprocess as sp
import tempfile

import yaml
from dotenv import dotenv_values

root = Path(__file__).resolve().parents[1]
fixtures = json.loads(sp.check_output(["dart", "apps/cli/test/export_formats.dart"], cwd=root))
rich, raw = fixtures["multiline"], fixtures["raw"]


def check(label, actual, expected):
    if actual != expected:
        raise RuntimeError(f"Unexpected round-trip for {label}")
    print("PASS", label)


check("JSON", json.loads(fixtures["json"]), rich)
check("Ansible YAML mapping", yaml.safe_load(fixtures["ansible"]), rich)
check("python-dotenv", dotenv_values(stream=io.StringIO(fixtures["dotenv"])), rich)
with tempfile.TemporaryDirectory() as folder:
    file = Path(folder) / "fixture"
    file.write_text(fixtures["shell"])
    shell = sp.check_output(["/bin/sh", "-ec", '. "$1"; /usr/bin/env -0', "test", str(file)], env={})
    parsed = dict(v.split("=", 1) for v in shell.decode().split("\0") if v.startswith("LAB_"))
    check("POSIX shell", parsed, rich)
    file.write_text(fixtures["pod"])
    result = sp.check_output(["kubectl", "--kubeconfig=/dev/null", "create", "secret", "generic",
        "sample", "--dry-run=client", "--from-env-file=" + str(file), "-o", "json"])
    check("kubectl", {k: base64.b64decode(v).decode() for k,v in json.loads(result)["data"].items()},raw)
    file.write_text(fixtures["docker"])
    result = sp.check_output(["docker", "run", "--pull=never", "--rm", "--network=none",
        "--env-file", str(file), "--entrypoint", "/usr/bin/env",
        os.environ.get("TEST_IMAGE", "nginx:1.27-alpine")])
    check("Docker", dict(v.split("=",1) for v in result.decode().splitlines() if v.startswith("LAB_")),raw)
