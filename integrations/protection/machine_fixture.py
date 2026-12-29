"""Disposable protected workload fixture shared with the server lab."""
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent


def profile(home, issuer, api, client):
    config = json.loads(subprocess.check_output(
        [sys.executable, "-I", HERE/"fixture.py", home, os.environ["SOFTHSM_MODULE"],
         os.environ["SOFTHSM_UTIL"]], timeout=10))
    directory = home/"protected"
    data = dict(directory=str(directory), label="worker", purpose="workload",
                issuer=issuer, api=api, client=client, python=sys.executable,
                helper=str(HERE/"protect.py"), provider=config)
    path = home/"machine.json"
    path.touch(mode=0o600)
    path.write_text(json.dumps(data))
    return path, directory
