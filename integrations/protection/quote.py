#!/usr/bin/python3 -I
"""Quote an operator-selected restricted RSA AK. Only stdin/stdout carry evidence."""
import base64
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def quote(handle, selection, nonce, tcti="device:/dev/tpmrm0"):
    if not (re.fullmatch(r"0x81[0-9a-f]{6}", handle) and re.fullmatch("[0-9a-f]{64}", nonce)
            and re.fullmatch(r"(?:[0-9]|1[0-9]|2[0-3])(?:,(?:[0-9]|1[0-9]|2[0-3])){0,23}", selection)):
        raise ValueError()
    with tempfile.TemporaryDirectory() as work:
        subprocess.run(["/usr/bin/tpm2_quote", "-T", tcti, "-c", handle, "-l", "sha256:"+selection,
                        "-q", nonce, "-g", "sha256", "--scheme", "rsassa", "-f", "plain",
                        "-m", "quote", "-s", "signature"], cwd=work, input=b"", check=True,
                       capture_output=True, timeout=6)
        return {k: base64.b64encode((Path(work)/k).read_bytes()).decode() for k in ("quote","signature")}


if __name__ == "__main__":
    try:
        print(json.dumps(quote(sys.argv[1], sys.argv[2], sys.stdin.read(65))))
    except Exception:
        sys.exit(1)
