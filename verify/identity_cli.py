"""Exercise the actual terminal prompts using throwaway, synthetic passwords."""
import errno
import json
import os
from pathlib import Path
import pty
import secrets
import select
import subprocess
import tempfile
import termios
import time

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "identity.sh"


def run(directory, op, passwords, label=None, expected=0):
    master, slave = pty.openpty()
    args = [SCRIPT, op, "deployment", directory]
    if label:
        args.append(label)
    try:
        process = subprocess.Popen(args, cwd=ROOT, stdin=slave, stderr=slave, stdout=subprocess.PIPE)
        output = b""
        end = time.monotonic() + 60
        pending = list(passwords)
        try:
            while process.poll() is None:
                if time.monotonic() > end:
                    raise RuntimeError(f"{op} did not finish")
                if not select.select([master], [], [], 0.1)[0]:
                    continue
                try:
                    output += os.read(master, 8192)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    break
                if pending and output.endswith(b"password: "):
                    if termios.tcgetattr(slave)[3] & termios.ECHO:
                        raise RuntimeError("Password prompt has echo enabled")
                    os.write(master, pending.pop(0) + b"\n")
            response = process.communicate(timeout=5)[0]
            if any(secret in output + response for secret in passwords):
                raise RuntimeError("A password was printed")
            if pending or process.returncode != expected or not termios.tcgetattr(slave)[3] & termios.ECHO:
                raise RuntimeError(f"Unexpected {op} outcome")
            return json.loads(response) if not expected else None
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
    finally:
        os.close(slave)
        os.close(master)


def main():
    admin, device = [secrets.token_urlsafe(32).encode() for _ in range(2)]
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "lab"
        root = run(path, "init", [admin, admin])
        first = run(path, "add", [admin, device, device], "spare")
        listed = run(path, "list", [admin])
        checked = run(path, "check", [device], "spare")
        if root["identity"] != first["identity"] or not first == listed == checked:
            raise RuntimeError("Identity changed across commands")
        run(path, "check", [admin], "spare", 1)
        revoked = run(path, "revoke", [admin], "spare")
        if revoked["devices"][0]["revoked"] != revoked["revision"]:
            raise RuntimeError("Revocation not recorded")
        run(path, "check", [device], "spare", 1)
        if path.stat().st_mode & 0o077:
            raise RuntimeError("Directory permissions too broad")
        for file in path.iterdir():
            if file.stat().st_mode & 0o077 or any(p in file.read_bytes() for p in (admin, device)):
                raise RuntimeError("Unsafe local file")
    print("Identity CLI and revocation passed in separate terminal sessions")


if __name__ == "__main__":
    main()
