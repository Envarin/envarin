"""Metadata-only adapter and synthetic workload for the customer API-key lab."""
import hmac
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile

from api_keys import accepts, identifier, require, token, transact


def exchange(directory, request):
    require(request["metadata_only"] is True)
    op = request["op"]
    if op in ("inspect", "prepare", "retire", "verify"):
        result = transact(directory, request)
        result.pop("value", None)
        if op == "retire":
            result.update(previous=request["previous"], version=request["version"])
        return result

    require(op in ("deploy", "observe"))
    identifier(request["challenge"])
    instance = identifier(request["instance"])
    # The workload resolves its own material. Only opaque version coordinates
    # cross the Agent boundary. This lab mounts a private per-instance file.
    version = identifier(request["version"])
    pair = transact(directory, dict(request, op="verify"))
    require(op == "observe" or pair["previous_status"] == "active")
    with sqlite3.connect((directory / "authority.db").as_uri()+"?mode=rw", uri=True) as db:
        db.execute("BEGIN IMMEDIATE")
        expected = token((directory / "root").read_bytes(), version)
        require(accepts(db, expected))
        path = directory / ("instance-" + instance)
        if op == "deploy":
            require(accepts(db, token((directory / "root").read_bytes(), request["previous"])))
            with tempfile.NamedTemporaryFile(mode="w", dir=directory, delete=False) as out:
                out.write(expected)
                out.flush()
                os.fsync(out.fileno())
            os.replace(out.name, path)
            return dict(request, accepted=True)
        require(not path.is_symlink() and path.stat().st_mode & 0o077 == 0)
        installed = path.read_text()
        return dict(request, healthy=accepts(db, installed),
                    adopted=hmac.compare_digest(installed, expected))


if __name__ == "__main__":
    os.umask(0o077)
    try:
        require(len(sys.argv) == 2 and not sys.stdout.isatty())
        print(json.dumps(exchange(Path(sys.argv[1]), json.load(sys.stdin))))
    except Exception:
        sys.exit("Managed provider unavailable")
