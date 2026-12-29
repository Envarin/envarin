#!/usr/bin/env python3
"""Synthetic external API-key authority for the Envarin rotation lab.

The customer owns this directory. The private root never crosses the adapter
boundary. An application can call accepts() to check a supplied API key.
"""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import sqlite3
import sys
import time
from uuid import UUID, uuid4


def require(condition):
    if not condition:
        raise ValueError("Invalid rotation request")


def identifier(value):
    require(str(UUID(value)) == value)
    return value


def token(root, version):
    material = hmac.digest(root, b"envarin.lab/api-key-v1/" + version.encode(), "sha256")
    return "lab_" + base64.urlsafe_b64encode(material).decode()


def fingerprint(value):
    return hashlib.sha256(value.encode()).digest()


def initialize(path, binding):
    identifier(binding)
    path.mkdir(mode=0o700)
    root = secrets.token_bytes(32)
    (path / "root").write_bytes(root)
    version = str(uuid4())
    with sqlite3.connect(path / "authority.db") as db:
        db.execute("""CREATE TABLE credentials(
            version TEXT PRIMARY KEY, digest BLOB UNIQUE NOT NULL, activated INTEGER NOT NULL,
            cycle TEXT UNIQUE, previous TEXT, revoked INTEGER)""")
        db.execute("CREATE TABLE authority(binding TEXT PRIMARY KEY, current TEXT NOT NULL)")
        db.execute("INSERT INTO authority VALUES (?,?)", (binding, version))
        db.execute("INSERT INTO credentials VALUES (?,?,?,NULL,NULL,NULL)",
                   (version, fingerprint(token(root, version)), int(time.time())))


def accepts(db, value):
    return db.execute("SELECT 1 FROM credentials WHERE digest=? AND revoked IS NULL",
                      (fingerprint(value),)).fetchone() is not None


def transact(path, request):
    require(path.is_dir() and not path.is_symlink() and path.stat().st_mode & 0o077 == 0)
    root = (path / "root").read_bytes()
    require(len(root) == 32)
    binding = identifier(request["binding"])
    op, cycle = request["op"], request["cycle"]
    result = dict(op=op, binding=binding, cycle=cycle)
    with sqlite3.connect((path / "authority.db").as_uri()+"?mode=rw", uri=True) as db:
        db.execute("BEGIN IMMEDIATE")
        current, = db.execute("SELECT current FROM authority WHERE binding=?", (binding,)).fetchone()
        if op == "inspect":
            value = token(root, current)
            require(accepts(db, value))
            activated, = db.execute("SELECT activated FROM credentials WHERE version=?", (current,)).fetchone()
            return dict(result, version=current, value=value, activated=activated, status="active", overlap=True)
        identifier(cycle)
        previous = identifier(request["previous"])
        pair = db.execute("SELECT version,previous FROM credentials WHERE cycle=?", (cycle,)).fetchone()
        if op == "prepare":
            require(current == previous and accepts(db, token(root, previous)))
            if pair is None:
                # A second coordinator cannot open another overlap window.
                require(not db.execute("SELECT 1 FROM credentials WHERE previous=?", (previous,)).fetchone())
                version = str(uuid4())
                db.execute("INSERT INTO credentials VALUES (?,?,?,?,?,NULL)",
                           (version, fingerprint(token(root, version)), int(time.time()), cycle, previous))
            else:
                version, original = pair
                require(original == previous)
            value = token(root, version)
            require(accepts(db, value))
            return dict(result, previous=previous, version=version, value=value,
                        previous_status="active", status="active")
        version = identifier(request["version"])
        require(pair == (version, previous) and current in (previous, version) and previous != version)
        require(accepts(db, token(root, version)))
        if op == "retire":
            if current == previous:
                require(db.execute("UPDATE credentials SET revoked=? WHERE version=? AND revoked IS NULL",
                                   (int(time.time()), previous)).rowcount == 1)
                db.execute("UPDATE authority SET current=? WHERE binding=?", (version, binding))
            return dict(result, accepted=True)
        require(op == "verify")
        # A missing row, error, or inconsistent redirect cannot prove revocation.
        revoked, = db.execute("SELECT revoked FROM credentials WHERE version=?", (previous,)).fetchone()
        live = accepts(db, token(root, previous))
        require(live == (revoked is None) == (current == previous))
        return dict(result, previous=previous, version=version,
                    previous_status="active" if live else "revoked", status="active")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        if len(sys.argv) == 4 and sys.argv[1] == "init":
            initialize(Path(sys.argv[2]), sys.argv[3])
        else:
            require(len(sys.argv) == 2 and not sys.stdout.isatty())
            print(json.dumps(transact(Path(sys.argv[1]), json.load(sys.stdin))))
    except Exception:
        sys.exit("Provider operation unavailable")
