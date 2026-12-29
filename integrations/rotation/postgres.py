"""One fixed PostgreSQL role pair and its deployment destinations."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import sys
from uuid import uuid4

from api_keys import identifier, require


def private(path):
    require(Path(path).is_absolute())
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and info.st_mode & 0o077 == 0 and 0 < info.st_size <= 8192)
        value = stream.read(8193)
        require(len(value) == info.st_size)
        return value.rstrip(b'\r\n')


def connect(config):
    import psycopg
    pg = config["postgres"]
    host = pg["host"]
    tls = {} if host.startswith("/") else dict(sslmode="verify-full",
                                                sslrootcert=pg["ca"], gssencmode="disable")
    return psycopg.connect(host=host, port=pg["port"], dbname=pg["database"], user=pg["user"],
                           password=private(pg["password_file"]).decode(), connect_timeout=5,
                           options="-c statement_timeout=5000 -c lock_timeout=3000", **tls)


def step(conn, config, request, op):
    binding = identifier(config["binding"])
    cycle = identifier(request["cycle"])
    previous = None if op == "inspect" else identifier(request["previous"])
    version = verifier = sealed = None
    if op == "prepare":
        from cryptography.fernet import Fernet
        version = str(uuid4())
        password = secrets.token_urlsafe(36)
        # SCRAM uses a salt, not the role name. No plaintext password in SQL.
        verifier = conn.pgconn.encrypt_password(password.encode(), b"slot", b"scram-sha-256").decode()
        sealed = Fernet(private(config["key_file"])).encrypt(json.dumps(
            [binding, cycle, previous, version, password]).encode())
    elif op != "inspect":
        version = identifier(request["version"])
    return conn.execute(
        "SELECT envarin_rotation.step(%s,%s,%s,%s,%s,%s,%s)",
        (op, binding, cycle, previous, version, verifier, sealed)).fetchone()[0]


def exchange(config, request, mode):
    op = request["op"]
    require(request["metadata_only"] is True and request["binding"] == config["binding"])
    if mode == "provider":
        require(op in ("inspect", "prepare", "verify", "retire"))
        with connect(config) as conn:
            reply = step(conn, config, request, op)
        return {**request, **reply}

    require(mode == "rollout" and op in ("deploy", "observe"))
    instance = identifier(request["instance"])
    identifier(request["challenge"])
    target = config["targets"][instance]
    from cryptography.fernet import Fernet
    from destinations import rollout
    with connect(config) as conn:
        pair = step(conn, config, request, "delivery" if op == "deploy" else "observation")
        data = Fernet(private(config["key_file"])).decrypt(bytes.fromhex(pair["material"]))
        binding, cycle, previous, version, password = json.loads(data)
        require([binding, cycle, previous, version] ==
                [request[k] for k in ("binding", "cycle", "previous", "version")])
        # Serialize delivery against retirement, including delayed retries.
        return rollout(target, request, pair["previous_user"], pair["username"], password)


if __name__ == "__main__":
    try:
        _, mode, path, digest = sys.argv
        raw = Path(path).read_bytes()
        require(Path(path).is_absolute() and hashlib.sha256(raw).hexdigest() == digest)
        print(json.dumps(exchange(json.loads(raw), json.load(sys.stdin), mode)))
    except Exception:
        sys.exit("Provider operation unavailable")
