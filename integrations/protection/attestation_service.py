"""One device per service profile. No remote file paths, URLs or policy input."""
import argparse
import hmac
import json
import logging
import os
from pathlib import Path
import re
import socket
import socketserver
import ssl
import struct
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
import governance as g
import verifier as v
from verifier import require

MAX_LOG = 16 * 1024 * 1024
MAX_REQUEST = 8192
MAX_REPLY = 1024
PROTOCOL = "envarin-attestation/1"
MONITORED = "envarin-attestation/2"


def compact(value):
    return json.dumps(value, separators=(",", ":"), allow_nan=False).encode()


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def decode(data):
    obj = json.loads(data, object_pairs_hook=unique)
    require(isinstance(obj, dict))
    return obj


class Baseline:
    """The owner pin and accepted policy ID arrive through customer administration."""

    def __init__(self, cfg):
        packet = decode(v.read(cfg.baseline, 16384))
        require(set(packet) == {"owner", "fields", "proof"})
        f = packet["fields"]
        require(isinstance(f, list) and len(f) in (15, 18)
                and all(isinstance(s, str) and 0 < len(s) <= 1024 and s.isascii() for s in f))
        require(f[3] == cfg.baseline_id == str(UUID(cfg.baseline_id)))
        owner = packet["owner"]
        keys = {k: owner["signing"][k] for k in ("ed25519", "ml_dsa_65")}
        require(len(v.raw(owner["encryption"])) == 1216)
        pin = v.b64(v.sha(compact([keys, owner["encryption"]])))
        require(hmac.compare_digest(cfg.owner_pin, pin))
        message = compact(["envarin.poc/config-v1", "workload-trust", f])
        for name, algorithm in (("ed25519", ed25519.Ed25519PublicKey),
                                ("ml_dsa_65", mldsa.MLDSA65PublicKey)):
            pub = algorithm.from_public_bytes(v.raw(keys[name]))
            pub.verify(v.raw(packet["proof"][name]), message)
        require(f[14] != "-" and re.fullmatch("[0-9a-f]{64}", f[10]))
        if len(f) == 18:
            require(re.fullmatch("[0-9a-f]{64}", f[15]) and f[15] != f[10])
            require(all(re.fullmatch("[1-9][0-9]{9}", x) for x in f[16:]))
            require(0 < int(f[17])-int(f[16]) <= 604800)
        self.fields = f
        self.state = Path(cfg.state)
        require(self.state.is_dir() and self.state.stat().st_mode & 0o077 == 0)
        self.marker = self.state / cfg.baseline_id
        self.lock = threading.Lock()
        self.governed = hasattr(cfg, "governance")
        if self.governed:
            policy = g.load(cfg.governance)
            require(len(f) == 18 and policy[3] == pin)
            permit = g.load(cfg.authorization)
            r = permit["report"]
            # Recheck the signed permit on every restart. A promoted image
            # stays pinned after expiry, but first adoption requires a live permit.
            g.validate(policy, permit, int(r[6]) if self.marker.exists() else int(time.time()))
            require(g.digest(f) in permit["plan"][12+int(r[4]):12+int(r[5])])
            self.plan_hash, self.expires = r[2], int(r[7])
            self.observation = self.state / (cfg.baseline_id+".health")

    def allowed(self, digest):
        f = self.fields
        if len(f) == 15:
            return digest == f[10]
        now = time.time()
        if self.marker.exists():
            return v.read(self.marker) == digest.encode() and digest == f[15]
        if self.governed and digest == f[15] and now >= self.expires:
            return False
        return now < int(f[17]) and (digest == f[10] or (now >= int(f[16]) and digest == f[15]))

    def check(self, record, digest):
        require(self.fields[7:10] == [record["pin"], record["ak"], record["pcrs"]])
        require(self.allowed(digest))

    def commit(self, key, digest):
        require(v.b64(v.spki(key.public_key())) == self.fields[14])
        # Persist only after the EK chain, boot log and quote have all passed.
        with self.lock:
            require(self.allowed(digest))
            if len(self.fields) == 18 and digest == self.fields[15] and not self.marker.exists():
                v.write(self.marker, digest.encode())
                fd = os.open(self.state, os.O_DIRECTORY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            if self.governed and digest == self.fields[15]:
                now = int(time.time())
                first = int(self.marker.stat().st_mtime)
                require(first <= now)
                data = [g.digest(self.fields), str(first), str(now)]
                signature = key.sign(compact([g.OBSERVE, self.plan_hash, *data]))
                g.store(self.observation, [*data, v.b64(signature)])


def context(cfg, serving):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if serving else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.verify_flags |= ssl.VERIFY_X509_STRICT
    if serving:
        ctx.num_tickets = 0
    else:
        ctx.hostname_checks_common_name = False
    ctx.set_alpn_protocols([MONITORED, PROTOCOL])
    ctx.load_verify_locations(cafile=cfg.ca)
    require(Path(cfg.key).stat().st_mode & 0o077 == 0)
    ctx.load_cert_chain(cfg.cert, cfg.key, password=lambda: b"")
    if serving:
        # Keep the leaf associated with this TLS context until listener restart.
        ctx.leaf = v.x509.load_pem_x509_certificates(v.read(cfg.cert))[0]
    return ctx


def peer(conn, cfg):
    require(conn.selected_alpn_protocol() in (MONITORED, PROTOCOL))
    require(hmac.compare_digest(v.sha(conn.getpeercert(binary_form=True)).hex(), cfg.peer_sha256))


def receive(conn, limit, deadline):
    def take(size):
        data = bytearray()
        while len(data) < size:
            seconds = deadline-time.monotonic()
            require(seconds > 0)
            conn.settimeout(seconds)
            chunk = conn.recv(min(65536, size-len(data)))
            require(chunk)
            data.extend(chunk)
        return bytes(data)
    length, = struct.unpack("!I", take(4))
    require(0 < length <= limit)
    return take(length)


def send(conn, data):
    conn.sendall(struct.pack("!I", len(data)))
    conn.sendall(data)


def relay(cfg, data):
    require(0 < len(data) <= MAX_REQUEST)
    log = v.read(cfg.log, MAX_LOG)
    ctx = context(cfg, False)
    deadline = time.monotonic()+9
    with socket.create_connection((cfg.host, cfg.port), timeout=4) as sock:
        with ctx.wrap_socket(sock, server_hostname=cfg.host) as conn:
            peer(conn, cfg)
            send(conn, data)
            send(conn, log)
            response = decode(receive(conn, MAX_REPLY, deadline))
            if response == {"denied": True}:
                return response
            keys = {"verdict", "health"} if conn.selected_alpn_protocol() == MONITORED else {"verdict"}
            require(set(response) == keys and len(v.raw(response["verdict"])) == 64)
            return response


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        srv = self.server
        self.request.settimeout(4)
        with srv.ctx.wrap_socket(self.request, server_side=True) as conn:
            peer(conn, srv.cfg)
            try:
                deadline = time.monotonic()+5
                evidence = decode(receive(conn, MAX_REQUEST, deadline))
                require(set(evidence) == {"pin", "pcrs", "nonce", "receipt", "quote", "signature"})
                log = receive(conn, MAX_LOG, deadline)
                tls = None
                if conn.selected_alpn_protocol() == MONITORED:
                    tls = (srv.ctx.leaf, v.x509.load_der_x509_certificate(conn.getpeercert(binary_form=True)))
                result = v.verify(srv.cfg, evidence, log=log, baseline=srv.baseline, tls=tls)
            except Exception:
                logging.warning("Attestation denied")
                result = {"denied": True}
            send(conn, compact(result))


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = False

    def __init__(self, cfg):
        self.cfg = cfg
        self.ctx = context(cfg, True)
        self.baseline = Baseline(cfg)
        self.slots = threading.BoundedSemaphore(8)
        super().__init__((cfg.host, cfg.port), Handler)

    def process_request(self, request, address):
        if not self.slots.acquire(False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()

    def handle_error(self, request, address):
        logging.warning("Verifier connection rejected")


def profile(path, serving):
    cfg = decode(v.read(path))
    paths = {"ca", "cert", "key"}
    settings = {"host", "port", "peer_sha256"}
    if serving:
        paths.update({"roots", "crls", "signer", "record", "baseline", "state"})
        settings.update({"owner_pin", "baseline_id"})
        if "governance" in cfg or "authorization" in cfg:
            paths.update({"governance", "authorization"})
        if "chain" in cfg:
            paths.add("chain")
    else:
        paths.add("log")
    require(set(cfg) == paths | settings and all(Path(cfg[k]).is_absolute() for k in paths))
    require(type(cfg["port"]) is int and 1 <= cfg["port"] <= 65535)
    require(re.fullmatch("[0-9a-f]{64}", cfg["peer_sha256"]))
    cfg.setdefault("chain", None)
    return SimpleNamespace(**cfg)


def preflight(cfg):
    """Check all local operator inputs before switching a listener to a new policy."""
    context(cfg, True)
    policy = Baseline(cfg)
    record = decode(v.read(cfg.record))
    f = policy.fields
    require(f[7:10] == [record["pin"], record["ak"], record["pcrs"]])
    v.selection(f[9])
    require(v.b64(v.spki(v.signing_key(cfg.signer).public_key())) == f[14])
    require(policy.allowed(f[10]) or (len(f) == 18 and policy.allowed(f[15])))
    with tempfile.TemporaryDirectory() as temp:
        cert = Path(temp)/"ek.pem"
        v.write(cert, v.raw(record["ek"]))
        v.manufacturer(cfg.roots, cfg.chain, cert, cfg.crls)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("serve", "relay", "check"))
    parser.add_argument("profile")
    args = parser.parse_args()
    serving = args.mode != "relay"
    try:
        cfg = profile(args.profile, serving)
        if serving:
            preflight(cfg)
            if args.mode == "check":
                return
            with Server(cfg) as srv:
                srv.serve_forever()
        else:
            print(json.dumps(relay(cfg, sys.stdin.buffer.read(MAX_REQUEST+1))))
    except Exception:
        if serving:
            sys.exit("Verifier unavailable")
        # No verdict. Forward any authentic drift evidence to the coordinator.
        print('{"denied":true}')


if __name__ == "__main__":
    main()
