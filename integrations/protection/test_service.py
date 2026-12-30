"""Private, network-isolated loopback fixture. No external credentials."""
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, rsa

import attestation_service as service
from attestation_service import compact
import verifier as v


def credentials(home):
    ca = rsa.generate_private_key(public_exponent=65537,key_size=2048)
    name = lambda cn: x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,cn)])
    now = datetime.now(timezone.utc)
    def issue(label):
        root = label == "CA"
        key = ca if root else rsa.generate_private_key(public_exponent=65537,key_size=2048)
        builder = (x509.CertificateBuilder().subject_name(name(label)).issuer_name(name("CA"))
                   .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(days=1))
                   .not_valid_after(now+timedelta(days=1)).public_key(key.public_key())
                   .add_extension(x509.BasicConstraints(root,None),True)
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),False)
                   .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()),False)
                   .add_extension(x509.KeyUsage(not root,False,False,False,False,root,root,False,False),True))
        if not root:
            server = label == "server"
            eku = x509.ExtendedKeyUsageOID.SERVER_AUTH if server else x509.ExtendedKeyUsageOID.CLIENT_AUTH
            builder = builder.add_extension(x509.ExtendedKeyUsage([eku]),False)
            if server:
                builder = builder.add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]),False)
            v.write(home/(label+".key"),key.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.NoEncryption()))
        cert = builder.sign(ca,hashes.SHA256())
        v.write(home/(label+".pem"),cert.public_bytes(ser.Encoding.PEM))
        return cert.fingerprint(hashes.SHA256()).hex()
    issue("CA")
    pins = {k:issue(k) for k in ("server","client","other")}
    def settings(label,peer):
        return dict(host="127.0.0.1",port=19443,ca=str(home/"CA.pem"),peer_sha256=pins[peer],
                    cert=str(home/(label+".pem")),key=str(home/(label+".key")))
    return settings("server","client"),settings("client","server")


def install(home, packet, governance=None, profiles=None):
    if profiles is None:
        server, client = credentials(home)
    else:
        # Use the actual Flutter profiles, substituting only lab-local paths.
        server, client = profiles["server"], profiles["relay"]
        server.update(ca=str(home/"CA.pem"),cert=str(home/"server.pem"),key=str(home/"server.key"))
        client.update(ca=str(home/"CA.pem"),cert=str(home/"client.pem"),key=str(home/"client.key"))
    owner = packet["owner"]
    keys = {k:owner["signing"][k] for k in ("ed25519","ml_dsa_65")}
    # The lab controls both endpoints. In production these two pins must
    # come from the owner over a separately authenticated channel.
    (home/"state").mkdir(mode=0o700)
    server.update(roots=str(home/"ca"),crls=str(home/"crls"),record=str(home/"record"),
                  signer=str(home/"signer"),state=str(home/"state"),baseline=str(home/"baseline"))
    if profiles is None:
        server.update(owner_pin=v.b64(v.sha(compact([keys,owner["encryption"]]))),baseline_id=packet["fields"][3])
    if governance:
        for name in ("governance", "authorization"):
            v.write(home/name, compact(governance[name]))
            server[name] = str(home/name)
    client.update(log=str(home/"events"))
    v.write(home/"baseline",compact(packet))
    v.write(home/"server.json",compact(server))
    v.write(home/"relay.json",compact(client))
    service.Baseline(service.profile(home/"server.json",True))


def advance():
    from test_verifier import eventlog
    log = eventlog(b"\x55"*32)
    Path("/tmp/events").write_bytes(log + log[65:])


def signed():
    keys = {"ed25519":ed25519.Ed25519PrivateKey.generate(),"ml_dsa_65":mldsa.MLDSA65PrivateKey.generate()}
    owner = dict(signing={k:v.b64(val.public_key().public_bytes_raw()) for k,val in keys.items()},
                 encryption=v.b64(bytes(1216)))
    now = int(time.time())
    signer = ed25519.Ed25519PrivateKey.generate()
    fields = [str(uuid4()) for _ in range(7)] + ["device","ak","7","11"*32,"45","ci","300",
        v.b64(v.spki(signer.public_key())),"22"*32,str(now-10),str(now+300)]
    msg = compact(["envarin.poc/config-v1","workload-trust",fields])
    return dict(owner=owner,fields=fields,proof={k:v.b64(val.sign(msg)) for k,val in keys.items()}),signer


class ServiceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = self.home = Path(tmp.name)
        self.packet,self.key = signed()
        install(home,self.packet)
        self.cfg = service.profile(home/"server.json",True)
        self.client = service.profile(home/"relay.json",False)

    def test_baseline(self):
        b = service.Baseline(self.cfg)
        old,new = "11"*32,"22"*32
        self.assertTrue(b.allowed(old) and b.allowed(new))
        with patch("attestation_service.time.time",return_value=int(b.fields[16])-1):
            self.assertFalse(b.allowed(new))
        with patch("attestation_service.time.time",return_value=int(b.fields[17])):
            self.assertFalse(b.allowed(old) or b.allowed(new))
        with self.assertRaises(ValueError):
            b.commit(ed25519.Ed25519PrivateKey.generate(),new)
        b.commit(self.key,new)
        b = service.Baseline(self.cfg)
        self.assertTrue(b.allowed(new))
        self.assertFalse(b.allowed(old))
        self.cfg.baseline_id = str(uuid4())
        with self.assertRaises(ValueError):
            service.Baseline(self.cfg)
        self.cfg.baseline_id = b.fields[3]
        for name in ("ml_dsa_65","ed25519"):
            proof = self.packet["proof"]
            original = proof[name]
            proof[name] = v.b64(bytes(len(v.raw(original))))
            Path(self.cfg.baseline).write_bytes(compact(self.packet))
            with self.assertRaises(InvalidSignature):
                service.Baseline(self.cfg)
            proof[name] = original

    def test_preflight(self):
        record = {"pin":"device","ak":"ak","pcrs":"7","ek":v.b64(b"cert")}
        v.write(self.cfg.record,compact(record))
        v.write(self.cfg.signer,self.key.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.NoEncryption()))
        with patch("attestation_service.v.manufacturer") as chain:
            service.preflight(self.cfg)
            chain.assert_called_once()
            record["pin"] = "other"
            Path(self.cfg.record).write_bytes(compact(record))
            with self.assertRaises(ValueError):
                service.preflight(self.cfg)
        with self.assertRaises(ValueError):
            service.decode(b'{"a":1,"a":2}')

    def test_mtls(self):
        v.write(self.client.log,b"log")
        data = compact(dict(pin="device",pcrs="7",nonce="nonce",receipt="r",quote="q",signature="s"))
        self.cfg.port = 0
        with service.Server(self.cfg) as server:
            self.client.port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                reply = {"verdict":v.b64(bytes(64)), "health":{}}
                with patch("attestation_service.v.verify",return_value=reply) as verify:
                    self.assertEqual(service.relay(self.client,data),reply)
                    self.assertEqual(verify.call_args.kwargs["log"],b"log")
                    leaves = verify.call_args.kwargs["tls"]
                    self.assertEqual([x.fingerprint(hashes.SHA256()).hex() for x in leaves],
                                     [self.client.peer_sha256,self.cfg.peer_sha256])
                    with self.assertRaises((ValueError,OSError)):
                        service.relay(type(self.client)(**{**vars(self.client),"peer_sha256":"0"*64}),data)
                    self.client.cert = str(self.home/"other.pem")
                    self.client.key = str(self.home/"other.key")
                    with self.assertRaises((ValueError,OSError)):
                        service.relay(self.client,data)
                    ctx = ssl.create_default_context(cafile=self.client.ca)
                    ctx.set_alpn_protocols([service.PROTOCOL])
                    with self.assertRaises((ValueError,OSError)):
                        with socket.create_connection((self.client.host,self.client.port),timeout=2) as raw:
                            with ctx.wrap_socket(raw,server_hostname=self.client.host) as conn:
                                service.send(conn,data)
                                service.receive(conn,1024,time.monotonic()+2)
                    verify.assert_called_once()
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    if sys.argv[1:] == ["install"]:
        install(Path("/tmp"),service.decode(sys.stdin.buffer.read()))
    else:
        unittest.main()
