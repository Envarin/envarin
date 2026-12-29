"""Integration with isolated swtpm and a synthetic manufacturer CA."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import struct
import subprocess as sp
from types import SimpleNamespace
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

import verifier as v
from simulator import run, quote, TCTI

AK="0x81000011"


def eventlog(measurement):
    spec=b"Spec ID Event03\0"+struct.pack("<IBBBBIHHB",0,0,2,0,2,1,11,32,0)
    header=struct.pack("<II20sI",0,3,bytes(20),len(spec))+spec
    return header+struct.pack("<IIIH",7,1,1,11)+measurement+struct.pack("<I",0)


def certificate(authority, public=None):
    ca=public is None
    if ca:
        public=authority.public_key()
    name=lambda cn:x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,cn)])
    now=datetime.now(timezone.utc)
    cert=(x509.CertificateBuilder().subject_name(name("Test CA" if ca else "Test EK"))
          .issuer_name(name("Test CA")).serial_number(1 if ca else 2)
          .not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=1))
          .public_key(public).add_extension(x509.BasicConstraints(ca,None),critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(public),critical=False)
          .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(authority.public_key()),critical=False)
          .add_extension(x509.KeyUsage(False,False,not ca,False,False,ca,ca,False,False),critical=True))
    if not ca:
        cert=cert.add_extension(x509.ExtendedKeyUsage([x509.ObjectIdentifier("2.23.133.8.1")]),critical=False)
    return cert.sign(authority,hashes.SHA256()).public_bytes(ser.Encoding.PEM)


def revocation(authority, *, revoked=False, stale=False):
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateRevocationListBuilder()
               .issuer_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,"Test CA")]))
               .last_update(now-timedelta(days=2))
               .next_update(now+timedelta(days=-1 if stale else 1))
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(authority.public_key()),False))
    if revoked:
        builder=builder.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(2)
            .revocation_date(now-timedelta(days=3)).build())
    return builder.sign(authority,hashes.SHA256()).public_bytes(ser.Encoding.PEM)


def setup(pin):
    run("createek","-G","rsa","-c","0x81010001","-u","/tmp/ek.pem","-f","pem")
    run("flushcontext","-t")
    run("readpublic","-c",AK,"-f","tss","-o","/tmp/public")
    authority=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    key=ed25519.Ed25519PrivateKey.generate()
    v.write("/tmp/ca",certificate(authority))
    v.write("/tmp/crls",revocation(authority))
    v.write("/tmp/revoked",revocation(authority,revoked=True))
    v.write("/tmp/stale",revocation(authority,stale=True))
    v.write("/tmp/cert",certificate(authority,ser.load_pem_public_key(v.read("/tmp/ek.pem"))))
    v.write("/tmp/signer",key.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.NoEncryption()))
    v.write("/tmp/events",eventlog(b"\x55"*32))
    args=SimpleNamespace(roots="/tmp/ca",chain=None,crls="/tmp/crls",ek="/tmp/cert",ak="/tmp/public",pending="/tmp/pending",
                         blob="/tmp/blob",response="/tmp/result",record="/tmp/record",pin=pin,pcrs="7",
                         digest=v.sha(v.sha(bytes(32)+b"\x55"*32)).hex(),log="/tmp/events",signer="/tmp/signer")
    v.challenge(args)
    run("startauthsession","--policy-session","-S","/tmp/session")
    run("policysecret","-S","/tmp/session","-c","e")
    run("activatecredential","-c",AK,"-C","0x81010001","-P","session:/tmp/session","-i",args.blob,"-o",args.response)
    run("flushcontext","/tmp/session")
    v.register(args)
    return args,v.b64(v.spki(key.public_key()))


class ReplayTest(unittest.TestCase):
    def test_unrestricted_key_and_invalid_selection(self):
        for pcrs in ("7,0","7,7","16","07","-1",""):
            with self.assertRaises(ValueError):
                v.selection(pcrs)
        public=struct.pack(">HHHIH",10,1,11,0x40032,0)
        with self.assertRaises(ValueError):
            v.attestation_key(public)

    def test_startup_locality_and_event_order(self):
        header=eventlog(bytes(32))[:65]
        def event(kind,data):
            return struct.pack("<IIIH",0,kind,1,11)+bytes(32)+struct.pack("<I",len(data))+data
        start=event(3,b"StartupLocality\0\x03")
        measured=event(1,b"")
        self.assertEqual(v.replay(header+start+measured,[0]),v.sha(bytes(31)+b"\x03"+bytes(32)))
        for events in (start+start+measured,measured+start):
            with self.assertRaises(ValueError):
                v.replay(header+events,[0])

    def test_revocation_freshness(self):
        issuer=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        valid=revocation(issuer)
        v.check_crls(valid)
        for bundle in (b"",valid+b"garbage",valid+revocation(issuer,stale=True)):
            with self.assertRaises(ValueError):
                v.check_crls(bundle)

    def test_strict_replay(self):
        log=eventlog(bytes(32))
        self.assertEqual(v.replay(log,[7]),v.sha(bytes(64)))
        for data in (log[:-1],log+b"!",b"",bytes(len(log))):
            with self.assertRaises(ValueError):
                v.replay(data,[7])
        with self.assertRaises(ValueError):
            v.replay(log,[0,7])


if __name__=="__main__":
    args,signer=setup(v.b64(bytes(32)))
    proof=quote(AK,"7","11"*32,TCTI)
    evidence=dict(proof,pcrs="7",nonce="11"*32,receipt=v.b64(b"x"*32),pin=args.pin)
    response=v.verify(args,evidence)
    assert len(v.raw(response["verdict"]))==64
    def denied(operation):
        try:
            operation()
        except (ValueError,sp.CalledProcessError,FileExistsError):
            return
        raise RuntimeError("Expected verification denial")
    denied(lambda:v.register(args))
    denied(lambda:v.verify(args,dict(evidence,signature=v.b64(bytes(256)))))
    denied(lambda:v.verify(args,dict(evidence,nonce="22"*32)))
    denied(lambda:v.verify(args,dict(evidence,pin=v.b64(b"y"*32))))
    v.write("/tmp/other",certificate(rsa.generate_private_key(public_exponent=65537,key_size=2048)))
    denied(lambda:v.manufacturer("/tmp/other",None,args.ek,args.crls))
    v.write("/tmp/forged-crl",revocation(rsa.generate_private_key(public_exponent=65537,key_size=2048)))
    for crls in ("/tmp/stale","/tmp/revoked","/tmp/forged-crl"):
        denied(lambda:v.verify(SimpleNamespace(**{**vars(args),"crls":crls}),evidence))
    denied(lambda:v.check_crls(b""))
    Path(args.log).write_bytes(eventlog(b"\x54"*32))
    denied(lambda:v.verify(args,evidence))
    print("PASS  EK chain, stale, forged and revoked CRL rejection, AK activation, event log, signed verdict, replay and tamper rejection")
