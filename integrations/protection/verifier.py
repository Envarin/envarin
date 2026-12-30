"""Customer-side verifier for registered TPM 2.0 devices. No remote key selection."""
import argparse
from datetime import datetime, timezone
import base64
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import re
import secrets
import struct
import subprocess as sp
import sys
import tempfile
import time

from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa


def require(ok):
    if not ok:
        raise ValueError("Invalid attestation")


def read(path, limit=65536):
    with Path(path).open("rb") as src:
        data = src.read(limit+1)
    require(0 < len(data) <= limit)
    return data


def write(path, data):
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())


def b64(value):
    return base64.b64encode(value).decode("ascii")


def raw(value):
    data = base64.b64decode(value, validate=True)
    require(value == b64(data))
    return data


def spki(key):
    return key.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)


def sha(data):
    return hashlib.sha256(data).digest()


def tool(*command):
    sp.run(command, env={"PATH":"/usr/bin:/bin"}, timeout=5, check=True,
           stdin=sp.DEVNULL, capture_output=True)


def check_crls(data):
    # Reject partial, stale and delta-only bundles. OpenSSL checks signatures,
    # issuers and revocation for the entire verified chain.
    now = datetime.now(timezone.utc)
    blocks = re.findall(rb"-----BEGIN X509 CRL-----.*?-----END X509 CRL-----", data, re.S)
    require(0 < len(blocks) <= 64 and b"".join(data.split()) == b"".join(b"".join(blocks).split()))
    deadlines = []
    for block in blocks:
        crl = x509.load_pem_x509_crl(block)
        require(crl.next_update_utc is not None and crl.last_update_utc <= now < crl.next_update_utc)
        require(not any(isinstance(ext.value, x509.DeltaCRLIndicator) for ext in crl.extensions))
        deadlines.append(crl.next_update_utc)
    return min(deadlines)


def manufacturer(root, intermediates, certificate, crls, *, health=None):
    # A configured trust bundle, never the presenter's CA or the system web trust store.
    args = ["/usr/bin/openssl","verify","-trusted",str(root),"-purpose","any","-x509_strict"]
    if intermediates:
        args += ["-untrusted", str(intermediates)]
    cert, = x509.load_pem_x509_certificates(read(certificate))
    bundle = read(crls, 32*1024*1024)
    refresh = check_crls(bundle)
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp)/"bundle.pem"
        write(path, bundle)
        tool(*args, "-crl_check", "-crl_check_all", "-CRLfile", str(path), str(certificate))
    key = cert.public_key()
    require(isinstance(key, rsa.RSAPublicKey) and key.key_size == 2048)
    require(not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    require(cert.extensions.get_extension_for_class(x509.KeyUsage).value.key_encipherment)
    require(x509.ObjectIdentifier("2.23.133.8.1") in
            cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
    if health is not None:
        health.extend([cert, refresh])
    return key


def attestation_key(public):
    # TPM2B_PUBLIC, RSA with SHA-256 name, restricted RSASSA-SHA256 signing.
    size, algorithm, name_alg, attrs, policy_size = struct.unpack_from(">HHHIH", public)
    require(size==len(public)-2 and algorithm==1 and name_alg==11 and policy_size in (0,32))
    required = 0x00050032  # fixedTPM, fixedParent, sensitiveDataOrigin, restricted, sign
    require(attrs & required == required and not attrs & 0x00020000)
    start = 12 + policy_size
    symmetric, scheme, digest, bits, exponent, length = struct.unpack_from(">HHHHIH",public,start)
    require((symmetric,scheme,digest)==(0x10,0x14,0xb) and bits in (2048,3072,4096)
            and exponent in (0,65537) and length*8==bits and len(public)==start+14+length)
    key = rsa.RSAPublicNumbers(65537,int.from_bytes(public[-length:],"big")).public_key()
    require(key.key_size==bits)
    return key, b"\x00\x0b"+sha(public[2:])


def challenge(args):
    cert = read(args.ek)
    ak, name = attestation_key(read(args.ak,2048))
    password = secrets.token_bytes(32)
    with tempfile.TemporaryDirectory() as temp:
        home = Path(temp)
        write(home/"cert",cert)
        key = manufacturer(args.roots,args.chain,home/"cert",args.crls)
        write(home/"ek",key.public_bytes(ser.Encoding.PEM,ser.PublicFormat.SubjectPublicKeyInfo))
        write(home/"secret",password)
        tool("/usr/bin/tpm2_makecredential","-T","none","-G","rsa","-u",str(home/"ek"),
             "-n",name.hex(),"-s",str(home/"secret"),"-o",str(home/"blob"))
        write(args.pending,json.dumps(dict(ak=b64(spki(ak)),ek=b64(cert),expires=int(time.time())+300,
                                         answer=b64(sha(password)))).encode())
        write(args.blob,read(home/"blob"))


def register(args):
    pending = json.loads(read(args.pending))
    require(time.time()<pending["expires"] and hmac.compare_digest(
        raw(pending["answer"]),sha(read(args.response,32))))
    require(len(raw(args.pin))==32 and re.fullmatch("[0-9a-f]{64}",args.digest))
    selection(args.pcrs)
    with tempfile.TemporaryDirectory() as temp:
        cert = Path(temp)/"ek.pem"
        write(cert,raw(pending["ek"]))
        manufacturer(args.roots,args.chain,cert,args.crls)
    # A successful activation cannot enroll another device through this pending record.
    write(str(args.pending)+".used",b"activated")
    write(args.record,json.dumps(dict(ak=pending["ak"],ek=pending["ek"],pin=args.pin,
                                      pcrs=args.pcrs,digest=args.digest)).encode())


def selection(text):
    indices = [int(x) for x in text.split(",")]
    require(indices==sorted(set(indices)) and indices[0]>=0 and indices[-1]<=15
            and text==",".join(map(str,indices)))
    return indices


def replay(eventlog, indices):
    """Bounded TCG EFI Spec ID Event03 + Event2 replay for static SHA-256 PCRs."""
    stream = io.BytesIO(eventlog)
    def take(n):
        require(0<=n<=1048576)
        value = stream.read(n)
        require(len(value)==n)
        return value
    def unpack(fmt):
        return struct.unpack("<"+fmt,take(struct.calcsize("<"+fmt)))
    require(unpack("II")== (0,3) and take(20)==bytes(20))
    spec_end = unpack("I")[0]+32
    require(take(16)==b"Spec ID Event03\0")
    take(8)
    count, = unpack("I")
    require(1<=count<=5)
    sizes = {}
    for _ in range(count):
        alg,size = unpack("HH")
        require(alg not in sizes and {4:20,11:32,12:48,13:64,18:32}.get(alg)==size)
        sizes[alg]=size
    take(take(1)[0])
    require(stream.tell()==spec_end and 11 in sizes)
    bank=[bytes(32)]*24
    seen=set()
    locality=False
    events=0
    while stream.tell()<len(eventlog):
        events+=1
        pcr,kind,n=unpack("III")
        require(events<=65536 and pcr<24 and 1<=n<=len(sizes))
        digests={}
        for _ in range(n):
            alg,=unpack("H")
            require(alg in sizes and alg not in digests)
            digests[alg]=take(sizes[alg])
        description=take(unpack("I")[0])
        if kind==3:  # EV_NO_ACTION is never extended.
            if description.startswith(b"StartupLocality\0"):
                require(pcr==0 and 0 not in seen and not locality and len(description)==17
                        and description[-1] in (0,3))
                bank[0]=bytes(31)+description[-1:]
                locality=True
            continue
        if pcr in indices:
            require(11 in digests)
            bank[pcr]=sha(bank[pcr]+digests[11])
            seen.add(pcr)
    require(seen==set(indices))
    return b"".join(bank[i] for i in indices)


def signing_key(path):
    require(Path(path).stat().st_mode & 0o077 == 0)
    key=ser.load_pem_private_key(read(path),None)
    require(isinstance(key,ed25519.Ed25519PrivateKey))
    return key


def verify(args, evidence, *, log=None, baseline=None, tls=None):
    record=json.loads(read(args.record))
    require(record["pin"]==evidence["pin"] and record["pcrs"]==evidence["pcrs"])
    nonce=evidence["nonce"]
    require(re.fullmatch("[0-9a-f]{64}",nonce) and len(raw(evidence["receipt"]))==32)
    pcrs=replay(read(args.log,16*1024*1024) if log is None else log,selection(record["pcrs"]))
    measured=sha(pcrs).hex()
    if baseline is None:
        require(measured==record["digest"])
    else:
        baseline.check(record,measured)
    quote=raw(evidence["quote"])
    ak=ser.load_der_public_key(raw(record["ak"]))
    with tempfile.TemporaryDirectory() as temp:
        home=Path(temp)
        write(home/"ek.pem",raw(record["ek"]))
        checked = []
        manufacturer(args.roots,args.chain,home/"ek.pem",args.crls,health=checked)
        write(home/"ak.pem",ak.public_bytes(ser.Encoding.PEM,ser.PublicFormat.SubjectPublicKeyInfo))
        write(home/"pcr",pcrs)
        write(home/"quote",quote)
        write(home/"sig",raw(evidence["signature"]))
        tool("/usr/bin/tpm2_checkquote","-u",str(home/"ak.pem"),"-m",str(home/"quote"),
             "-s",str(home/"sig"),"-g","sha256","-q",nonce,"-f",str(home/"pcr"),
             "-l","sha256:"+record["pcrs"])
    message=["envarin.poc/attestation-v1",nonce,evidence["receipt"],record["pin"],record["ak"],
             record["pcrs"],measured,b64(sha(quote))]
    key=signing_key(args.signer)
    if baseline is not None:
        baseline.commit(key,measured)
    verdict = key.sign(json.dumps(message,separators=(",",":")).encode())
    result = {"verdict": b64(verdict)}
    if tls is not None:
        ek, refresh = checked
        fields = ["envarin.poc/verifier-health-v1", baseline.fields[3], sha(verdict).hex(),
                  str(int(time.time())), measured]
        for cert in (*tls, ek):
            fields.extend([sha(cert.public_bytes(ser.Encoding.DER)).hex(),
                           str(int(cert.not_valid_after_utc.timestamp()))])
        fields.append(str(int(refresh.timestamp())))
        result["health"] = {"fields": fields, "signature": b64(key.sign(
            json.dumps(fields, separators=(",",":")).encode()))}
    return result


def main():
    parser=argparse.ArgumentParser()
    subs=parser.add_subparsers(dest="action",required=True)
    for name,fields in (("challenge","roots ek ak pending blob"),
                        ("register","roots pending response record pin pcrs digest"),
                        ("verify","roots record log signer")):
        command=subs.add_parser(name)
        for field in fields.split():
            command.add_argument("--"+field,required=True)
        command.add_argument("--chain")
        command.add_argument("--crls",required=True)
    args=parser.parse_args()
    if args.action=="challenge":
        challenge(args)
    elif args.action=="register":
        register(args)
    else:
        try:
            data=sys.stdin.buffer.read(8193)
            require(len(data)<=8192)
            result=verify(args,json.loads(data))
        except Exception:
            result={"denied":True}
        print(json.dumps(result))


if __name__=="__main__":
    try:
        main()
    except Exception:
        sys.exit("Verifier operation rejected")
