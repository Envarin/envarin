"""Private pipe adapter. No command-line secrets, credential discovery or logging."""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile


def require(condition):
    if not condition:
        raise ValueError("Invalid protection request")


def encode(raw):
    return base64.b64encode(raw).decode("ascii")


def decode(value):
    return base64.b64decode(value, validate=True)


def read(path, limit, private=False):
    source = Path(path)
    require(source.is_absolute())
    with source.open("rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size <= limit)
        if private:
            require(info.st_mode & 0o077 == 0)
        data = stream.read(limit + 1).rstrip(b"\r\n")
        require(0 < len(data) <= limit)
        return data.decode("ascii")


def tpm(cfg, binding, data, blob, *, tcti="device:/dev/tpmrm0"):
    # The operator owns the persistent storage parent. Never evict or clear it.
    require(set(cfg) == {"type", "parent", "pcrs"})
    parent = cfg["parent"]
    require(re.fullmatch(r"0x81[0-9a-f]{6}", parent))
    pcrs = cfg["pcrs"]
    require(isinstance(pcrs, list) and pcrs and
            all(type(n) is int and 0 <= n < 24 for n in pcrs) and
            pcrs == sorted(set(pcrs)))
    policy = "sha256:" + ",".join(map(str, pcrs))
    with tempfile.TemporaryDirectory() as work:
        def run(tool, *args, payload=b""):
            return subprocess.run(
                ["/usr/bin/tpm2_" + tool, "-T", tcti, *args], cwd=work,
                env={"PATH": "/usr/bin:/bin"}, timeout=6, check=True,
                input=payload, capture_output=True).stdout
        pub, priv = Path(work)/"pub", Path(work)/"priv"
        if data is not None:
            run("createpolicy", "--policy-pcr", "-l", policy, "-L", "policy")
            run("create", "-C", parent, "-L", "policy", "-i-", "-u", "pub",
                "-r", "priv", "-a", "fixedtpm|fixedparent|noda", payload=binding + data)
            return {"public": encode(pub.read_bytes()), "private": encode(priv.read_bytes())}
        require(set(blob) == {"public", "private"})
        pub.write_bytes(decode(blob["public"]))
        priv.write_bytes(decode(blob["private"]))
        run("load", "-C", parent, "-u", "pub", "-r", "priv", "-c", "sealed")
        raw = run("unseal", "-c", "sealed", "-p", "pcr:" + policy)
        require(hmac.compare_digest(raw[:32], binding))
        return raw[32:]


def token(cfg, binding, data, blob):
    import pkcs11 as p
    from pkcs11.mechanisms import GCMParams
    from pkcs11.types import PROTECTED_AUTH
    fields = {"type", "module", "token", "key_id", "login"}
    if cfg["login"] == "pin_file":
        fields.add("pin_file")
    if "softhsm_config" in cfg:
        fields.add("softhsm_config")
        require(Path(cfg["softhsm_config"]).is_absolute())
        os.environ["SOFTHSM2_CONF"] = cfg["softhsm_config"]
    require(set(cfg) == fields and Path(cfg["module"]).is_absolute()
            and re.fullmatch(r"(?:[a-f0-9]{2}){1,64}", cfg["key_id"]))
    slot = p.lib(cfg["module"]).get_token(token_label=cfg["token"])
    if cfg["login"] == "pin_file":
        auth = read(cfg["pin_file"], 256, private=True)
    else:
        require(cfg["login"] == "protected")
        auth = PROTECTED_AUTH
    with slot.open(user_pin=auth) as session:
        key = session.get_key(object_class=p.ObjectClass.SECRET_KEY, key_type=p.KeyType.AES,
                              id=bytes.fromhex(cfg["key_id"]))
        a = p.Attribute
        require(key[a.TOKEN] and key[a.PRIVATE] and key[a.SENSITIVE] and
                key[a.NEVER_EXTRACTABLE] and not key[a.EXTRACTABLE] and
                key[a.VALUE_LEN] == 32)
        if data is not None:
            nonce = secrets.token_bytes(12)
            ciphertext = key.encrypt(data, mechanism=p.Mechanism.AES_GCM,
                                     mechanism_param=GCMParams(nonce, binding))
            return encode(nonce + ciphertext)
        raw = decode(blob)
        require(len(raw) == 60)
        return key.decrypt(raw[12:], mechanism=p.Mechanism.AES_GCM,
                           mechanism_param=GCMParams(raw[:12], binding))


def aws(cfg, binding, data, blob):
    import boto3
    from botocore import UNSIGNED
    from botocore.config import Config
    require(set(cfg) == {"type", "key_arn", "role_arn", "token_file"})
    arn = cfg["key_arn"]
    match = re.fullmatch(r"arn:aws:kms:([a-z]{2}-[a-z]+-\d):\d{12}:key/([a-f0-9-]{36}|mrk-[a-f0-9]{32})", arn)
    require(match and re.fullmatch(r"arn:aws:iam::\d{12}:role/[a-zA-Z0-9_+=,.@/-]+", cfg["role_arn"]))
    region = match[1]
    jwt = read(cfg["token_file"], 20000)
    require(re.fullmatch(r"[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+", jwt))
    # No EC2 metadata, static keys, external processes, profiles or endpoint overrides.
    os.environ.update(AWS_EC2_METADATA_DISABLED="true", AWS_CONFIG_FILE=os.devnull,
                      AWS_SHARED_CREDENTIALS_FILE=os.devnull)
    opts = dict(connect_timeout=3, read_timeout=4, retries={"total_max_attempts": 1},
                ignore_configured_endpoint_urls=True)
    sts = boto3.client("sts", region_name=region, config=Config(signature_version=UNSIGNED, **opts))
    creds = sts.assume_role_with_web_identity(
        RoleArn=cfg["role_arn"], RoleSessionName="envarin-device", DurationSeconds=900,
        WebIdentityToken=jwt)["Credentials"]
    kms = boto3.client("kms", region_name=region, config=Config(**opts),
                       aws_access_key_id=creds["AccessKeyId"], aws_secret_access_key=creds["SecretAccessKey"],
                       aws_session_token=creds["SessionToken"])
    context = dict(KeyId=arn, EncryptionContext={"envarin-device-v1": binding.hex()},
                   EncryptionAlgorithm="SYMMETRIC_DEFAULT")
    if data is not None:
        result = kms.encrypt(Plaintext=data, **context)
    else:
        result = kms.decrypt(CiphertextBlob=decode(blob), **context)
    require(result["KeyId"] == arn and result["EncryptionAlgorithm"] == "SYMMETRIC_DEFAULT")
    return encode(result["CiphertextBlob"]) if data is not None else result["Plaintext"]


def _post(host, path, body, *, form=False, bearer=None):
    from http.client import HTTPSConnection
    import ssl
    from urllib.parse import urlencode
    headers = {"Content-Type": "application/x-www-form-urlencoded" if form else "application/json"}
    if bearer is not None:
        require(isinstance(bearer, str) and re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", bearer))
        headers["Authorization"] = "Bearer " + bearer
    conn = HTTPSConnection(host, timeout=6, context=ssl.create_default_context())
    try:
        conn.request("POST", path, (urlencode(body) if form else json.dumps(body)).encode(), headers)
        response = conn.getresponse()
        require(response.status == 200)
        data = response.read(65537)
        require(len(data) <= 65536)
        return json.loads(data)
    finally:
        conn.close()


def _identity(cfg):
    value = read(cfg["token_file"], 32768)
    require(re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", value))
    return value


def _url_encode(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _url_decode(value):
    require(re.fullmatch(r"[A-Za-z0-9_-]+", value))
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    require(_url_encode(raw) == value)
    return raw


def azure(cfg, binding, data, blob):
    require(set(cfg) == {"type", "tenant", "client", "key_id", "token_file"})
    for field in ("tenant", "client"):
        require(re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", cfg[field]))
    key = re.fullmatch(r"https://([a-z][a-z0-9-]{1,22}[a-z0-9]\.vault\.azure\.net)"
                       r"(/keys/[A-Za-z0-9-]{1,127}/[a-f0-9]{32})", cfg["key_id"])
    require(key)
    value = _url_encode(binding + data) if data is not None else blob
    if data is None:
        require(len(_url_decode(value)) in (256, 384, 512))
    token = _post("login.microsoftonline.com", "/"+cfg["tenant"]+"/oauth2/v2.0/token", {
        "client_id": cfg["client"], "grant_type": "client_credentials",
        "scope": "https://vault.azure.net/.default",
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": _identity(cfg)}, form=True)
    require(token["token_type"].lower() == "bearer")
    action = "wrapkey" if data is not None else "unwrapkey"
    result = _post(key[1], key[2]+"/"+action+"?api-version=2025-07-01",
                   {"alg": "RSA-OAEP-256", "value": value}, bearer=token["access_token"])
    require(result["kid"] == cfg["key_id"])
    raw = _url_decode(result["value"])
    if data is not None:
        require(len(raw) in (256, 384, 512))
        return result["value"]
    require(len(raw) == 64 and hmac.compare_digest(binding, raw[:32]))
    return raw[32:]


def gcp(cfg, binding, data, blob):
    require(set(cfg) == {"type", "audience", "key_version", "token_file"})
    require(re.fullmatch(r"//iam\.googleapis\.com/projects/[0-9]+/locations/global/"
                         r"workloadIdentityPools/[a-z0-9-]+/providers/[a-z0-9-]+", cfg["audience"]))
    key = re.fullmatch(r"(projects/[a-z0-9-]+/locations/[a-z0-9-]+/keyRings/[A-Za-z0-9_-]+/"
                       r"cryptoKeys/[A-Za-z0-9_-]+)/cryptoKeyVersions/[1-9][0-9]*", cfg["key_version"])
    require(key)
    token = _post("sts.googleapis.com", "/v1/token", {
        "grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
        "requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
        "subjectTokenType": "urn:ietf:params:oauth:token-type:jwt",
        "scope": "https://www.googleapis.com/auth/cloud-platform",
        "audience": cfg["audience"], "subjectToken": _identity(cfg)})
    require(token["token_type"].lower() == "bearer")
    payload = {"additionalAuthenticatedData": encode(binding)}
    if data is not None:
        payload["plaintext"] = encode(data)
        path = key[0]+":encrypt"
    else:
        require(0 < len(decode(blob)) <= 8192)
        payload["ciphertext"] = blob
        path = key[1]+":decrypt"
    result = _post("cloudkms.googleapis.com", "/v1/"+path, payload, bearer=token["access_token"])
    if data is not None:
        require(result["name"] == cfg["key_version"] and 0 < len(decode(result["ciphertext"])) <= 8192)
        return result["ciphertext"]
    return decode(result["plaintext"])


def protect(request):
    cfg = request["provider"]
    provider = {"tpm2": tpm, "pkcs11": token, "aws-kms": aws,
                "azure-key-vault": azure, "google-kms": gcp}[cfg["type"]]
    require(re.fullmatch("[0-9a-f]{64}", request["profile"]))
    binding = hashlib.sha256(b"envarin/workload/v1\0" + bytes.fromhex(request["profile"])).digest()
    if set(request) == {"provider", "profile", "create"} and request["create"] is True:
        key = secrets.token_bytes(32)
        return {"blob": provider(cfg, binding, key, None)}
    require(set(request) == {"provider", "profile", "blob"})
    key = provider(cfg, binding, None, request["blob"])
    require(len(key) == 32)
    return {"unlock": encode(key)}


if __name__ == "__main__":
    try:
        raw = sys.stdin.buffer.read(32769)
        require(len(raw) <= 32768)
        print(json.dumps(protect(json.loads(raw)), separators=(",", ":")))
    except Exception:
        sys.exit(1)
