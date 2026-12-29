"""Write one existing Vault KV v2 record or Kubernetes Opaque Secret."""
import base64
from http.client import HTTPSConnection
import json
from pathlib import Path
import re
import ssl
from urllib.parse import urlsplit

from api_keys import require
from postgres import private


def api(config, method, path, body=None, vault=False):
    url = urlsplit(config["origin"])
    require(url.scheme == "https" and url.hostname and not url.path and
            not url.query and not url.fragment and url.username is None)
    if "service_account_token_file" in config:
        # Projected volumes are symlinks. Reopen on every call after kubelet rotation.
        require(not vault and config.get("kind") == "kubernetes" and "token_file" not in config)
        source = Path(config["service_account_token_file"])
        require(source.is_absolute() and source.is_file())
        with source.open("rb") as stream:
            raw = stream.read(32769)
        require(len(raw)<=32768)
        token = raw.decode("ascii").strip()
        require(re.fullmatch(r"[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+",token))
    else:
        token = private(config["token_file"]).decode("ascii")
    require(token and all(32 < ord(c) < 127 for c in token))
    auth = {"X-Vault-Token": token} if vault else {"Authorization": "Bearer " + token}
    context = ssl.create_default_context(cafile=config.get("ca"))
    client = HTTPSConnection(url.hostname, url.port, timeout=5, context=context)
    try:
        payload = None if body is None else json.dumps(body).encode()
        client.request(method, path, payload, {**auth, "Content-Type": "application/json"})
        response = client.getresponse()
        require(response.status == 200 or (method == "POST" and response.status == 201))
        data = response.read(262145)
        require(len(data) <= 262144)
        return json.loads(data)
    finally:
        client.close()


def segment(value):
    require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", value))
    return value


def store(config, candidate, previous_user, previous, write):
    vault = config["kind"] == "vault"
    if vault:
        key = "/".join(segment(part) for part in config["path"].split("/"))
        path = f'/v1/{segment(config["mount"])}/data/{key}'
    else:
        require(config["kind"] == "kubernetes")
        namespace, name = segment(config["namespace"]), segment(config["name"])
        path = f"/api/v1/namespaces/{namespace}/secrets/{name}"

    def read():
        obj = api(config, "GET", path, vault=vault)
        if vault:
            meta = obj["data"]["metadata"]
            require(meta["destroyed"] is False and not meta["deletion_time"]
                    and type(meta["version"]) is int and meta["version"] > 0)
            return obj["data"]["data"], meta["version"]
        meta = obj["metadata"]
        require(obj["kind"] == "Secret" and obj["type"] == "Opaque" and
                meta["uid"] == config["uid"] and meta["namespace"] == namespace
                and meta["name"] == name and meta["resourceVersion"]
                and not meta.get("deletionTimestamp") and not obj.get("immutable"))
        return {k: base64.b64decode(v, validate=True).decode()
                for k, v in obj["data"].items()}, obj

    current, stamp = read()
    if current == candidate:
        return True
    if not write:
        return False
    require(set(current) == set(candidate) and current["binding"] == candidate["binding"]
            and current["version"] == previous and current["username"] == previous_user)
    if vault:
        api(config, "POST", path, {"options": {"cas": stamp}, "data": candidate}, vault=True)
    else:
        # Preserve UID, resourceVersion, labels and owner references on the PUT.
        stamp["data"] = {k: base64.b64encode(v.encode()).decode() for k, v in candidate.items()}
        api(config, "PUT", path, stamp)
    require(read()[0] == candidate)
    return True


def rollout(target, request, old_user, user, password):
    candidate = dict(binding=request["binding"], version=request["version"],
                     username=user, password=password)
    deploy = request["op"] == "deploy"
    if not store(target["store"], candidate, old_user, request["previous"], deploy):
        return dict(request, adopted=False, healthy=False)
    if deploy:
        return dict(request, accepted=True)
    # A store read cannot prove that a running workload reloaded its credential.
    observer = target["observer"]
    evidence = api(observer, "POST", "/" + segment(observer["route"]), request)
    require(all(evidence[k] == v for k, v in request.items() if k != "metadata_only"))
    return dict(request, adopted=evidence["adopted"] is True, healthy=evidence["healthy"] is True)
