"""Independent public evidence checks for synthetic Envarin transcripts."""
import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator

PROTOCOL = Path(__file__).resolve().parents[1] / "protocol"


def check(ok):
    if not ok:
        raise ValueError("invalid transcript")


def unique(pairs):
    result = dict(pairs)
    check(len(result) == len(pairs))
    return result


def unsigned(text):
    check(not text.startswith("-") and len(text) <= 20)
    value = int(text)
    check(value < 2**64)
    return value


def reject_number(_):
    raise ValueError("expected unsigned integer")


def decode(raw):
    check(len(raw) <= 524288)
    return json.loads(raw.decode("utf8"), object_pairs_hook=unique,
                      parse_int=unsigned, parse_float=reject_number, parse_constant=reject_number)


def binary(text):
    raw = base64.b64decode(text, validate=True)
    check(base64.b64encode(raw).decode() == text)
    return raw


def typed(profile, document):
    schema = decode((PROTOCOL / "schema" / f"{profile}.schema.json").read_bytes())
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(document)

    def visit(s, value):
        if "$ref" in s:
            return visit(schema["$defs"][s["$ref"].split("/")[-1]], value)
        if isinstance(value, dict):
            return {k: visit(s["properties"][k], value[k]) for k in s["required"]}
        if isinstance(value, list):
            return [visit(s["items"], item) for item in value]
        if s.get("contentEncoding") == "base64":
            size = len(binary(value))
            check(size == s.get("x-byteLength", size))
        check(type(value) is not float)
        return value

    return visit(schema, document)


def message(obj):
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode()


def digest(obj):
    return base64.b64encode(hashlib.sha256(message(obj)).digest()).decode()


def signature(public, data, signed):
    Ed25519PublicKey.from_public_bytes(binary(public)).verify(binary(signed), message(data))


def verify(document, source_pin, target_pin, receipt):
    doc = typed("transcript-v1", document)
    store = doc["store"]
    revision = store["revision"]
    grant = store["grant"]
    fixture = decode((PROTOCOL / "fixtures/restricted-v1.json").read_bytes())
    scopes = [{k: row[k] for k in ("environment", "entry", "revision")} for row in fixture["records"]]
    check([record["scope"] for record in revision["records"]] == scopes)
    check(grant["scope"] == fixture["expected"]["deployment"])
    check(source_pin == revision["author"] and target_pin == grant["recipient"])
    check(digest(store) == receipt == doc["receipt"])
    for party, pin in [(doc["source"], source_pin), (doc["target"], target_pin)]:
        keys = party["directory"]
        check(digest(keys["identity"]) == pin)
        signature(keys["identity"], [revision["profile"], "enroll", keys], party["certificate"])
    keys = doc["source"]["directory"]
    signature(keys["writer"], ["write", revision], store["authored"])
    signature(keys["approver"], ["approve", digest(revision), store["authored"]], store["approved"])
    signature(keys["owner"], ["grant", digest(revision), store["approved"], grant], store["provisioned"])


if __name__ == "__main__":
    vector = decode((PROTOCOL / "fixtures/transcript-v1.json").read_bytes())
    verify(vector, "e+53hpD++K53C+LOZysh0IBBT065zxLrH9Z1oD0j/vY=",
           "J7mKLVIaj9KhJKHbmtKHYKzlO5ix33Irl+qehRmw7qU=",
           "hz10eBVvOReaSVIRQoOIqEnjXKhYi/lHOjG+VSHvrHM=")
    print("Frozen transcript verified with five Ed25519 signatures")
