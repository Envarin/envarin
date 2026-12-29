"""Check public evidence, without any recovery or decryption authority."""
import sys
import time

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

from transcript import binary, check, decode, digest, message, signature, typed


def dual(keys, data, signatures):
    signature(keys["ed25519"], data, signatures["ed25519"])
    key = MLDSA65PublicKey.from_public_bytes(binary(keys["ml_dsa_65"]))
    key.verify(binary(signatures["ml_dsa_65"]), message(data))


def inspect(document, now):
    doc = typed("standby-v1", document)
    roster = doc["roster"]
    archive = doc["archive"]
    backup = archive["backup"]
    suite = backup["suite"]
    contacts = [roster[k] for k in ("dealer", "workload", "issuer")] + roster["custodians"]
    for field in ("ed25519", "ml_dsa_65"):
        check(len({c["signing"][field] for c in contacts}) == 8)
    check(len({c["encryption"] for c in contacts}) == 8)
    check(digest([suite, backup["scope"], 3, roster]) == backup["roster"])
    dual(roster["dealer"]["signing"], [suite, "archive", digest(backup)], archive["signature"])
    permit = doc["permit"]
    order = permit["order"]
    claim = order["claim"]
    check(claim["archive"] == digest(archive))
    dual(roster["workload"]["signing"], [suite, "claim", claim["archive"], claim["nonce"]],
         claim["signature"])
    dual(roster["issuer"]["signing"], [suite, "permit", order], permit["signature"])
    check(order["issued"] <= now < order["expires"] == order["issued"] + 300)
    slots = set()
    for vote in doc["votes"]:
        slot = vote["slot"]
        check(slot not in slots and order["active"][slot])
        slots.add(slot)
        context = [suite, "vote", digest(permit), slot]
        dual(roster["custodians"][slot]["signing"], [context, vote["envelope"]], vote["signature"])
    check(len(slots) >= 3)
    return len(slots)


if __name__ == "__main__":
    document = decode(sys.stdin.buffer.read(524289))
    count = inspect(document, int(time.time()))
    print(f"Verified standby transcript and {count} contributions with Ed25519 and ML-DSA-65")
