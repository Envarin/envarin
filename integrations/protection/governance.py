"""Offline, customer-operated rollout controller. No API credentials or network calls."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import tempfile
import time
from uuid import UUID

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

import verifier as v
from verifier import require

POLICY = "envarin.fleet/policy-v1"
HEALTH = "envarin.fleet/health-v1"
OBSERVE = "envarin.fleet/observation-v1"
APPROVE = "envarin.fleet/approve-v1"
RELEASE = "envarin.fleet/release-v1"
SNAPSHOT = "envarin.fleet/snapshot-v1"


def compact(data):
    return json.dumps(data, separators=(",", ":"), allow_nan=False).encode()


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def load(path):
    return json.loads(v.read(path, 256000), object_pairs_hook=unique)


def digest(value):
    return v.b64(v.sha(compact(value)))


def store(path, data):
    """Atomic replacement in a private customer directory."""
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(compact(data))
        tmp.flush()
        os.fsync(tmp.fileno())
    os.replace(tmp.name, path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def public(key):
    return v.b64(v.spki(key.public_key()))


def generate(path):
    key = ed25519.Ed25519PrivateKey.generate()
    v.write(path, key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    return public(key)


def verify(key, signature, *fields):
    pub = ser.load_der_public_key(v.raw(key))
    require(isinstance(pub, ed25519.Ed25519PublicKey) and v.spki(pub) == v.raw(key))
    pub.verify(v.raw(signature), compact(fields))


def strings(items, length):
    require(isinstance(items, list) and len(items) == length and
            all(isinstance(s, str) and re.fullmatch("[!-~]{1,1024}", s) for s in items))


def policy(p):
    require(8 <= len(p) <= 38 and len(p) % 2 == 0)
    strings(p, len(p))
    require(p[0] == POLICY and len(v.raw(p[3])) == 32)
    ids, keys = p[6::2], [p[4], *p[7::2]]
    require(len(set(ids)) == len(ids) and len(set(keys)) == len(keys))
    for value in p[1:3]+ids:
        require(value == str(UUID(value)))
    for value in keys:
        key = ser.load_der_public_key(v.raw(value))
        require(isinstance(key, ed25519.Ed25519PublicKey) and v.spki(key) == v.raw(value))
    require(re.fullmatch("[1-9][0-9]?", p[5]) and int(p[5]) <= len(ids))
    return dict(zip(ids, keys[1:]))


def plan(p, f):
    policy(p)
    strings(f, len(f))
    n = len(f)-13
    require(1 <= n <= 32 and f[:2] == p[1:3] and f[3] == "rollout" and f[-1] == digest(p))
    for item in [f[2], f[4], f[5]]:
        require(item == str(UUID(item)))
    require(len(set(f[12:-1])) == n and all(len(v.raw(item)) == 32 for item in f[12:-1]))
    require(all(re.fullmatch("0|[1-9][0-9]{0,5}", s) for s in f[6:10]))
    require(1 <= int(f[6]) <= n and 1 <= int(f[7]) <= 32 and
            10 <= int(f[9]) <= 604800 and int(f[8]) < int(f[9]))
    require(all(re.fullmatch("[1-9][0-9]{9}", s) for s in f[10:12]))
    require(0 < int(f[11])-int(f[10]) <= 604800)
    return n


def request(p, req):
    require(set(req) == {"owner", "proof", "plan", "stages", "head", "released"})
    f, stages = req["plan"], req["stages"]
    n = plan(p, f)
    require(type(req["released"]) is int and 0 <= req["released"] < n)
    require(req["head"] == str(UUID(req["head"])))
    owner = req["owner"]
    keys = {k: owner["signing"][k] for k in ("ed25519", "ml_dsa_65")}
    require(len(v.raw(owner["encryption"])) == 1216 and digest([keys, owner["encryption"]]) == p[3])
    for name, algorithm in (("ed25519", ed25519.Ed25519PublicKey),
                            ("ml_dsa_65", mldsa.MLDSA65PublicKey)):
        pub = algorithm.from_public_bytes(v.raw(keys[name]))
        pub.verify(v.raw(req["proof"][name]), compact(["envarin.poc/config-v1", "fleet-v1", f]))
    require(isinstance(stages, list) and len(stages) == n)
    for i, stage in enumerate(stages):
        strings(stage, 18)
        require(stage[:2] == f[:2] and stage[16:] == f[10:12] and digest(stage) == f[12+i])
        require(stage[3] == str(UUID(stage[3])) and stage[2] == str(UUID(stage[2])))
    require(len({s[2] for s in stages}) == n and len({s[3] for s in stages}) == n)
    return f


def report(p, f, r, observations, now, stages=None):
    n = plan(p, f)
    strings(r, 9)
    require(r[:3] == [HEALTH, digest(p), digest(f)] and r[3] == str(UUID(r[3])))
    require(re.fullmatch("0|[1-9][0-9]?", r[4]))
    start, canary, batch = int(r[4]), int(f[6]), int(f[7])
    require(start < n and (start == 0 or (start >= canary and (start-canary) % batch == 0)))
    require(r[5] == str(min(n, start+batch if start else canary)))
    require(all(re.fullmatch("[1-9][0-9]{9}", s) for s in r[6:8]))
    issued, expires = int(r[6]), int(r[7])
    require(int(f[10]) <= issued <= now < expires <= min(issued+300, int(f[11])))
    require(isinstance(observations, list) and len(observations) == start and digest(observations) == r[8])
    for i, item in enumerate(observations):
        strings(item, 4)
        require(item[0] == f[12+i] and all(re.fullmatch("[1-9][0-9]{9}", s) for s in item[1:3]))
        first, last = int(item[1]), int(item[2])
        require(first >= int(f[10]) and first+int(f[8]) <= last <= issued and expires <= last+int(f[9]))
        if stages is not None:
            verify(stages[i][14], item[3], OBSERVE, digest(f), *item[:3])


def check_proposal(p, proposal, now):
    require(set(proposal) == {"request", "report", "observations"})
    req, r = proposal["request"], proposal["report"]
    f = request(p, req)
    report(p, f, r, proposal["observations"], now, req["stages"])
    require(r[3:5] == [req["head"], str(req["released"])])


def propose(p, req, directory, now):
    f = request(p, req)
    start = req["released"]
    end = min(len(req["stages"]), start + int(f[7] if start else f[6]))
    obs = [load(directory/(s[3]+".health")) for s in req["stages"][:start]]
    expiry = min(now+300, int(f[11]), *(int(x[2])+int(f[9]) for x in obs))
    r = [HEALTH, digest(p), digest(f), req["head"], str(start), str(end), str(now), str(expiry), digest(obs)]
    proposal = dict(request=req, report=r, observations=obs)
    check_proposal(p, proposal, now)
    return proposal


def approve(p, proposal, person, key, now):
    check_proposal(p, proposal, now)
    require(policy(p).get(person) == public(key))
    return [person, v.b64(key.sign(compact([APPROVE, person, proposal["report"]])))]


def quorum(p, r, approvals):
    admins = policy(p)
    require(isinstance(approvals, list) and int(p[5]) <= len(approvals) <= len(admins))
    for item in approvals:
        strings(item, 2)
        person, signature = item
        require(person in admins)
        verify(admins.pop(person), signature, APPROVE, person, r)


def validate(p, permit, now, stages=None):
    require(set(permit) == {"plan", "report", "observations", "approvals", "signature"})
    r = permit["report"]
    report(p, permit["plan"], r, permit["observations"], now, stages)
    quorum(p, r, permit["approvals"])
    verify(p[4], permit["signature"], RELEASE, r, permit["approvals"])


def release(p, proposal, approvals, key, state):
    require(state.is_dir() and state.stat().st_mode & 0o077 == 0)
    with (state/"controller.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        now = int(time.time())
        check_proposal(p, proposal, now)
        r, f = proposal["report"], proposal["request"]["plan"]
        require(public(key) == p[4])
        quorum(p, r, approvals)
        path = state/f[2]
        if path.exists():
            previous = load(path)
            old = previous["report"]
            validate(p, previous, int(old[6]))
            require(previous["plan"] == f and int(old[6]) <= now)
            if old == r:
                return previous
            # Reissue an unconsumed range only after the previous permit expires.
            if old[4] == r[4]:
                require(int(old[7]) <= now)
            else:
                require(old[5] == r[4] and old[3] != r[3])
                for item in proposal["observations"][int(old[4]):]:
                    require(int(item[1]) >= int(old[6]))
        else:
            require(r[4] == "0")
        permit = dict(plan=f, report=r, observations=proposal["observations"], approvals=approvals,
                      signature=v.b64(key.sign(compact([RELEASE, r, approvals]))))
        validate(p, permit, now)
        store(path, permit)
        return permit


def health_rows(p, req, permit, observations, now):
    """Report only the controller's last authorization and the verifier evidence."""
    f = request(p, req)
    r = permit["report"]
    validate(p, permit, int(r[6]), req["stages"])
    require(f == permit["plan"] and int(r[6]) <= now)
    end = int(r[5])
    require(isinstance(observations, list) and len(observations) == end)
    rows = []
    for i, stage in enumerate(req["stages"]):
        status, last = "unreleased", None
        if i < end:
            item = observations[i]
            status = "missing"
            if item is not None:
                strings(item, 4)
                require(item[0] == f[12+i] and all(re.fullmatch("[1-9][0-9]{9}", s) for s in item[1:3]))
                verify(stage[14], item[3], OBSERVE, digest(f), *item[:3])
                first, last = int(item[1]), int(item[2])
                require(int(f[10]) <= first <= last <= now)
                status = ("stale" if last+int(f[9]) <= now else
                          "soaking" if first+int(f[8]) > last else "observed")
        rows.append([stage[2], status, last])
    return rows


def snapshot(p, req, state, directory, challenge, key, now):
    f = request(p, req)
    require(challenge == str(UUID(challenge)) and public(key) == p[4])
    permit = load(state/f[2])
    observations = []
    for stage in req["stages"][:int(permit["report"][5])]:
        path = directory/(stage[3]+".health")
        observations.append(load(path) if path.exists() else None)
    health_rows(p, req, permit, observations, now)
    fields = [SNAPSHOT, digest(p), digest(f), challenge, str(now), permit["signature"], digest(observations)]
    return dict(permit=permit, observations=observations, fields=fields,
                signature=v.b64(key.sign(compact(fields))))


def inspect(p, req, challenge, doc, now):
    require(set(doc) == {"permit", "observations", "fields", "signature"})
    fields, permit, observations = doc["fields"], doc["permit"], doc["observations"]
    strings(fields, 7)
    require(fields[:4] == [SNAPSHOT, digest(p), digest(req["plan"]), challenge]
            and challenge == str(UUID(challenge)) and re.fullmatch("[1-9][0-9]{9}", fields[4])
            and fields[5:] == [permit["signature"], digest(observations)])
    verify(p[4], doc["signature"], *fields)
    issued = int(fields[4])
    require(issued <= now < issued+60)
    return health_rows(p, req, permit, observations, now)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, args in {"keygen": "key", "propose": "policy request observations output",
                       "approve": "policy proposal person key output", "verify": "policy request permit",
                       "snapshot": "policy request state observations challenge key output",
                       "inspect": "policy request challenge snapshot",
                       "release": "policy proposal key state output approvals"}.items():
        sub = commands.add_parser(name)
        for arg in args.split():
            sub.add_argument(arg, nargs="+" if arg == "approvals" else None)
    a = parser.parse_args()
    if a.command == "keygen":
        print(generate(a.key))
        return
    p, now = load(a.policy), int(time.time())
    if a.command == "inspect":
        print(json.dumps(inspect(p, load(a.request), a.challenge, load(a.snapshot), now)))
        return
    if a.command == "verify":
        permit = load(a.permit)
        validate(p, permit, now)
        check_proposal(p, dict(request=load(a.request), report=permit["report"],
                               observations=permit["observations"]), now)
        print(json.dumps(permit["report"]))
        return
    if a.command == "snapshot":
        data = snapshot(p, load(a.request), Path(a.state), Path(a.observations), a.challenge,
                        v.signing_key(a.key), now)
    elif a.command == "propose":
        data = propose(p, load(a.request), Path(a.observations), now)
    elif a.command == "approve":
        data = approve(p, load(a.proposal), a.person, v.signing_key(a.key), now)
    else:
        data = release(p, load(a.proposal), [load(x) for x in a.approvals],
                       v.signing_key(a.key), Path(a.state))
    v.write(a.output, compact(data))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("Governance operation rejected") from None
