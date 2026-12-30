"""GitHub composite action entry point. Never emit native output or workflow inputs."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from uuid import UUID

# -I excludes the script directory as well as the untrusted checkout.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from oidc import assertion


def require(ok):
    if not ok:
        raise ValueError("Invalid gate input")


def document(path):
    file = Path(path)
    require(file.is_file() and not file.is_symlink() and file.stat().st_size <= 65536)
    return json.loads(file.read_bytes())


def execute(args, device, data="", *, protection=None, profile_digest=None, attestation=None):
    child = {"ENVARIN_POC_DEVICE":str(device)}
    if protection is not None:
        child["ENVARIN_DEVICE_PROFILE"] = protection
    if profile_digest is not None:
        child["ENVARIN_DEVICE_PROFILE_SHA256"] = profile_digest
    if attestation is not None:
        child.update(attestation)
    result = subprocess.run(args, input=data.encode(), capture_output=True, timeout=90,
                            env=child)
    require(result.returncode in (0, 2, 3, 4))
    return result.returncode, json.loads(result.stdout)


def gate(env):
    mode = env["GATE_MODE"]
    root = Path(env["GATE_BIN"])
    require(root.is_absolute())
    device = root / "envarin-device"
    cli = [root / "envarin-cli", "ci"]
    if mode == "diff":
        code, result = execute([*cli, "diff", env["GATE_BASE"], env["GATE_SCHEMA"]], device)
        status = result["compatibility"]
        require({"identical":0, "compatible":0, "incompatible":3}[status] == code)
        return code, status, ""

    sha = env["GITHUB_SHA"]
    require(re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", sha))
    revision = env.get("GATE_REV","")
    require(not revision or re.fullmatch(r"[1-9][0-9]{0,9}", revision))
    if mode in ("submit", "submit-oidc"):
        require(env["GITHUB_EVENT_NAME"] in ("push", "workflow_dispatch"))
        require(Path(env["GATE_PROFILE"]).is_absolute())
        profile = document(env["GATE_PROFILE"])
        args = [profile[k] for k in ("directory","label","issuer","api","client","set","environment","owner_pin")]
        options = {}
        if "attestation" in profile:
            policy = profile["attestation"]
            require(set(policy) in ({"helper","ak","pcrs"},{"helper","ak","pcrs","verifier"}))
            require(Path(policy["helper"]).is_absolute())
            options["attestation"] = dict(ENVARIN_QUOTE_HELPER=policy["helper"],
                                          ENVARIN_AK=policy["ak"],ENVARIN_PCRS=policy["pcrs"])
            if "verifier" in policy:
                require(Path(policy["verifier"]).is_absolute())
                options["attestation"]["ENVARIN_VERIFIER_HELPER"] = policy["verifier"]
        if "device_profile_sha256" in profile:
            require("device_profile" in profile and re.fullmatch("[a-f0-9]{64}", profile["device_profile_sha256"]))
            options["profile_digest"] = profile["device_profile_sha256"]
        if "device_profile" in profile:
            require(mode == "submit-oidc" and "ENVARIN_DEVICE_PASSWORD" not in env
                    and Path(profile["device_profile"]).is_absolute())
            options["protection"] = profile["device_profile"]
        if mode == "submit-oidc":
            require("ENVARIN_CLIENT_SECRET" not in env and env.get("GITHUB_ACTIONS")=="true")
            credential = assertion(env, profile["issuer"])
        else:
            credential = env["ENVARIN_CLIENT_SECRET"]
        lines = [credential] if "protection" in options else [env["ENVARIN_DEVICE_PASSWORD"],credential]
        require(all(s and "\n" not in s and "\r" not in s for s in lines))
        command = [*cli, mode, *args, sha, env["GATE_SCHEMA"]]
        if revision:
            command.extend(["--revision", revision])
        code, result = execute(command, device, "\n".join(lines)+"\n", **options)
        status = result["status"]
        require({"ready":0,"pending":2,"incompatible":3,"blocked":4}[status] == code)
        actual = str(result["revision"])
        require(result["build"] == sha and re.fullmatch(r"[1-9][0-9]{0,9}",actual)
                and (not revision or revision == actual))
        return code, status, actual

    require(mode=="rotation" and revision and str(UUID(env["GATE_JOB"])) == env["GATE_JOB"])
    packet = document(env["GATE_REPORT"])
    body = packet["body"]
    run = env["GITHUB_RUN_ID"] + "-" + env["GITHUB_RUN_ATTEMPT"]
    require(isinstance(body,list) and len(body)==7 and
            body[:5]==["consistent",env["GATE_JOB"],revision,sha,run])
    issued, expiry = body[5:]
    require(type(issued) is int and type(expiry) is int and
            issued <= int(time.time()) < expiry <= issued+60)
    message = dict(op="verify",purpose="rotation-gate-v1",pin=env["GATE_PIN"],
                   digest=hashlib.sha256(json.dumps(body,separators=(",",":")).encode()).hexdigest(),
                   proof=packet["proof"])
    code, result = execute([device, "incident-verify", "v1"],device,json.dumps(message)+"\n")
    require(code==0 and result=={"ok":True} and int(time.time()) < expiry)
    return 0,"consistent",revision


if __name__ == "__main__":
    try:
        code, status, revision = gate(os.environ)
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            output.write(f"status={status}\nrevision={revision}\n")
        print("Envarin",status)
        sys.exit(code)
    except Exception:
        sys.exit("Envarin check unavailable or invalid")
