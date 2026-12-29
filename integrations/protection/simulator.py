"""Private, network-isolated swtpm container for integration tests only."""
import base64
import json
from pathlib import Path
import subprocess as sp
import sys
import time
from quote import quote

TCTI = "swtpm:path=/tmp/sim"


def run(tool, *args):
    return sp.check_output(["tpm2_"+tool, "-T", TCTI, *args])


def key(handle):
    run("createprimary","-C",("o" if handle.endswith("1") else "e"),"-G","rsa2048:rsassa-sha256:null","-g",("sha384" if handle.endswith("3") else "sha256"),
        "-a","fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|sign",
        "-c","/tmp/key")
    run("evictcontrol","-C","o","-c","/tmp/key",handle)
    run("flushcontext","-t")
    run("readpublic","-c",handle,"-f","der","-o","/tmp/spki")
    return base64.b64encode(Path("/tmp/spki").read_bytes()).decode()


if __name__=="__main__":
    if sys.argv[1]=="init":
        for _ in range(100):
            if Path("/tmp/sim").exists():
                break
            time.sleep(.02)
        keys=[]
        for handle in ("0x81000011","0x81000012","0x81000013"):
            keys.append(key(handle))
        print(json.dumps(keys))
    elif sys.argv[1]=="drift":
        run("pcrextend","7:sha256="+"55"*32)
    else:
        print(json.dumps(quote(sys.argv[1], sys.argv[2], sys.stdin.read(65), TCTI)))
