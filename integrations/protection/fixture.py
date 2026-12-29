"""Generate disposable SoftHSM test material, never a production token."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys


def fixture(home, module, utility):
    import pkcs11 as p
    tokens = home / "tokens"
    tokens.mkdir(mode=0o700)
    conf = home / "softhsm.conf"
    conf.write_text(f"directories.tokendir = {tokens}\nobjectstore.backend = file\nlog.level = ERROR\n")
    os.environ["SOFTHSM2_CONF"] = str(conf)
    pin = home / "pin"
    pin.touch(mode=0o600)
    pin.write_text(secrets.token_hex(8))
    # Only the disposable simulator setup utility receives test PINs on argv.
    result = subprocess.run([utility, "--module", module, "--init-token", "--free", "--label", "fixture", "--so-pin",
                    secrets.token_hex(8), "--pin", pin.read_text()], capture_output=True, check=False)
    if result.returncode:
        raise RuntimeError("SoftHSM setup failed")
    token = p.lib(module).get_token(token_label="fixture")
    with token.open(user_pin=pin.read_text(), rw=True) as session:
        a = p.Attribute
        session.generate_key(p.KeyType.AES, 256, id=b"\x01", store=True,
                             template={a.PRIVATE: True, a.SENSITIVE: True, a.EXTRACTABLE: False,
                                       a.ENCRYPT: True, a.DECRYPT: True})
    return dict(type="pkcs11", module=module, token="fixture", key_id="01",
                login="pin_file", pin_file=str(pin), softhsm_config=str(conf))


if __name__ == "__main__":
    print(json.dumps(fixture(Path(sys.argv[1]), *sys.argv[2:])))
