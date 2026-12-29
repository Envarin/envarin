"""Customer-hosted provider or rollout API with a fixed route and scoped token."""
from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import ssl
import stat
import sys
from urllib.parse import urlsplit

from api_keys import identifier, require


def exchange(endpoint, binding, role, token_file, request):
    target = urlsplit(endpoint)
    require(target.scheme == "https" and target.hostname and target.username is None
            and not target.query and not target.fragment and target.path.startswith("/")
            and not target.path.startswith("//"))
    operations = {"provider": {"inspect", "prepare", "retire", "verify"},
                  "rollout": {"deploy", "observe"}}
    require(request["op"] in operations[role] and request["metadata_only"] is True
            and request["binding"] == identifier(binding))
    require(token_file.is_absolute())
    # Check permissions on the same descriptor we read, even during replacement.
    fd = os.open(token_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and info.st_mode & 0o077 == 0 and 0 < info.st_size <= 8192)
        raw = stream.read(8193)
        require(len(raw) == info.st_size)
        token = raw.decode("ascii").strip()
    require(token and all(32 < ord(c) < 127 for c in token))
    client = HTTPSConnection(target.hostname, target.port, timeout=10,
                             context=ssl.create_default_context())
    try:
        client.request("POST", target.path, json.dumps(request).encode(), {
            "Content-Type": "application/json", "Authorization": "Bearer " + token,
        })
        response = client.getresponse()
        require(response.status == 200 and response.getheader("Content-Type","").split(";")[0]
                == "application/json")
        data = response.read(65537)
        require(len(data) <= 65536)
        result = json.loads(data)
        require(isinstance(result, dict) and set(result) <= {
            "op", "cycle", "binding", "previous", "version", "challenge", "instance",
            "activated", "expires", "overlap", "status", "previous_status",
            "accepted", "adopted", "healthy", "metadata_only"})
        return result
    finally:
        client.close()


if __name__ == "__main__":
    try:
        _, url, binding, role, token = sys.argv
        print(json.dumps(exchange(url, binding, role, Path(token), json.load(sys.stdin))))
    except Exception:
        sys.exit("Remote provider unavailable")
