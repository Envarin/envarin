"""One job-scoped OIDC request. No discovery, redirects, proxy or disk cache."""
from http.client import HTTPSConnection
import json
from urllib.parse import parse_qsl, urlencode, urlsplit
import re
import ssl


def assertion(env, audience):
    endpoint = urlsplit(env["ACTIONS_ID_TOKEN_REQUEST_URL"])
    if not (endpoint.scheme == "https" and endpoint.hostname and
            endpoint.hostname.endswith(".actions.githubusercontent.com") and
            endpoint.port in (None, 443) and endpoint.username is None and
            not endpoint.fragment and endpoint.path.startswith("/") and
            not endpoint.path.startswith("//") and
            not any(k.lower() == "audience" for k, _ in parse_qsl(endpoint.query, keep_blank_values=True))):
        raise ValueError("Invalid OIDC endpoint")
    query = (endpoint.query + "&" if endpoint.query else "") + urlencode({"audience": audience})
    conn = HTTPSConnection(endpoint.hostname, timeout=10, context=ssl.create_default_context())
    try:
        conn.request("GET", endpoint.path+"?"+query, headers={
            "Authorization": "Bearer " + env["ACTIONS_ID_TOKEN_REQUEST_TOKEN"],
            "Accept": "application/json",
        })
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError("OIDC unavailable")
        raw = response.read(65537)
        if len(raw) > 65536:
            raise ValueError("Invalid OIDC response")
        token = json.loads(raw)["value"]
        if len(token)>32768 or not re.fullmatch(r"[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+",token):
            raise ValueError("Invalid OIDC response")
        return token
    finally:
        conn.close()
