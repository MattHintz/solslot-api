"""Mainnet registration's same-origin browser boundary, based on the Testnet XSRF guard."""
import hashlib
import hmac
import json
import re
import secrets
import time

from starlette._utils import get_route_path

ORIGIN = "https://solslot.com"
READABLE = "__Host-solslot-mainnet-registration-xsrf"
HTTP_ONLY = "__Host-solslot-mainnet-registration-binding"
TTL = 8 * 3600
HEX = re.compile(r"[0-9a-f]{64}\Z")
TOKEN = re.compile(r"v1\.([0-9]{10,12})\.([0-9a-f]{64})\.([0-9a-f]{64})\Z")
REJECTION = "Browser security check failed. Refresh Solslot and try again."


def values(scope, name):
    return [v.decode("latin1") for k, v in scope["headers"] if k.lower() == name]


def one(scope, name):
    selected = values(scope, name)
    return selected[0] if len(selected) == 1 else None


def selected_cookies(scope):
    result = {}
    for header in values(scope, b"cookie"):
        for field in header.split(";"):
            name, sep, value = field.strip().partition("=")
            if sep and name in (READABLE, HTTP_ONLY):
                result[name] = None if name in result else value
    return result


class MainnetRegistrationCsrf:
    def __init__(self, app, *, secret, clock=time.time):
        if len(secret) < 32:
            raise ValueError("Registration needs its server session credential")
        self.app, self.clock = app, clock
        self.key = hmac.digest(secret.encode(), b"solslot.mainnet.registration.xsrf.v1\0" + ORIGIN.encode(), "sha256")

    def signature(self, binding, payload):
        return hmac.new(self.key, (ORIGIN + "\0" + binding + "\0" + payload).encode("ascii"), hashlib.sha256).hexdigest()

    def valid(self, binding, token):
        if not isinstance(binding, str) or not HEX.fullmatch(binding) or not isinstance(token, str):
            return False
        match = TOKEN.fullmatch(token)
        return bool(match and 0 <= int(self.clock()) - int(match[1]) < TTL
                    and hmac.compare_digest(match[3], self.signature(binding, token.rsplit(".", 1)[0])))

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        method = scope["method"]
        path = get_route_path(scope)
        cookies = selected_cookies(scope)
        binding, token = cookies.get(HTTP_ONLY), cookies.get(READABLE)
        host_ok = one(scope, b"host") in ("solslot.com", "solslot.com:443")
        origins, sites = values(scope, b"origin"), values(scope, b"sec-fetch-site")
        if method not in ("GET", "HEAD", "OPTIONS"):
            echoed = one(scope, b"x-xsrf-token")
            if not (host_ok and origins == [ORIGIN] and sites in ([], ["same-origin"])
                    and self.valid(binding, token) and isinstance(echoed, str)
                    and hmac.compare_digest(echoed.encode("latin1"), token.encode("ascii"))):
                body = json.dumps({"detail": REJECTION}).encode()
                await send({"type":"http.response.start", "status":403, "headers":[
                    (b"content-type",b"application/json"), (b"cache-control",b"private, no-store"),
                    (b"x-content-type-options",b"nosniff"), (b"x-solslot-http-boundary",b"xsrf-v1")]})
                await send({"type":"http.response.body", "body":body})
                return
        bootstrap = (method == "GET" and path == "/customer/registration/profile" and host_ok
                     and origins in ([],[ORIGIN]) and sites in ([],["none"],["same-origin"]))
        async def guarded(message):
            if message["type"] == "http.response.start":
                headers=list(message.get("headers",[]))
                headers.append((b"x-solslot-http-boundary",b"xsrf-v1"))
                if bootstrap:
                    headers=[h for h in headers if h[0].lower() != b"cache-control"]
                    headers.append((b"cache-control",b"private, no-store"))
                    if 200 <= message["status"] < 300 and not self.valid(binding,token):
                        use=binding if isinstance(binding,str) and HEX.fullmatch(binding) else secrets.token_hex(32)
                        payload=f"v1.{int(self.clock())}.{secrets.token_hex(32)}"
                        issued=payload + "." + self.signature(use,payload)
                        flags=f"; Path=/; Secure; SameSite=Strict; Max-Age={TTL}"
                        headers.extend([(b"set-cookie",f"{HTTP_ONLY}={use}{flags}; HttpOnly".encode()),
                                        (b"set-cookie",f"{READABLE}={issued}{flags}".encode())])
                message={**message,"headers":headers}
            await send(message)
        await self.app(scope, receive, guarded)
