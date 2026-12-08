"""Mainnet registration configuration for the proven Testnet customer HTTP boundary."""
import json
import time

from starlette._utils import get_route_path

from . import retained_registration_browser as retained

ORIGIN, TTL = retained.ORIGIN, retained.TTL
# This dedicated Mainnet module and process never change staging's cookies or key.
READABLE = retained.COOKIE = "__Host-solslot-mainnet-registration-xsrf"
HTTP_ONLY = retained.SESSION_COOKIE = "__Host-solslot-mainnet-registration-binding"
REJECTION = "Browser security check failed. Refresh Solslot and try again."


class MainnetRegistrationCsrf:
    def __init__(self, app, *, secret, clock=time.time):
        self.boundary = retained.BrowserXsrfBoundary(app, secret=secret.encode(), now=clock)

    async def __call__(self, scope, receive, send):
        if scope['type'] == 'http':
            # Preserve the existing public Mainnet Host and Origin requirements.
            # This also keeps machine requests from entering the browser-only POSTs.
            site = [value for name, value in scope.get('headers', []) if name.lower() == b'sec-fetch-site']
            if scope['method'] not in ('GET', 'HEAD', 'OPTIONS') and (
                    retained.unique_header(scope, b'host') not in ('solslot.com', 'solslot.com:443')
                    or retained.unique_header(scope, b'origin') != ORIGIN
                    or site not in ([], [b'same-origin'])):
                body = json.dumps({"detail": REJECTION}).encode()
                await send({"type":"http.response.start", "status":403, "headers":[
                    (b"content-type",b"application/json"), (b"cache-control",b"private, no-store"),
                    (b"x-content-type-options",b"nosniff"), (b"x-solslot-http-boundary",b"xsrf-v1")]})
                await send({"type":"http.response.body", "body":body})
                return
            # Apache strips the mount prefix. Mounted ASGI clients retain it in path.
            if scope.get('root_path'):
                scope = {**scope, 'root_path': '', 'path': get_route_path(scope)}
        await self.boundary(scope, receive, send)
