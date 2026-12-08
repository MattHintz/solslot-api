"""Retained AE156 HTTP guard, scoped to the current registration bootstrap.

Derived from SHA256 074cc60cc6c1136e7f7cdd5b21abb364077614b7674538e6a2a605c846674e73.
The previous generation factory is removed. Token and request checks are unchanged.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import time
from urllib.parse import urlsplit

ORIGIN = 'https://solslot.com'
COOKIE = 'XSRF-TOKEN'
SESSION_COOKIE = '__Host-solslot-xsrf'
TTL = 8 * 60 * 60
READ_RPC = frozenset('/chia/' + name for name in (
    'get_blockchain_state', 'get_network_info', 'get_coin_record_by_name',
    'get_coin_records_by_puzzle_hashes', 'get_coin_records_by_hint',
    'get_coin_records_by_parent_ids', 'get_puzzle_and_solution',
    'get_mempool_items_by_coin_name',
))
ID = re.compile(r'[0-9a-f]{64}\Z')
TOKEN = re.compile(r'v1\.([0-9]{10,12})\.([0-9a-f]{64})\.([0-9a-f]{64})\Z')
RESUME = re.compile(r'/zkpassport/relay/0x[0-9a-f]{64}/resume\Z')


def unique_header(scope, name):
    values = [v.decode('latin-1') for k, v in scope.get('headers', []) if k.lower() == name]
    return values[0] if len(values) == 1 else None


def cookies(scope):
    # Ambiguous cookie names are rejected, including subdomain cookie tossing.
    result = {}
    for k, v in scope.get('headers', []):
        if k.lower() != b'cookie':
            continue
        for part in v.decode('latin-1').split(';'):
            name, sep, value = part.strip().partition('=')
            if sep:
                result[name] = value if name not in result else None
    return result


class BrowserXsrfBoundary:
    def __init__(self, app, *, secret: bytes, now=time.time):
        if len(secret) < 32:
            raise ValueError('A configured server secret is required')
        self.app = app
        # Domain separation: never use the JWT signing key directly as a token.
        self.key = hmac.digest(secret, b'solslot.http-xsrf.v1\0' + ORIGIN.encode(), 'sha256')
        self.now = now

    def signature(self, session, payload):
        message = (ORIGIN + '\0' + session + '\0' + payload).encode('ascii')
        return hmac.new(self.key, message, hashlib.sha256).hexdigest()

    def issue(self, session):
        payload = f'v1.{int(self.now())}.{secrets.token_hex(32)}'
        return payload + '.' + self.signature(session, payload)

    def valid(self, session, token):
        if not isinstance(session, str) or not ID.fullmatch(session) or not isinstance(token, str):
            return False
        matched = TOKEN.fullmatch(token)
        if not matched or not 0 <= int(self.now()) - int(matched[1]) < TTL:
            return False
        payload, signature = token.rsplit('.', 1)
        return hmac.compare_digest(signature, self.signature(session, payload))

    @staticmethod
    def same_origin(scope):
        origin = unique_header(scope, b'origin')
        if any(k.lower() == b'origin' for k, _ in scope.get('headers', [])):
            return origin == ORIGIN
        referer = unique_header(scope, b'referer')
        try:
            parts = urlsplit(referer or '')
            return (parts.scheme, parts.netloc) == ('https', 'solslot.com')
        except ValueError:
            return False

    async def __call__(self, scope, receive, send):
        if scope.get('type') != 'http':
            await self.app(scope, receive, send)
            return
        method = scope.get('method', '').upper()
        path = scope.get('path', '').rstrip('/')
        values = cookies(scope)
        session, token = values.get(SESSION_COOKIE), values.get(COOKIE)
        browser_request = any(k.lower() in {
            b'origin', b'referer', b'sec-fetch-site', b'cookie', b'x-xsrf-token',
        } for k, _ in scope.get('headers', []))
        mutates = method not in {'GET', 'HEAD', 'OPTIONS'} and not (method == 'POST' and path in READ_RPC)
        if mutates and browser_request:
            header = unique_header(scope, b'x-xsrf-token')
            fetch_site = unique_header(scope, b'sec-fetch-site')
            # These frozen fetch callers do not attach the Angular XSRF header.
            # Require the browser's unforgeable same-origin Fetch Metadata AND
            # exact Origin plus valid issued cookies instead. Their downstream
            # authorization is unchanged; resume can only resend a saved tx.
            metadata_only = (method == 'POST' and (path in {'/alpha/telemetry', '/alpha/bug-reports'}
                or RESUME.fullmatch(path)) and fetch_site == 'same-origin'
                and not any(k.lower() == b'x-xsrf-token' for k, _ in scope.get('headers', [])))
            echoed = (isinstance(header, str) and isinstance(token, str)
                and hmac.compare_digest(header.encode('utf-8'), token.encode('utf-8')))
            if (not self.same_origin(scope) or fetch_site not in {None, 'same-origin'}
                    or not self.valid(session, token) or not (echoed or metadata_only)):
                body = json.dumps({'detail': 'Browser security check failed. Refresh Solslot and try again.'}).encode()
                await send({'type': 'http.response.start', 'status': 403, 'headers': [
                    (b'content-type', b'application/json'), (b'cache-control', b'no-store'),
                    (b'content-length', str(len(body)).encode()), (b'x-content-type-options', b'nosniff'),
                    (b'x-solslot-http-boundary', b'xsrf-v1'),
                ]})
                await send({'type': 'http.response.body', 'body': body})
                return

        # Bootstrap occurs during the current-generation registration profile GET. It neither
        # authenticates a user nor replaces the downstream wallet authorization.
        origin_values = [v for k, v in scope.get('headers', []) if k.lower() == b'origin']
        bootstrap = (method == 'GET' and path == '/customer/registration/profile'
            and unique_header(scope, b'host') in {'solslot.com', 'solslot.com:443'}
            and (not origin_values or origin_values == [ORIGIN.encode()])
            and unique_header(scope, b'sec-fetch-site') in {None, 'same-origin', 'none'})
        outgoing = []
        if bootstrap and not self.valid(session, token):
            if not isinstance(session, str) or not ID.fullmatch(session):
                session = secrets.token_hex(32)
            token = self.issue(session)
            flags = f'; Path=/; Secure; SameSite=Strict; Max-Age={TTL}'
            outgoing = [
                (b'set-cookie', f'{SESSION_COOKIE}={session}{flags}; HttpOnly'.encode()),
                (b'set-cookie', f'{COOKIE}={token}{flags}'.encode()),
            ]

        async def guarded_send(message):
            if message['type'] == 'http.response.start':
                headers = list(message.get('headers', []))
                headers.append((b'x-solslot-http-boundary', b'xsrf-v1'))
                if bootstrap:
                    headers = [(k, v) for k, v in headers if k.lower() != b'cache-control']
                    headers.append((b'cache-control', b'no-store'))
                    if 200 <= message['status'] < 300:
                        headers.extend(outgoing)
                message = {**message, 'headers': headers}
            await send(message)
        # Non-browser operators retain their existing explicit bearer/signature
        # authentication. No authentication, approval or write flag is bypassed.
        await self.app(scope, receive, guarded_send)

