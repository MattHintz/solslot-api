"""Browser binding for the public SOLS order endpoints on a single matching worker.

A status read never grants signing authority. The in-memory binding rotates on
worker restart. The browser then renews it with a read before any new mutation.
"""
import hmac
import re
import secrets
import time

from starlette.responses import JSONResponse

ORIGIN = 'https://solslot.com'
TOKEN = '__Host-solslot-mainnet-sols-xsrf'
SESSION = '__Host-solslot-mainnet-sols-binding'
TTL = 8 * 3600
REJECTION = "Browser security check failed. Refresh Solslot and try again."
ROOT = '/sols/batches/'
NO_STORE = {'Cache-Control': 'private, no-store', 'X-Content-Type-Options': 'nosniff'}


def cookies(headers):
    result = {}
    for field in headers.get(b'cookie', []):
        for part in field.decode('latin-1').split(';'):
            key, _, value = part.strip().partition('=')
            if key in (SESSION, TOKEN):
                result[key] = value if key not in result else ''
    return result.get(SESSION, ''), result.get(TOKEN, '')


class SolsBrowser:
    def __init__(self, app, *, clock=time.time):
        self.app = app
        self.clock = clock
        self.key = secrets.token_bytes(32)

    def token(self, session, issued):
        head = f'v1.{issued}'
        data = f'{ORIGIN}|sols|{session}|{head}'.encode('ascii')
        return head + '.' + hmac.digest(self.key, data, 'sha256').hex()

    def valid(self, session, token):
        match = re.fullmatch(r'v1\.([0-9]{10,12})\.[0-9a-f]{64}', token)
        if not match or not re.fullmatch('[0-9a-f]{64}', session):
            return False
        issued = int(match[1])
        return (0 <= int(self.clock()) - issued < TTL
                and hmac.compare_digest(token, self.token(session, issued)))

    async def __call__(self, scope, receive, send):
        path = scope.get('path', '')
        if scope['type'] != 'http' or not path.startswith(ROOT):
            return await self.app(scope, receive, send)
        method = scope['method']
        headers = {}
        for name, value in scope.get('headers', []):
            headers.setdefault(name.lower(), []).append(value)
        origins = headers.get(b'origin', [])
        sites = headers.get(b'sec-fetch-site', [])
        if (headers.get(b'host') not in ([b'solslot.com'], [b'solslot.com:443'])
                or scope.get('query_string') or origins not in ([], [ORIGIN.encode()])
                or sites not in ([], [b'same-origin'], [b'none'])):
            return await JSONResponse({'detail': 'Order request unavailable'}, status_code=403,
                                      headers=NO_STORE)(scope, receive, send)
        session, token = cookies(headers)
        valid = self.valid(session, token)
        if method == 'POST':
            echoed = headers.get(b'x-xsrf-token', [])
            if (not valid or origins != [ORIGIN.encode()] or sites == [b'none']
                    or len(echoed) != 1 or not hmac.compare_digest(echoed[0], token.encode('ascii'))):
                return await JSONResponse({'detail': REJECTION}, status_code=403, headers={
                    **NO_STORE, 'X-Solslot-Http-Boundary': 'xsrf-v1'})(scope, receive, send)
            if headers.get(b'content-type') != [b'application/json']:
                return await JSONResponse({'detail': 'JSON required'}, status_code=415,
                                          headers=NO_STORE)(scope, receive, send)

        async def respond(message):
            if message['type'] == 'http.response.start':
                outgoing = [(k, v) for k, v in message.get('headers', []) if k.lower() != b'cache-control']
                outgoing.append((b'cache-control', b'private, no-store'))
                if method == 'GET' and path == ROOT+'status' and message['status'] == 200 and not valid:
                    binding = secrets.token_hex(32)
                    new = self.token(binding, int(self.clock()))
                    flags = f'; Path=/; Secure; SameSite=Strict; Max-Age={TTL}'
                    outgoing.extend([(b'set-cookie', f'{SESSION}={binding}{flags}; HttpOnly'.encode()),
                                     (b'set-cookie', f'{TOKEN}={new}{flags}'.encode())])
                message = dict(message, headers=outgoing)
            await send(message)
        await self.app(scope, receive, respond)
