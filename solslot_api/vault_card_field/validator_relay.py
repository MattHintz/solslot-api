"""Reach the two enrolled private committee peers without exposing their TLS credential to the card worker."""
from __future__ import annotations
import os
from pathlib import Path
import stat
import httpx

ENDPOINTS = ('10.77.0.10', '10.77.0.11')
ROOT = Path('/run/solslot-field-card-r1')
METHODS = {
    ('GET', '/v1/generation/vault-card/ready'),
    ('POST', '/v1/generation/vault-card/reservation'),
    ('POST', '/v1/generation/vault-card/settlement'),
}

class CommitteeRelay(httpx.AsyncBaseTransport):
    def __init__(self, carriers):
        if len(carriers) != 2:
            raise ValueError('Both independent card committee peers are required')
        self.carriers = tuple(carriers)

    async def handle_async_request(self, request):
        url = request.url
        if (url.scheme != 'https' or url.host not in ENDPOINTS or url.port != 9544 or
            url.userinfo or url.query or url.fragment or url.raw_path != url.path.encode('ascii') or
            (request.method,url.path) not in METHODS):
            raise httpx.RequestError('Unapproved field committee route', request=request)
        body = await request.aread()
        if len(body) > 262144 or (request.method == 'GET' and body):
            raise httpx.RequestError('Field committee request exceeds its bound', request=request)
        headers = {'content-type':'application/json'} if request.method == 'POST' else {}
        forwarded = httpx.Request(request.method, 'http://field-validator.local' + url.path,
                                  headers=headers, content=body, extensions=request.extensions)
        return await self.carriers[ENDPOINTS.index(url.host)].handle_async_request(forwarded)

    async def aclose(self):
        for carrier in self.carriers:
            await carrier.aclose()

def client(settings):
    if (settings.network != 'testnet11' or settings.stripe_mode != 'test'
            or list(settings.zkpassport_validator_urls) !=
            [f'https://10.77.0.{host}:9544' for host in (10,11,12)]):
        raise ValueError('Unexpected field committee topology')
    uid = int(os.environ['SOLSLOT_FIELD_VALIDATOR_RELAY_UID'])
    parent=ROOT.stat(follow_symlinks=False)
    if uid <= 0 or not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or parent.st_mode & 0o022:
        raise ValueError('Unprotected local committee directory')
    transports=[]
    for index in (0,1):
        path=ROOT/f'validator-{index}.sock'
        info=path.stat(follow_symlinks=False)
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != uid or info.st_mode & 0o007:
            raise ValueError('Unrecognized private committee relay')
        transports.append(httpx.AsyncHTTPTransport(uds=str(path), retries=0))
    return httpx.AsyncClient(transport=CommitteeRelay(transports),trust_env=False,follow_redirects=False)
