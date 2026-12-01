from dataclasses import replace
from types import SimpleNamespace as NS

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from starlette.responses import JSONResponse

from solslot_api.generation_deed_swap_scope import NativeDeedSwapScope, NativeDeedSwapGate, SCOPE, require_exchange_scope


def digest(byte):
    return '0x' + byte * 32


generation, vault, deed, coin, op = (digest(key) for key in ('11','22','33','44','55'))
permit = NativeDeedSwapScope(generation, vault, deed, coin, 100, 200)
prefix = f'/customer/vaults/{vault}/deed-swaps/{deed}/'
actions = [
    ('GET', 'preview'), ('POST', 'fee-coins'), ('GET', 'operations/' + op),
    ('GET', f'operations/{op}/wallet-review'), ('POST', f'operations/{op}/wallet-review'),
    ('POST', f'operations/{op}/wallet-return'), ('POST', f'operations/{op}/submit'),
]


def client(grant, now):
    async def native(scope, receive, send):
        assert scope[SCOPE] is grant
        await JSONResponse({'route': 'native'})(scope, receive, send)

    async def retained(scope, receive, send):
        assert SCOPE not in scope
        await JSONResponse({'route': 'retained'})(scope, receive, send)

    return TestClient(NativeDeedSwapGate(native, retained, grant, clock=lambda: now))


@pytest.mark.parametrize('wallet,now', [(False, 100), (True, 99), (True, 100), (True, 199), (True, 200)])
def test_permitted_routes_methods_and_expiry(wallet, now):
    app = client(replace(permit, allow_wallet=wallet), now)
    for method, path in actions:
        saved = method == 'GET' and path.startswith('operations/')
        allowed = saved or (100 <= now < 200 and (path == 'preview' or wallet))
        response = app.request(method, prefix + path)
        assert response.status_code == (200 if allowed else 404), path
        if allowed:
            assert response.json() == {'route': 'native'}
        else:
            assert response.headers['cache-control'] == 'no-store'
        assert app.delete(prefix + path).status_code == 404
    assert app.get(prefix + 'preview?expiresAt=145').status_code == (200 if 100 <= now < 200 else 404)


def test_other_vault_deed_encoded_path_and_unreviewed_query():
    app = client(replace(permit, allow_wallet=True), 120)
    for method, path in actions:
        for invalid in (prefix.replace(vault, digest('66')) + path,
                        prefix.replace(deed, digest('77')) + path,
                        prefix + path + '?extra=1', prefix + path + '/'):
            assert app.request(method, invalid).status_code == 404
    for path in ('%70review', 'preview?expiresAt=123&expiresAt=123', 'preview?expiresAt=0003'):
        assert app.get(prefix + path).status_code == 404


def test_retained_routes_preserve_scope():
    app = client(permit, 150)
    for method, path in [('GET', '/health'), ('GET', f'/customer/purchases/{vault}/card-orders'),
                         ('GET', f'/customer/purchases/{vault}/card/{op}'), ('GET', f'/customer/vaults/{vault}/journey'),
                         ('POST', '/stripe/vault-card/webhook'), ('POST', f'/customer/session/{vault}/connect')]:
        assert app.request(method, path).json() == {'route': 'retained'}


def test_permit_requires_local_capability_canonical_network_and_exact_coin():
    settings = NS(network='testnet11', deployment_generation_id=generation)
    active = replace(permit, allow_wallet=True)
    request = NS(scope={SCOPE: active})
    assert require_exchange_scope(settings, request, vault, deed, new=True, clock=lambda: 199) is active
    for environment, authority, owner, asset, at in [
        (settings, NS(scope={'headers': [(SCOPE.encode(), b'true')]}), vault, deed, 150),
        (NS(network='mainnet', deployment_generation_id=generation), request, vault, deed, 150),
        (NS(network='testnet11', deployment_generation_id=digest('99')), request, vault, deed, 150),
        (settings, request, digest('66'), deed, 150), (settings, request, vault, digest('77'), 150),
        (settings, request, vault, deed, 200),
    ]:
        with pytest.raises(HTTPException):
            require_exchange_scope(environment, authority, owner, asset, new=True, clock=lambda: at)
    def candidate(coin_id):
        return NS(spend_roles=['held_deed'],coin_spends=[NS(coin=NS(name=lambda: bytes.fromhex(coin_id[2:])))])
    active.check_candidate(candidate(coin))
    with pytest.raises(ValueError):
        active.check_candidate(candidate(digest('99')))
