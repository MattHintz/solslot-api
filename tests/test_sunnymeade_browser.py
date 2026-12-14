"""Test the customer-facing HTTP contract, independent of admin authorization."""
import pytest
from httpx import AsyncClient, ASGITransport
from solslot_api.mainnet_sols_browser import SolsBrowser, ORIGIN, SESSION, TOKEN, TTL
from solslot_api.mainnet_confirmed_admin import ConfirmedRoutes
from tests.test_sunnymeade_sols import setup, buyer, h, b, GENERATION, CATS, PATH, external_inputs


@pytest.mark.asyncio
async def test_bootstrap_and_whole_order_lifecycle(tmp_path,monkeypatch):
    app,now,book=await setup(tmp_path,monkeypatch)
    app.state.settings=app.state.generation_sols_observer.settings
    clock=[now]
    app.add_middleware(SolsBrowser,clock=lambda:clock[0])
    app.add_middleware(ConfirmedRoutes)
    signed=buyer(CATS[0],now)
    coin,=external_inputs(signed)
    async def lookup(identity):
        assert identity==h(coin.name())
        return {'coin':coin.to_json_dict(),'confirmed_block_index':11,'spent_block_index':0,'spent':False}
    app.state.coinset.get_coin_record_by_name_primary=lookup
    data=dict(generationId=GENERATION,offer=signed.to_bech32())
    order=dict(**data,paymentAsset=h(CATS[0]),destination=h(b(6)),receiptKey=h(b(11)))
    async with AsyncClient(transport=ASGITransport(app=app),base_url=ORIGIN) as client:
        status=await client.get(PATH+'/status')
        assert status.json()['enabled'] and 'no-store' in status.headers['cache-control']
        assert 'HttpOnly' in next(s for s in status.headers.get_list('set-cookie') if SESSION in s)
        assert 'HttpOnly' not in next(s for s in status.headers.get_list('set-cookie') if TOKEN in s)
        assert not (await client.get(PATH+'/status')).headers.get_list('set-cookie')
        headers={'origin':ORIGIN,'sec-fetch-site':'same-origin','x-xsrf-token':client.cookies[TOKEN]}
        for bad in ({'origin':ORIGIN},{**headers,'origin':'https://other.invalid'},
                    {**headers,'sec-fetch-site':'cross-site'},{**headers,'x-xsrf-token':'wrong'}):
            assert (await client.post(PATH+'/orders',json=order,headers=bad)).status_code==403
        assert not book.waiting()
        assert (await client.get(PATH+'/status?data=unavailable')).status_code==403
        assert (await client.post(PATH+'/review',json=data,headers=headers)).status_code==200
        clock[0]+=TTL
        stale=await client.post(PATH+'/orders',json=order,headers=headers)
        assert stale.status_code==403 and stale.headers['x-solslot-http-boundary']=='xsrf-v1'
        assert not book.waiting()
        assert (await client.get(PATH+'/status')).status_code==200
        assert client.cookies[TOKEN]!=headers['x-xsrf-token']
        headers['x-xsrf-token']=client.cookies[TOKEN]
        result=await client.post(PATH+'/orders',json=order,headers=headers)
        assert result.status_code==200 and len(book.waiting())==1
        url=PATH+'/orders/'+result.json()['orderId']
        assert (await client.get(url,headers={'X-Solslot-Order-Receipt':h(b(11))})).json()==result.json()
        receipt=dict(generationId=GENERATION,receiptKey=h(b(11)))
        removed=await client.post(url+'/remove',json=receipt,headers=headers)
        assert removed.json()['stage']=='REMOVED_FROM_MATCHING'


def entrypoint(monkeypatch, tmp_path, *, confirmed=True, batches=True, limit=60):
    """Load the shipping stack without starting the lifespan or external services."""
    import importlib.util
    from pathlib import Path
    from solslot_api import config, generation_sols_batch_routes
    profile = config.Settings.model_construct(
        network='mainnet' if confirmed else 'testnet11', runtime_environment='production',
        mainnet_confirmed_admin_only=confirmed, generation_sols_batch_enabled=batches,
        security_headers_enabled=True, hsts_enabled=True, api_docs_enabled=False,
        challenge_store_path=str(tmp_path/'challenges.db'), challenge_per_ip_per_minute=limit,
        cors_origins='', deployment_generation_id=GENERATION, generation_chain_anchor_hash=h(b(12)),
    )
    with monkeypatch.context() as scoped:
        scoped.setattr(config, 'get_settings', lambda: profile)
        spec = importlib.util.spec_from_file_location(
            'solslot_api._browser_entrypoint', Path(config.__file__).with_name('app.py'))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    module.app.state.settings = profile
    module.app.dependency_overrides[generation_sols_batch_routes.get_settings] = lambda: profile
    return module.app


@pytest.mark.asyncio
async def test_production_stack_origin_and_restart(monkeypatch, tmp_path):
    from solslot_api.mainnet_sols_browser import REJECTION
    app = entrypoint(monkeypatch, tmp_path)
    assert [m.cls.__name__ for m in app.user_middleware] == [
        'JourneyRequestLogging', 'ServerHardeningMiddleware', 'CORSMiddleware', 'ConfirmedRoutes',
        'SolsBrowser', 'GenerationAdmissionMiddleware']
    async with AsyncClient(transport=ASGITransport(app=app), base_url=ORIGIN) as client:
        status = await client.get(PATH+'/status', headers={'sec-fetch-site':'same-origin'})
        assert status.status_code == 200 and status.json()['enabled'] is False
        assert status.headers['cache-control'] == 'no-store'
        assert 'includeSubDomains' in status.headers['strict-transport-security']
        assert status.headers['x-content-type-options'] == 'nosniff'
        assert {c.name for c in client.cookies.jar} == {SESSION, TOKEN}
        assert all(c.secure and c.path == '/' and not c.domain_specified for c in client.cookies.jar)
        for line in status.headers.get_list('set-cookie'):
            assert 'SameSite=Strict' in line and f'Max-Age={TTL}' in line
        headers = {'origin':ORIGIN, 'sec-fetch-site':'same-origin', 'sec-fetch-mode':'same-origin',
                   'x-xsrf-token':client.cookies[TOKEN], 'x-solslot-flow':'00000000-0000-4000-a000-000000000000'}
        # A clean restart generates a new worker key. A read can renew the binding even
        # while new orders are paused. No receipt or action is inferred from that read.
        app.middleware_stack = None
        stale = await client.post(PATH+'/review', json={}, headers=headers)
        assert stale.status_code == 403 and stale.headers['x-solslot-http-boundary'] == 'xsrf-v1'
        assert stale.json() == {'detail':REJECTION} and stale.headers['cache-control'] == 'no-store'
        assert not stale.headers.get_list('set-cookie')
        renewed = await client.get(PATH+'/status')
        assert len(renewed.headers.get_list('set-cookie')) == 2
        assert client.cookies[TOKEN] != headers['x-xsrf-token']
        headers['x-xsrf-token'] = client.cookies[TOKEN]
        invalid = await client.post(PATH+'/review', json={}, headers=headers)
        assert invalid.status_code == 422 and 'x-solslot-http-boundary' not in invalid.headers
        assert invalid.headers['cache-control'] == 'no-store'
        # Admin requests still require the independent generation authority.
        admin = await client.get('/admin/generation/sols-batches/orders', headers=headers)
        assert admin.status_code == 503 and admin.json()['detail']['code'] == 'GENERATION_AUTHORITY_UNAVAILABLE'
        assert not admin.headers.get_list('set-cookie') and 'x-solslot-http-boundary' not in admin.headers
        assert (await client.get('/admin/not-allowed')).status_code == 404
        assert (await client.get(PATH+'/status/')).status_code == 404


@pytest.mark.asyncio
async def test_no_cross_origin_preflight_or_ambiguous_request(monkeypatch, tmp_path):
    app = entrypoint(monkeypatch, tmp_path)
    async with AsyncClient(transport=ASGITransport(app=app), base_url=ORIGIN) as client:
        preflight = await client.options(PATH+'/orders', headers={
            'Origin':'https://other.invalid', 'Access-Control-Request-Method':'POST',
            'Access-Control-Request-Headers':'Content-Type,X-XSRF-TOKEN'})
        assert preflight.status_code == 400 and 'access-control-allow-origin' not in preflight.headers
        assert not preflight.headers.get_list('set-cookie')
        for bad in ({'origin':'null'}, {'origin':'https://other.invalid'},
                    {'sec-fetch-site':'same-site'}, {'host':'other.invalid'}):
            denied = await client.get(PATH+'/status', headers=bad)
            assert denied.status_code == 403 and not denied.headers.get_list('set-cookie')
            assert denied.headers['cache-control'] == 'no-store'
        await client.get(PATH+'/status')
        token = client.cookies[TOKEN]
        session = client.cookies[SESSION]
        expected = [('origin',ORIGIN), ('x-xsrf-token',token)]
        for bad in (expected[1:], expected+[('origin',ORIGIN)], expected+[('x-xsrf-token',token)],
                    expected+[('cookie', f'{SESSION}={session}; {TOKEN}={token}; {TOKEN}={token}')],
                    expected+[('cookie', f'{SESSION}={session}; {TOKEN}={token}; {SESSION}={session}')],
                    expected+[('sec-fetch-site','cross-site')]):
            denied = await client.post(PATH+'/orders', json={}, headers=bad)
            assert denied.status_code == 403 and not denied.headers.get_list('set-cookie')
        wrong_type = await client.post(PATH+'/review', content='{}', headers=expected+[('content-type','text/plain')])
        assert wrong_type.status_code == 415 and 'x-solslot-http-boundary' not in wrong_type.headers


@pytest.mark.parametrize('confirmed,batches', [(True,False), (False,True), (False,False)])
@pytest.mark.asyncio
async def test_no_browser_binding_in_other_profiles(monkeypatch, tmp_path, confirmed, batches):
    app = entrypoint(monkeypatch, tmp_path, confirmed=confirmed, batches=batches)
    assert all(m.cls is not SolsBrowser for m in app.user_middleware)
    async with AsyncClient(transport=ASGITransport(app=app), base_url=ORIGIN) as client:
        response = await client.get(PATH+'/status')
        assert response.status_code == (404 if confirmed else 200)
        assert not response.headers.get_list('set-cookie')
        assert 'x-solslot-http-boundary' not in response.headers


@pytest.mark.asyncio
async def test_shipping_stack_holds_no_order_authority_after_restart(tmp_path,monkeypatch):
    fixture,now,book = await setup(tmp_path,monkeypatch)
    app = entrypoint(monkeypatch, tmp_path)
    app.state = fixture.state
    app.state.settings = fixture.state.generation_sols_observer.settings
    app.state.settings.generation_chain_anchor_path = None
    app.dependency_overrides.update(fixture.dependency_overrides)
    offer = buyer(CATS[0],now)
    coin, = external_inputs(offer)

    async def lookup(identity):
        assert identity == h(coin.name())
        return {'coin':coin.to_json_dict(),'confirmed_block_index':11,'spent_block_index':0,'spent':False}

    app.state.coinset.get_coin_record_by_name_primary = lookup
    data = dict(generationId=GENERATION,offer=offer.to_bech32())
    key = h(b(11))
    payload = dict(**data,paymentAsset=h(CATS[0]),destination=h(b(6)),receiptKey=key)
    async with AsyncClient(transport=ASGITransport(app=app), base_url=ORIGIN) as client:
        assert (await client.get(PATH+'/status')).json()['enabled'] is True
        headers = {'origin':ORIGIN, 'sec-fetch-site':'same-origin', 'x-xsrf-token':client.cookies[TOKEN]}
        review = await client.post(PATH+'/review', json=data, headers=headers)
        assert review.status_code == 200
        ticket = await client.post(PATH+'/orders', json=payload, headers=headers)
        assert ticket.status_code == 200 and ticket.headers['cache-control'] == 'no-store'
        url = PATH+'/orders/'+ticket.json()['orderId']
        app.state.generation_index.verified = False
        app.middleware_stack = None
        assert (await client.get(url)).status_code == 422
        assert (await client.get(url, headers={'X-Solslot-Order-Receipt':h(b(9))})).status_code == 404
        receipt = await client.get(url, headers={'X-Solslot-Order-Receipt':key})
        assert receipt.json() == ticket.json() and not receipt.headers.get_list('set-cookie')
        assert receipt.headers['cache-control'] == 'no-store'
        stale = await client.post(PATH+'/orders', json=payload, headers=headers)
        assert stale.status_code == 403 and stale.headers['x-solslot-http-boundary'] == 'xsrf-v1'
        assert (await client.get(PATH+'/status')).json()['enabled'] is False
        headers['x-xsrf-token'] = client.cookies[TOKEN]
        retry = await client.post(PATH+'/orders', json=payload, headers=headers)
        assert retry.json() == ticket.json() and len(book.waiting()) == 1
        removal = await client.post(url+'/remove', headers=headers,
                                    json={'generationId':GENERATION,'receiptKey':key})
        assert removal.json()['stage'] == 'REMOVED_FROM_MATCHING'


@pytest.mark.asyncio
async def test_browser_rejection_keeps_production_request_limits(monkeypatch, tmp_path):
    app = entrypoint(monkeypatch, tmp_path, limit=1)
    async with AsyncClient(transport=ASGITransport(app=app), base_url=ORIGIN) as client:
        assert (await client.post(PATH+'/review', json={}, headers={'origin':ORIGIN})).status_code == 403
        assert (await client.get(PATH+'/status')).status_code == 200
        blocked = await client.post(PATH+'/orders', json={},
                                    headers={'origin':ORIGIN, 'x-xsrf-token':client.cookies[TOKEN]})
        assert blocked.status_code == 429 and blocked.headers['cache-control'] == 'no-store'
        assert 'x-solslot-http-boundary' not in blocked.headers
