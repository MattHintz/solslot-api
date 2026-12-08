"""Exercise the Mainnet browser boundary with an unsigned, inert review handler."""
import httpx
import pytest
from fastapi import FastAPI
from solslot_api.mainnet_registration_csrf import HTTP_ONLY, ORIGIN, READABLE, TTL, MainnetRegistrationCsrf


@pytest.fixture
def fixture():
    app = FastAPI()
    state = {'now': 1800000000, 'accepted': 0}

    @app.get('/customer/registration/profile')
    def profile():
        return {'network': 'mainnet'}

    @app.post('/customer/registration/reviews')
    def review():
        state['accepted'] += 1
        return {'stage': 'unsigned'}

    app.add_middleware(MainnetRegistrationCsrf, secret='synthetic-test-only-credential-for-unit-test',
                       clock=lambda: state['now'])
    return app, state


@pytest.mark.asyncio
async def test_first_visit_return_and_refresh(fixture):
    app, state = fixture
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ORIGIN) as client:
        assert (await client.get('/missing')).headers.get('set-cookie') is None
        profile = await client.get('/customer/registration/profile', headers={'Sec-Fetch-Site': 'same-origin'})
        assert profile.status_code == 200 and profile.headers['x-solslot-http-boundary'] == 'xsrf-v1'
        assert profile.headers['cache-control'] == 'private, no-store'
        cookies = profile.headers.get_list('set-cookie')
        assert len(cookies) == 2 and all('Secure;' in c and 'Path=/;' in c and 'SameSite=Strict;' in c
                                         and 'Domain=' not in c for c in cookies)
        assert all(('HttpOnly' in c) == c.startswith(HTTP_ONLY+'=') for c in cookies)
        assert not (await client.get('/customer/registration/profile')).headers.get('set-cookie')
        old = client.cookies[READABLE]
        assert (await client.post('/customer/registration/reviews', headers={
            'Origin': ORIGIN, 'X-XSRF-TOKEN': old})).json() == {'stage':'unsigned'}
        state['now'] += TTL
        expired = await client.post('/customer/registration/reviews', headers={'Origin': ORIGIN, 'X-XSRF-TOKEN': old})
        assert expired.status_code == 403 and expired.headers['x-solslot-http-boundary'] == 'xsrf-v1'
        await client.get('/customer/registration/profile')
        assert client.cookies[READABLE] != old
        assert (await client.post('/customer/registration/reviews', headers={
            'Origin': ORIGIN, 'X-XSRF-TOKEN': client.cookies[READABLE]})).status_code == 200
        assert state['accepted'] == 2


@pytest.mark.asyncio
async def test_unsigned_review_requires_the_same_origin_and_browser(fixture):
    app, state = fixture
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ORIGIN) as a, \
            httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ORIGIN) as b:
        for client in [a,b]:
            await client.get('/customer/registration/profile')
        echo = {'Origin':ORIGIN,'X-XSRF-TOKEN':a.cookies[READABLE]}
        for headers in ({}, {'Origin':ORIGIN}, {'X-XSRF-TOKEN':a.cookies[READABLE]},
                        {**echo, 'Origin':'https://unrelated.example'}, {**echo,'Sec-Fetch-Site':'cross-site'},
                        {**echo,'Host':'unrelated.example'}):
            assert (await a.post('/customer/registration/reviews', headers=headers)).status_code == 403
        assert (await b.post('/customer/registration/reviews', headers=echo)).status_code == 403
        assert state['accepted'] == 0


@pytest.mark.asyncio
async def test_only_trusted_successful_profile_can_issue_cookies(fixture):
    app, _ = fixture
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ORIGIN) as c:
        for headers in ({'Host':'unrelated.example'}, {'Sec-Fetch-Site':'cross-site'}, {'Origin':'https://unrelated.example'}):
            assert not (await c.get('/customer/registration/profile', headers=headers)).headers.get_list('set-cookie')
