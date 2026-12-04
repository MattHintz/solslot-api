from concurrent.futures import ThreadPoolExecutor
import sqlite3
from solslot_api.vault_card_field.intake_window import IntakeWindow


def test_one_authenticated_buyer_window_can_neither_roll_nor_reopen(tmp_path):
    db = str(tmp_path / 'window.db')
    def window():
        return IntakeWindow(db, 'original', earliest=100, latest_start=3600, final_admission=4500)
    gate = window()
    assert not gate.admit('prepare', 99, preflight_ready=True)
    assert not gate.admit('prepare', 120, preflight_ready=False)
    assert not gate.admit('checkout', 120, preflight_ready=True)
    with ThreadPoolExecutor(3) as pool:
        assert all(pool.map(lambda _: gate.admit('prepare', 200, preflight_ready=True), range(3)))
    assert window().admit('checkout', 1099, preflight_ready=True)
    assert not window().admit('checkout', 1100, preflight_ready=True)
    assert not window().admit('prepare', 3000, preflight_ready=True)
    assert sqlite3.connect(db).execute('SELECT COUNT(*), min(started) FROM buyer_window').fetchone() == (1, 200)
    other = IntakeWindow(str(tmp_path / 'latest.db'), 'separate', 100, 3600, 4500)
    assert not other.admit('prepare', 3601, preflight_ready=True)
    assert other.admit('prepare', 3600, preflight_ready=True)
    assert other.admit('checkout', 4499, preflight_ready=True)
    assert not other.admit('checkout', 4500, preflight_ready=True)


async def _check_scoped_entry(tmp_path, monkeypatch):
    import time
    import httpx
    from tests.test_independent_card import fixture
    from solslot_api.vault_card_field.isolated_checkout import create_facade
    from solslot_api import credential_auth

    f = await fixture(tmp_path, monkeypatch)
    now = int(time.time())
    clock = [now]
    store = tmp_path/'trigger.sqlite'
    def create():
        intake = IntakeWindow(str(store), f.route.purchase, now-60, now+60, now+960)
        return create_facade(f.route,f.x.s,original_session_transport=f.original_transport,
                             card_transport=f.card_transport,opening=lambda:f.admission[0],clock=lambda:clock[0],intake=intake)
    def clicks():
        return sqlite3.connect(store).execute('SELECT started FROM buyer_window').fetchall()
    request = {'purchaseId':f.route.purchase,'batchHash':f.route.batch,'intent':'prepare'}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=create()),base_url=f.route.origin) as c:
        c.headers['origin']=f.route.origin
        assert (await c.post(f.url+'/checkout',json=request)).status_code==401
        assert not clicks()
        c.cookies.set(credential_auth.VAULT_SESSION_COOKIE,f.x.r.token)
        f.admission[0]=False
        assert (await c.get(f.url,params={"purchase":f.route.purchase})).status_code==503
        assert (await c.post(f.url+'/checkout',json=request)).status_code==503
        assert not clicks()
        f.admission[0]=True
        assert (await c.get(f.url)).status_code==200
        assert not clicks()
        assert (await c.post(f.url+'/checkout',json=request)).status_code==200
        assert clicks()==[(now,)]
        # Reopen the facade with the same original database and real JWT clock.
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=create()),base_url=f.route.origin) as fresh:
            fresh.cookies.set(credential_auth.VAULT_SESSION_COOKIE,f.x.r.token)
            fresh.headers['origin']=f.route.origin
            assert (await fresh.post(f.url+'/checkout',json=request)).status_code==200
            assert clicks()==[(now,)]


def test_owner_triggered_field_card_entry(tmp_path, monkeypatch):
    import asyncio
    asyncio.run(_check_scoped_entry(tmp_path, monkeypatch))
