"""A buyer order cannot rely solely on an external coverage flag or a stale catalog."""
from types import SimpleNamespace as NS

import pytest
from httpx import ASGITransport, AsyncClient

from solslot_api.sunnymeade_reserve_guard import require_first_sale_reserve
from solslot_api.sunnymeade_sols import require_first_dispatch
from solslot_puzzles.sols_economics_v3 import SolsEconomicState
from tests.test_sunnymeade_sols import setup
from tests.test_sunnymeade_sols import CATS, GENERATION, PATH, b, buyer, external_inputs, h


def prior():
    # Previous synthetic custody test immediately before a new deed.
    return SolsEconomicState(True, 0, 105600000, 0, 0, 900901, 300301)


def test_recycled_sols_without_old_cash_are_not_treasury_backing():
    for s in (SolsEconomicState(False, 0, 0, 0, 0, 1, 1),
              SolsEconomicState(True, 870000000, 0, 0, 1, 217501, 100001)):
        require_first_sale_reserve(NS(economics=NS(economics=s)))


@pytest.mark.parametrize('economy', [
    prior(), SolsEconomicState(True, 870000000, 0, 1000, 1, 217501, 1),
    SolsEconomicState(True, 870000000, 1000, 1000, 1, 217501, 1),
    SolsEconomicState(True, 870000000, False, 0, 1, 217501, 1), None,
    NS(treasury_assets_micro_usd=0, proven_liabilities_micro_usd=0),
])
def test_no_historical_cash_or_unreconciled_liability_in_first_sale_profile(economy):
    with pytest.raises(ValueError, match='SOLS_LAUNCH_NOT_READY'):
        require_first_sale_reserve(NS(economics=NS(economics=economy)))


@pytest.mark.asyncio
@pytest.mark.parametrize('asset', CATS)
async def test_change_after_remote_read_does_not_commit_or_orphan_an_order(tmp_path, monkeypatch, asset):
    app, now, book = await setup(tmp_path, monkeypatch)
    f = NS(app=app, now=now, state=app.state, settings=app.state.generation_sols_observer.settings, book=book)
    e = f.state.generation_index.evidence.economic_components['pool'].state.economics
    original = e.economics
    offer = buyer(asset, f.now)
    coin, = external_inputs(offer)
    payload = dict(generationId=GENERATION, offer=offer.to_bech32(), paymentAsset=h(asset),
                   destination=h(b(6)), receiptKey=h(b(9)))
    calls = []

    async def lookup(identity):
        calls.append(identity)
        assert identity == h(coin.name())
        if len(calls) == 1:
            e.economics = prior()
        return dict(coin=coin.to_json_dict(), confirmed_block_index=11, spent_block_index=0, spent=False)

    f.state.coinset.get_coin_record_by_name_primary = lookup
    async with AsyncClient(transport=ASGITransport(app=f.app), base_url='http://fixture') as client:
        assert (await client.get(PATH + '/status')).json()['enabled']
        denied = await client.post(PATH + '/orders', json=payload)
        assert denied.status_code == 503 and not f.book.waiting()
        assert not (await client.get(PATH + '/status')).json()['enabled']
        e.economics = original
        saved = await client.post(PATH + '/orders', json=payload)
        assert saved.status_code == 200
        ticket = saved.json()
        e.economics = prior()
        url = PATH + '/orders/' + ticket['orderId']
        assert (await client.get(url, headers={'X-Solslot-Order-Receipt': h(b(9))})).json() == ticket
        assert (await client.post(PATH + '/orders', json=payload)).json() == ticket
        assert len(calls) == 2 and len(f.book.waiting()) == 1
        review = dict(orderIds=[ticket['orderId']])
        with pytest.raises(ValueError, match='SOLS_LAUNCH_NOT_READY'):
            require_first_dispatch(f.state, f.settings, f.book, dict(stage='PREPARED', review=review), f.now)
        for stage in ('RECONCILING', 'CONFIRMED'):
            require_first_dispatch(f.state, f.settings, f.book, dict(stage=stage, review=review), f.now)


@pytest.mark.asyncio
@pytest.mark.parametrize('fault', ['other_tip', 'duplicate', 'missing', 'cash'])
async def test_published_catalog_cannot_survive_changed_pool(tmp_path, monkeypatch, fault):
    app, now, book = await setup(tmp_path, monkeypatch)
    f = NS(app=app, now=now, state=app.state, settings=app.state.generation_sols_observer.settings, book=book)
    index = f.state.generation_index
    rows = index.evidence.economic_components
    pool = rows['pool']
    async with AsyncClient(transport=ASGITransport(app=f.app), base_url='http://fixture') as client:
        assert (await client.get(PATH + '/status')).json()['enabled']
        if fault == 'cash':
            pool.state.economics.economics = prior()
            await f.state.generation_sols_observer.run_once()
            assert f.book.catalog()['errorCode'] == 'SOLS_LAUNCH_NOT_READY'
            assert f.state.generation_sols_observer.published_evidence is None
        elif fault == 'other_tip':
            pool.current = NS(coin=NS(name=lambda: b(92)))
        elif fault == 'duplicate':
            rows['second'] = pool
        else:
            del rows['pool']
        unavailable = (await client.get(PATH + '/status')).json()
        assert not unavailable['enabled'] and not unavailable['catalog']['inventory']
        assert not unavailable['catalog']['approvedPaymentAssets']
        assert 'deedReference' not in unavailable['catalog']
