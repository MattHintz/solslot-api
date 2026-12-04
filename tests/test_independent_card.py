from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from copy import copy
from hashlib import sha256
from pathlib import Path
import asyncio
import hmac
import json
import os
import secrets
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import httpx
import pytest
from chia_rs import Coin
from chia_rs.sized_bytes import bytes32
from fastapi import FastAPI
from solslot_api import credential_auth as auth, generation_customer_routes as customers, vault_card_events as events
from solslot_api.config import get_settings
from solslot_api.generation_customer_runtime import GenerationCustomerRuntime
from solslot_api.vault_card_store import VaultCardStore
from solslot_api.validator_ledger import ValidatorLedger, ValidatorLedgerConflict
from solslot_api.faucet import Faucet
from solslot_api.stripe_delivery_worker import StripeDeliveryError, StripeDeliveryWorker
from solslot_api.vault_card_runtime import EASTMORELAND_FEE_PUZZLE
from tests.test_vault_card_separate_window import separate_case

from solslot_api.vault_card_field.isolated_checkout import CardRoute, check_isolation, create_facade
from solslot_api.vault_card_field.isolated_funding import IsolatedPrimary


def h(value):
    return bytes32(sha256(value.encode()).digest())


async def fixture(path, monkeypatch):
    x = separate_case(path, monkeypatch)
    p = (await x.n.reconstruct(x.r.customers, x.r.snapshot)).order
    original_settings = copy(x.s)
    x.s.vault_session_jwt_secret = secrets.token_urlsafe(48)
    assert original_settings.vault_session_jwt_secret != x.s.vault_session_jwt_secret
    original = FastAPI()
    original.include_router(customers.session_router)
    original.dependency_overrides[get_settings] = lambda: original_settings
    observed = {**x.r.snapshot, "checkedAt":int(time.time()), "schema":"solslot.current-customer-session.v1"}
    reader = Mock(spec=GenerationCustomerRuntime)
    reader.store = SimpleNamespace(generation_id=p.generation_id)
    reader.current_vault_snapshot.side_effect = lambda _:dict(observed)
    original.state.generation_customers = reader
    x.app.include_router(events.router)
    route = CardRoute(x.n.release_id,p.purchase_id,p.batch_hash,p.vault_launcher_id,p.vault_coin_id,p.collection_id,
                      p.generation_id,p.owner_key,x.s.vault_card_return_origin,x.n.scope.paymentExpiresAt-1950)
    admission = [True]
    original_transport = httpx.ASGITransport(app=original)
    card_transport = httpx.ASGITransport(app=x.app)
    server = create_facade(route,x.s,original_session_transport=original_transport,
                           card_transport=card_transport,opening=lambda:admission[0])
    client = httpx.AsyncClient(base_url=route.origin,transport=httpx.ASGITransport(app=server))
    url = f"/customer/field-card/{route.release}/{route.vault}/card/{route.collection}"
    return SimpleNamespace(**locals())


@pytest.mark.asyncio
async def test_owner_entry_one_prepare_and_session_repeated_and_closed(tmp_path, monkeypatch):
    f = await fixture(tmp_path, monkeypatch)
    url, route = f.url, f.route
    click = {"purchaseId":route.purchase, "batchHash":route.batch, "intent":"prepare"}
    async with f.client as c:
        assert (await c.get(url,headers={"x-user":"owner"})).status_code == 401
        c.cookies.set(auth.VAULT_SESSION_COOKIE,f.x.r.recovery)
        assert (await c.get(url)).status_code == 403
        c.cookies.set(auth.VAULT_SESSION_COOKIE,f.x.r.token)
        assert (await c.get(url)).json()["purchaseId"] == route.purchase
        assert (await c.get(url,params={"purchase":"0x"+"12"*32})).status_code == 404
        assert (await c.get(url.replace(route.vault,"0x"+"13"*32))).status_code == 404
        assert (await c.post(url+"/checkout",json=click)).status_code == 403
        c.headers["origin"] = route.origin
        assert (await c.post(url+"/checkout",json={**click,"batchHash":"0x"+"11"*32})).status_code == 409
        assert f.x.store.get(route.purchase) is None
        original = f.observed["vault"]
        f.observed["vault"] = {**original,"currentCoinId":"0x"+"22"*32}
        assert (await c.post(url+"/checkout",json=click)).status_code == 409
        f.observed["vault"] = original
        good = await c.post(url+"/checkout",json=click)
        assert good.json()["reservationRequested"] and good.headers.get("set-cookie") is None
        await f.x.service.advance(f.x.app,f.x.r.customers,f.x.r.snapshot,f.x.store.get(route.purchase))
        proof = await f.x.n.reconstruct(f.x.r.customers,f.x.r.snapshot)
        f.x.confirm_chain(proof)
        await f.x.service.advance(f.x.app,f.x.r.customers,f.x.r.snapshot,f.x.store.get(route.purchase))
        a,b = await asyncio.gather(*(c.post(url+"/checkout",json={**click,"intent":"checkout"}) for _ in range(2)))
        assert a.status_code == b.status_code == 200, (a.text,b.text)
        assert a.json()["checkoutUrl"] == b.json()["checkoutUrl"]
        f.admission[0] = False
        # Losing operational readiness also closes an already open, unpaid provider action.
        assert (await c.post(url+"/checkout",json=click)).status_code == 503
        assert (await c.post(url+"/checkout",json={**click,"intent":"checkout"})).status_code == 503
        assert (await c.get(url,params={"purchase":route.purchase})).status_code == 503
        assert sum(req.method=="POST" for req in f.x.seen) == 1
    async with httpx.AsyncClient(transport=f.card_transport,base_url=route.origin) as inner:
        inner.cookies.set(auth.VAULT_SESSION_COOKIE,f.x.r.token)
        assert (await inner.get(f.x.url)).status_code == 401


@pytest.mark.asyncio
async def test_closed_status_and_click_return_unavailable_without_creating_an_order(tmp_path, monkeypatch):
    f = await fixture(tmp_path, monkeypatch)
    f.admission[0] = False
    async with f.client as c:
        url, route = f.url, f.route
        assert (await c.get(url)).status_code == 401
        c.cookies.set(auth.VAULT_SESSION_COOKIE, f.x.r.token)
        c.headers["origin"] = route.origin
        for ref in ({}, {"purchase": route.purchase}):
            res = await c.get(url, params=ref)
            assert res.status_code == 503 and res.headers["cache-control"] == "private, no-store"
            assert "purchaseId" not in res.json() and "checkoutUrl" not in res.json()
        for intent in ("prepare", "checkout"):
            res = await c.post(url+"/checkout", json={"purchaseId": route.purchase, "batchHash": route.batch, "intent": intent})
            assert res.status_code == 503 and "checkoutUrl" not in res.json()
        assert f.x.store.get(route.purchase) is None and not f.x.seen
        f.admission[0] = True
        assert (await c.get(url, params={"purchase": route.purchase})).json()["purchaseId"] == route.purchase
        assert f.x.store.get(route.purchase) is None and not f.x.seen


@pytest.mark.asyncio
@pytest.mark.parametrize("state,paid,expected", [
    ("PROCESSING", True, 200), ("DELIVERED", True, 200), ("REFUNDED", True, 200),
    ("EXPIRED", False, 200), ("REVIEW_REQUIRED", False, 200), ("AWAITING_RESERVATION", False, 200),
    ("READY", False, 503), ("CHECKOUT_OPEN", False, 503),
])
async def test_closed_owner_can_read_original_nonactionable_receipt_only(tmp_path, monkeypatch, state, paid, expected):
    f = await fixture(tmp_path, monkeypatch)
    r = f.route
    async with f.client as c:
        c.cookies.set(auth.VAULT_SESSION_COOKIE, f.x.r.token)
        row = (await c.get(f.url)).json()
    row.update(state=state, paymentReceived=paid, reservationRequested=True)
    seen = []
    def saved(req):
        seen.append((req.method, dict(req.url.params)))
        return httpx.Response(200, json=row)
    app = create_facade(r, f.x.s, original_session_transport=f.original_transport,
                        card_transport=httpx.MockTransport(saved), opening=lambda:False)
    async with httpx.AsyncClient(base_url=r.origin, transport=httpx.ASGITransport(app=app)) as c:
        assert (await c.get(f.url)).status_code == 401 and not seen
        c.cookies.set(auth.VAULT_SESSION_COOKIE, f.x.r.token)
        reply = await c.get(f.url)
        assert reply.status_code == expected and seen == [("GET", {"purchase": r.purchase})]
        if expected == 200:
            assert reply.json() == row and reply.headers["cache-control"] == "private, no-store"
            row["batchHash"] = "0x" + "31"*32
            assert (await c.get(f.url)).status_code == 503


@pytest.mark.asyncio
async def test_quote_is_withheld_if_selection_closes_during_the_read(tmp_path, monkeypatch):
    f = await fixture(tmp_path, monkeypatch)
    state = iter([True, False])
    app = create_facade(f.route, f.x.s, original_session_transport=f.original_transport,
                        card_transport=f.card_transport, opening=lambda:next(state))
    async with httpx.AsyncClient(base_url=f.route.origin,transport=httpx.ASGITransport(app=app)) as c:
        c.cookies.set(auth.VAULT_SESSION_COOKIE,f.x.r.token)
        reply = await c.get(f.url,params={"purchase":f.route.purchase})
        assert reply.status_code == 503 and f.x.store.get(f.route.purchase) is None


@pytest.mark.asyncio
async def test_click_withdrawn_before_private_worker_is_not_dispatched(tmp_path, monkeypatch):
    f = await fixture(tmp_path, monkeypatch)
    state = iter([True, False])
    app = create_facade(f.route, f.x.s, original_session_transport=f.original_transport,
                        card_transport=f.card_transport, opening=lambda:next(state))
    async with httpx.AsyncClient(base_url=f.route.origin,transport=httpx.ASGITransport(app=app)) as c:
        c.cookies.set(auth.VAULT_SESSION_COOKIE,f.x.r.token)
        reply = await c.post(f.url+"/checkout", headers={"origin":f.route.origin}, json={
            "purchaseId":f.route.purchase,"batchHash":f.route.batch,"intent":"prepare"})
        assert reply.status_code == 503 and f.x.store.get(f.route.purchase) is None and not f.x.seen


@pytest.mark.asyncio
async def test_two_independent_event_collectors_passthrough_retry_and_rollback(tmp_path, monkeypatch):
    f = await fixture(tmp_path, monkeypatch)
    f.x.store.save(f.p)
    bank_path = tmp_path / "bank-history.sqlite"
    bank_settings = copy(f.original_settings)
    bank_settings.payment_purchase_db_path = str(bank_path)
    bank_key = tmp_path / "fixture-bank-hook"
    bank_key.write_bytes(b"whsec_"+secrets.token_hex(32).encode())
    bank_key.chmod(0o600)
    bank_settings.vault_card_webhook_key_file = str(bank_key)
    # Two separately accepted actual native order records, the same fixture owner and collection.
    bank_dir = tmp_path / "second-order"
    bank_dir.mkdir()
    from tests.test_vault_card_checkout import setup
    bank_source = setup(bank_dir,monkeypatch)
    bank_order = (await bank_source.n.reconstruct(bank_source.r.customers, bank_source.r.snapshot)).order
    assert bank_order.purchase_id != f.route.purchase
    VaultCardStore(bank_path).save(bank_order)
    bank_inbox = events.CardInbox(bank_path)
    card_inbox = events.CardInbox(f.x.store.path)
    bank_app = FastAPI()
    bank_app.include_router(events.router)
    bank_app.dependency_overrides[get_settings] = lambda:bank_settings
    def event(order, eid, secret):
        nonce = int(time.time())
        payload = json.dumps(dict(object="event",id=eid,type=events.PAID,livemode=False,
                            data={"object":{"id":"pi_"+eid[4:],"metadata":{"rail":"solslot_vault_card",
                                                                  "purchase_id":order.purchase_id}}})).encode()
        sig = hmac.digest(secret,str(nonce).encode()+b"."+payload,"sha256").hex()
        return {"content":payload,"headers":{"stripe-signature":f"t={nonce},v1={sig}"}}
    args_card = event(f.p,"evt_FieldCard",Path(f.x.s.vault_card_webhook_key_file).read_bytes())
    args_bank = event(bank_order,"evt_Bank",bank_key.read_bytes())
    path_card = "/stripe/field-card/"+f.route.release+"/webhook"
    path_bank = "/stripe/vault-card/webhook"
    async with f.client as cc, httpx.AsyncClient(base_url=f.route.origin,transport=httpx.ASGITransport(app=bank_app)) as bc:
        f.admission[0] = False
        assert (await cc.post(path_card,**args_bank)).status_code == 401
        assert (await bc.post(path_bank,**args_card)).status_code == 401
        all_receipts = await asyncio.gather(*(cc.post(path_card,**args_card) for _ in range(2)),
                                            *(bc.post(path_bank,**args_bank) for _ in range(2)))
        assert all(res.status_code == 200 for res in all_receipts)
        assert (await cc.post(path_bank,**args_card)).status_code == 404
    with ThreadPoolExecutor(2) as pool:
        rows = list(pool.map(lambda inbox:inbox.claim(int(time.time())), (bank_inbox,card_inbox)))
    assert [r["purchase_id"] for r in rows] == [bank_order.purchase_id,f.route.purchase]
    # Kill/restart the card consumer while the bank finishes. Claim retries after lease expiry.
    bank_inbox.finish(rows[0],"DONE")
    restarted = events.CardInbox(f.x.store.path)
    assert restarted.claim(int(time.time())) is None
    replay = restarted.claim(int(time.time())+181)
    assert replay["purchase_id"] == f.route.purchase and replay["event_id"] == rows[1]["event_id"]
    restarted.finish(replay,"DONE")
    assert bank_inbox.claim(int(time.time())+182) is None
    assert restarted.claim(int(time.time())+182) is None


def test_disjoint_fee_roots_and_databases(tmp_path):
    from chia_rs.sized_ints import uint64
    names=("purchases","delivery","funding","signer0","signer1","sender")
    rows = []
    for prefix in ("card","bank"):
        paths = {name:tmp_path/(prefix+"-"+name) for name in names}
        for path in paths.values():
            path.touch()
        rows.append(paths)
    card,bank = rows
    for signer in ("signer0","signer1"):
        card[signer] = bank[signer]
    amount = 343089406
    coins = [Coin(h("new split parent"),h("company test fee puzzle"),uint64(amount+3+i)) for i in range(6)]
    bank_reserved = frozenset([h("original "+str(i)) for i in range(8)])
    def validate(roots=bank_reserved,inputs=coins):
        check_isolation(card,bank,inputs,roots,fee_puzzle=h("company test fee puzzle"),minimum_amount=amount)
    validate()
    for fail in (bank_reserved|{coins[0].name()},bank_reserved|{coins[0].parent_coin_info}):
        with pytest.raises(ValueError,match="overlaps"): validate(fail)
    with pytest.raises(ValueError,match="Six"): validate(inputs=coins[:5])
    with pytest.raises(ValueError,match="Six"): validate(inputs=coins[:5]+[coins[0]])
    with pytest.raises(ValueError,match="puzzle"): validate(inputs=coins[:5]+[Coin(h("x"),h("wrong"),uint64(amount+4))])
    card["signer1"] = tmp_path/"card-signer1"
    with pytest.raises(ValueError,match="original one-time"): validate()
    card["signer1"] = bank["signer1"]
    card["purchases"].unlink()
    os.link(bank["purchases"],card["purchases"])
    with pytest.raises(ValueError,match="hard links"): validate()


def record_claim(params):
    path,purchase,coin,kind = params
    # Run in a separate OS process, using precisely the production SQLite binding.
    ledger = ValidatorLedger(path)
    try:
        if kind == "reserve":
            return ledger.record_inventory_reservation_or_recover(claim_hash=purchase,canonical_claim=purchase,
                        purchase_id=purchase,available_coin_id=coin,deed_launcher_id=coin,signature="fixture-"+purchase)
        return ledger.record_stripe_settlement_batch_or_recover(claim_hash=purchase,canonical_claim=purchase,
                    purchase_id=purchase,payment_intent_id="pi_"+purchase,receipt_coin_id="receipt-"+purchase,
                    delivery_coin_ids=[coin,"second-"+purchase],signature="fixture-"+purchase)
    except ValidatorLedgerConflict:
        return "CONFLICT"
    finally:
        ledger.close()


@pytest.mark.parametrize("kind", ["reserve", "settle"])
def test_original_signer_persists_cross_process_global_locks(tmp_path,kind):
    path=tmp_path/"original-global-validator-ledger"
    ValidatorLedger(path).close()
    one=(path,"bank","bank-deed",kind)
    two=(path,"card","card-deed",kind)
    with ProcessPoolExecutor(2) as pool:
        assert list(pool.map(record_claim,(one,two))) == ["fixture-bank","fixture-card"]
        assert list(pool.map(record_claim,(one,two))) == ["fixture-bank","fixture-card"]
        assert record_claim((path,"replacement","bank-deed",kind)) == "CONFLICT"
        crossed=[(path,n,"overlapping-deed",kind) for n in ("bank2","card2")]
        competition=list(pool.map(record_claim,crossed))
    assert competition.count("CONFLICT") == 1
    assert sum(result in ("fixture-bank2","fixture-card2") for result in competition)==1
    # Losing a card process, rolling its own listener back and starting a replacement
    # preserves previously signed bank and card results at the enrolled validator.
    with ProcessPoolExecutor(1) as restarted:
        assert list(restarted.map(record_claim,(two,one))) == ["fixture-card","fixture-bank"]


@pytest.mark.asyncio
async def test_real_worker_fee_selection_on_separate_grant_and_pending_checks():
    from chia_rs.sized_ints import uint64
    puzzle=bytes32.from_hexstr(EASTMORELAND_FEE_PUZZLE)
    cap=343089406
    coins=[Coin(h("different company coin"),puzzle,uint64(cap+3+i)) for i in range(6)]
    bank_coin=Coin(h("bank parent"),puzzle,uint64(cap+3))
    roots=frozenset([bank_coin.name(),bank_coin.parent_coin_info])
    purchase="0x"+h("card order").hex()
    release="0x"+h("card scope").hex()
    grant=json.dumps(dict(network="testnet11",puzzle=EASTMORELAND_FEE_PUZZLE,purchase=purchase,release=release,
                          stageCap=cap,totalCap=5*cap+2,coins=[c.to_json_dict() for c in coins])).encode()
    pending={coins[0].name()}
    records=[dict(coin=c.to_json_dict(),spent=False,spent_block_index=0,confirmed_block_index=5)
             for c in [bank_coin,*coins]]
    def pending_read(cid):
        return [{"present":True}] if bytes32.from_hexstr(cid) in pending else []
    reader=SimpleNamespace(get_coin_records_by_puzzle_hash_primary=AsyncMock(return_value=records),
                           primary=SimpleNamespace(get_mempool_items_by_coin_name=AsyncMock(side_effect=pending_read)))
    def provider(raw,bank=roots,expected=sha256(grant).hexdigest()):
        return IsolatedPrimary(reader,raw,reviewed_digest=expected,purchase=purchase,release=release,
                               bank_roots=bank,fee_limit=cap,external_advice_limit=cap)
    with pytest.raises(ValueError,match="No approved"): provider(grant,expected=None)
    with pytest.raises(ValueError,match="No approved"): provider(grant+b" ")
    with pytest.raises(ValueError,match="overlaps"): provider(grant,bank=roots|{coins[0].name()})
    enrolled=provider(grant)
    locked={coins[1].name()}
    faucet=Mock(spec=Faucet)
    faucet.address_hex=EASTMORELAND_FEE_PUZZLE
    faucet.reserved_coin_ids.side_effect=lambda:locked
    faucet.select_coin.side_effect=lambda *args,**kwargs:Faucet.select_coin(faucet,*args,**kwargs)
    worker=SimpleNamespace(provider=enrolled,faucet=faucet,settings=SimpleNamespace(faucet_max_spend_mojos=10**10))
    assert await StripeDeliveryWorker._select_faucet_coin(worker,2)==coins[2]
    for coin in coins[2:]: locked.add(coin.name())
    with pytest.raises(StripeDeliveryError):await StripeDeliveryWorker._select_faucet_coin(worker,2)
    assert not await enrolled.get_coin_records_by_puzzle_hash("0x"+h("other puzzle").hex(),include_spent=False)


@pytest.mark.asyncio
async def test_exact_sender_through_paid_worker_and_verified_delivery(tmp_path, monkeypatch):
    from dataclasses import replace
    from solslot_api.kos_exact_execution import ExactExecutionAction
    from tests import test_vault_stripe_protection as coverage
    from solslot_api.vault_card_field.scoped_sender import ScopedSender

    create_fixture = coverage.fixture
    authorized = []

    async def protected_fixture(*args, **kwargs):
        f = await create_fixture(*args, **kwargs)
        delegate = AsyncMock()
        delegate.dispatch.return_value = {'accepted': True}
        scope = dict(receipt_store=f.worker.store, order_store=f.x.store, release=f.o.release_id,
                     purchase=f.o.purchase_id, batch=f.o.batch_hash, max_fee=100,
                     allow_until=f.o.expires_at, clock=lambda: f.clock[0])
        sender = ScopedSender(delegate, **scope)

        async def check_handoff(request, prepared):
            previous = delegate.dispatch.await_count
            for bad in (replace(request, purchase_id=h('other-order')),
                        replace(request, artifact_hash=h('other-batch')),
                        replace(request, claim_hash=h('other-receipt')),
                        replace(request, expected_outputs=()),
                        replace(request, action=ExactExecutionAction.EXTEND_SETTLEMENT)):
                with pytest.raises(ValueError):
                    await sender.dispatch(bad, prepared)
            for bad_bundle in (replace(prepared, fee_mojos=101),
                               replace(prepared, fee_coin_id='0x' + 'ab' * 32)):
                with pytest.raises(ValueError):
                    await sender.dispatch(request, bad_bundle)
            for bad_scope in (dict(release='0x' + 'ac' * 32), dict(clock=lambda: f.o.expires_at)):
                with pytest.raises(ValueError):
                    await ScopedSender(delegate, **{**scope, **bad_scope}).dispatch(request, prepared)
            assert delegate.dispatch.await_count == previous
            result = await sender.dispatch(request, prepared)
            authorized.append((request.action, len(request.expected_outputs)))
            return result

        f.worker.exact_executor.dispatch.side_effect = check_handoff
        return f

    monkeypatch.setattr(coverage, 'fixture', protected_fixture)
    await coverage.test_scoped_worker_paid_delivery_and_terminal_refund_exclusion(tmp_path, monkeypatch)
    assert authorized == [(ExactExecutionAction.RECEIPT, 1), (ExactExecutionAction.DELIVER, 4)]
