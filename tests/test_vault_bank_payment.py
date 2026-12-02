"""Drive a verified Stripe bank event and the authenticated vault receipt through their normal entry points."""
from dataclasses import replace
import hmac
import json
from urllib.parse import parse_qs
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import httpx
import pytest
import pytest_asyncio

from solslot_api import credential_auth, vault_bank_payment as bank, vault_card_checkout as checkout
from solslot_api import vault_card_events as events, vault_card_provider as provider, vault_stripe_protection
from solslot_api.stripe_delivery_store import StripeDeliveryNotFound, get_stripe_delivery_store
from .test_vault_card_checkout import setup


@pytest_asyncio.fixture(params=[None, "us_bank_account"], ids=["dedicated", "account-default"])
async def sale(tmp_path, monkeypatch, request):
    x = setup(tmp_path,monkeypatch)
    now = int(x.service.clock())
    x.n.scope = x.n.scope.model_copy(update={"expiresAt":now+13*86400})
    original = await x.n.reconstruct(x.r.customers,x.r.snapshot)
    x.n.retain(x.purchases,original,now)
    order = replace(original.order, bank_payment_configuration="pmc_FixtureBank", bank_checkout_method=request.param)
    x.store.save(order)
    body = provider.session_params(order, x.s.vault_card_return_origin, now)
    x.store.begin_dispatch(order, body, now=now)
    order = x.store.bind_session(order.purchase_id,"cs_test_BankOrder")
    pid = "pi_BankOrder"
    common = dict(livemode=False,currency=order.currency,metadata=provider.metadata(order))
    session = dict(common, id=order.session_id, object="checkout.session", mode="payment", status="complete",
        payment_status="unpaid",client_reference_id=order.purchase_id,payment_intent=pid,amount_total=order.amount_minor,
        expires_at=order.session_expires_at,payment_method_types=["us_bank_account"],
        payment_method_configuration_details=None if request.param else {"id":order.bank_payment_configuration})
    charge = dict(id="ch_BankOrder",object="charge",currency="usd",livemode=False,amount=order.amount_minor,
        amount_captured=0,paid=False,captured=False,status="pending",payment_intent=pid,disputed=False,
        refunded=False,amount_refunded=0,payment_method_details={"type":"us_bank_account","us_bank_account":{}})
    intent = dict(common,id=pid,object="payment_intent",created=now-5,status="processing",amount=order.amount_minor,
        amount_received=0,latest_charge=charge)
    stripe = SimpleNamespace(account=AsyncMock(return_value={"id":order.account_id}),
        retrieve_session=AsyncMock(return_value=session),retrieve_payment_intent=AsyncMock(return_value=intent),
        retrieve_event=AsyncMock(),retrieve_dispute=AsyncMock(),refund_payment=AsyncMock(),create_session=AsyncMock(),
        _api=AsyncMock(return_value={"object":"list","data":[],"has_more":False}))
    monkeypatch.setattr(x.service,"provider",stripe)
    release = AsyncMock(return_value=False)
    monkeypatch.setattr(vault_stripe_protection,"prepare_bank_return",release,raising=False)
    monkeypatch.setattr(vault_stripe_protection,"bind_card_payment",Mock())
    monkeypatch.setattr(events,"configured_validator_pubkeys",lambda _:x.r.items[0].terms.validator_pubkeys)
    x.app.include_router(events.router)
    inbox = events.CardInbox(x.s.payment_purchase_db_path)
    return SimpleNamespace(**locals())


@pytest.mark.asyncio
async def test_hosted_session_keeps_bank_exclusive_when_account_also_accepts_cards(sale):
    t = sale
    order = t.order
    config = dict(id=order.bank_payment_configuration, object="payment_method_configuration", livemode=False,
                  is_default=True, active=True, us_bank_account={"available": True}, card={"available": True},
                  link={"available": True})
    sent = []

    def stripe_http(req):
        if req.url.path == "/v1/account":
            return httpx.Response(200, json={"object": "account", "id": order.account_id, "charges_enabled": True})
        if req.url.path == "/v1/payment_method_configurations/" + order.bank_payment_configuration:
            return httpx.Response(200, json=config)
        assert req.url.path == "/v1/checkout/sessions" and req.method == "POST"
        sent.append(parse_qs(req.content.decode()))
        return httpx.Response(200, json=t.session)

    client = provider.VaultCardProvider(t.x.s, transport=httpx.MockTransport(stripe_http))
    params = provider.session_params(order, t.x.s.vault_card_return_origin, t.now)
    if order.bank_checkout_method is None:
        with pytest.raises(ValueError, match="configuration"):
            await client.create_session(order, params)
        assert sent == []
        config["card"]["available"] = config["link"]["available"] = False
    else:
        config["is_default"] = False
        with pytest.raises(ValueError, match="configuration"):
            await client.create_session(order, params)
        config["is_default"] = True
        config["us_bank_account"]["available"] = False
        with pytest.raises(ValueError, match="configuration"):
            await client.create_session(order, params)
        assert sent == []
        config["us_bank_account"]["available"] = True
    session = await client.create_session(order, params)
    provider.checked_session(order, session, expected_expiry=order.session_expires_at)
    assert len(sent) == 1
    if order.bank_checkout_method:
        assert sent[0]["payment_method_types[0]"] == ["us_bank_account"]
        assert "payment_method_configuration" not in sent[0]
        assert sent[0]["metadata[bank_configuration]"] == [order.bank_payment_configuration]
        assert sent[0]["payment_intent_data[metadata][checkout_method]"] == ["us_bank_account"]
        for key in ("checkout_method", "bank_configuration"):
            changed = dict(session["metadata"])
            changed.pop(key)
            with pytest.raises(ValueError):
                provider.checked_session(order, dict(session, metadata=changed), expected_expiry=order.session_expires_at)
    else:
        assert sent[0]["payment_method_configuration"] == [order.bank_payment_configuration]
        assert "payment_method_types[0]" not in sent[0]
        with pytest.raises(ValueError):
            provider.checked_session(order, dict(session, payment_method_configuration_details=None),
                                     expected_expiry=order.session_expires_at)
    assert t.x.store.dispatch(order.purchase_id)["params"] == params
    for methods in (["card"], ["us_bank_account", "link"]):
        with pytest.raises(ValueError):
            provider.checked_session(order, dict(session, payment_method_types=methods),
                                     expected_expiry=order.session_expires_at)


def event_for(t, kind, event_id, obj):
    return dict(id=event_id,object="event",type=kind,created=t.now,livemode=False,account=t.order.account_id,
                data={"object":obj})


async def consume(t, event):
    body = json.dumps(event).encode()
    timestamp = int(events.time.time())
    key = events.signing_key(t.x.s.vault_card_webhook_key_file)
    signed = hmac.digest(key, str(timestamp).encode()+b"."+body,"sha256").hex()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=t.x.app),base_url="https://test.invalid") as client:
        result = await client.post("/stripe/vault-card/webhook",content=body,headers={"Stripe-Signature":f"t={timestamp},v1={signed}"})
    assert result.status_code==200, result.text
    t.stripe.retrieve_event.return_value=event
    row=t.inbox.claim(t.now)
    assert row["event_id"]==event["id"]
    return row, await events.advance(t.x.app,t.x.s,t.inbox,row,t.now)


def succeed(t):
    t.intent.update(status="succeeded",amount_received=t.order.amount_minor)
    t.charge.update(status="succeeded",paid=True,captured=True,amount_captured=t.order.amount_minor)
    t.session.update(payment_status="paid")
    return event_for(t,events.PAID,"evt_OriginalSuccess",t.intent)


@pytest.mark.asyncio
async def test_bank_pending_survives_restart_and_only_original_success_queues_pair(sale):
    t=sale
    event=event_for(t,"checkout.session.completed","evt_Completed",t.session)
    row,state=await consume(t,event)
    assert state=="DONE"
    t.inbox.finish(row,state)
    restarted=events.CardInbox(t.x.s.payment_purchase_db_path)
    o=t.x.store.get(t.order.purchase_id)
    assert restarted.bank_evidence(o)["status"]=="PENDING"
    assert checkout.receipt(t.x.app,t.x.s,o,"PROCESSING")["paymentReceived"] is False
    with pytest.raises(StripeDeliveryNotFound):
        get_stripe_delivery_store(t.x.s.stripe_delivery_db_path).get(o.purchase_id)
    paid=succeed(t)
    t.stripe._api.return_value={"object":"list","data":[paid],"has_more":False}
    notice=event_for(t,"checkout.session.async_payment_succeeded","evt_AsyncSuccess",t.session)
    row,state=await consume(t,notice)
    t.inbox.finish(row,state)
    canonical=restarted.claim(t.now)
    assert canonical["event_id"]==paid["id"] and not restarted.settlement(o.purchase_id)
    t.stripe.retrieve_event.return_value=paid
    assert await events.advance(t.x.app,t.x.s,restarted,canonical,t.now)=="PENDING"
    recorded=restarted.settlement(o.purchase_id)
    assert recorded["event_id"]==paid["id"] and restarted.bank_evidence(o)["status"]=="SETTLED"
    assert json.loads(recorded["evidence"])["methodFamily"]==int(events.StripeMethodFamily.US_BANK_ACCOUNT)
    op=get_stripe_delivery_store(t.x.s.stripe_delivery_db_path).get(o.purchase_id)
    assert op.state=="PAYMENT_VERIFIED" and events.card_status(t.x.app,t.x.s,o)=="PROCESSING"
    assert await events.advance(t.x.app,t.x.s,restarted,canonical,t.now)=="PENDING"
    assert get_stripe_delivery_store(t.x.s.stripe_delivery_db_path).get(o.purchase_id).receipt_hash==op.receipt_hash
    t.stripe.create_session.assert_not_awaited()
    t.stripe.refund_payment.assert_not_awaited()


@pytest.mark.asyncio
async def test_bank_failed_no_debit_no_refund_original_pair_recovery(sale):
    t=sale
    t.intent.update(status="requires_payment_method")
    t.charge.update(status="failed")
    t.release.return_value=True
    row,state=await consume(t,event_for(t,"checkout.session.async_payment_failed","evt_Failed",t.session))
    t.inbox.finish(row,state)
    o=t.x.store.get(t.order.purchase_id)
    assert state=="DONE" and t.inbox.expired(o.purchase_id) and not t.inbox.settlement(o.purchase_id)
    fact=t.release.await_args.kwargs["read_bank_evidence"]()
    assert (fact["status"],fact["chargeId"],fact["sessionId"])==("FAILED",t.charge["id"],o.session_id)
    assert t.release.await_args.args[2].reserved_coin_ids==o.reserved_coin_ids
    assert checkout.receipt(t.x.app,t.x.s,o,"EXPIRED")["bankPayment"]["status"]=="FAILED"
    t.stripe.refund_payment.assert_not_awaited()
    assert await bank.reconcile_bank(t.x.app,t.x.s,t.inbox,t.x.store,t.stripe,o,t.now+40)=="DONE"
    assert t.inbox.bank_evidence(o)["updatedAt"]==t.now


@pytest.mark.asyncio
async def test_return_before_delivery_reports_original_pair_released_only_after_chain_recovery(sale):
    from solslot_api.vault_card_recovery import save_bank_outcome

    t = sale
    await consume(t, succeed(t))
    order = t.x.store.get(t.order.purchase_id)
    t.charge["disputed"] = True
    dispute = dict(id="dp_EarlyReturn", object="dispute", livemode=False, charge=t.charge["id"],
                   payment_intent=t.pid, currency="usd", amount=order.amount_minor, status="lost")
    t.stripe.retrieve_dispute.return_value = dispute
    notice = event_for(t, "charge.dispute.created", "evt_EarlyReturn", dispute)
    # An earlier generic expiry scan is insufficient evidence of the actual inventory return.
    save_bank_outcome(t.inbox, order.purchase_id, "DONE")
    await consume(t, notice)
    assert events.card_status(t.x.app, t.x.s, order) == "PROCESSING"
    assert bank.due_order(t.inbox,t.now) == order.purchase_id
    t.release.return_value = True
    assert await bank.reconcile_bank(t.x.app, t.x.s, t.inbox, t.x.store, t.stripe, order, t.now, notice=notice) == "DONE"
    save_bank_outcome(t.inbox, order.purchase_id, "DONE")
    assert events.card_status(t.x.app,t.x.s,order) == "EXPIRED"
    assert events.CardInbox(t.x.s.payment_purchase_db_path).bank_inventory_returned(order.purchase_id)
    assert bank.due_order(t.inbox,t.now+180) is None
    assert "delivery" not in checkout.receipt(t.x.app,t.x.s,order,"EXPIRED")
    t.stripe.refund_payment.assert_not_awaited()


@pytest.mark.asyncio
async def test_reopened_or_different_payment_cannot_release_the_pair(sale):
    t=sale
    t.intent.update(status="requires_payment_method")
    t.charge.update(status="failed")
    t.session.update(status="open",url="https://checkout.stripe.com/c/pay/"+t.order.session_id)
    assert await bank.reconcile_bank(t.x.app,t.x.s,t.inbox,t.x.store,t.stripe,t.order,t.now)=="PENDING"
    t.release.assert_not_awaited()
    t.session.update(status="complete",payment_intent="pi_Unrelated")
    with pytest.raises(events.EvidenceMismatch):
        await bank.reconcile_bank(t.x.app,t.x.s,t.inbox,t.x.store,t.stripe,t.order,t.now)
    t.release.assert_not_awaited()


@pytest.mark.asyncio
async def test_bank_return_after_two_deeds_delivered_preserves_receipt(sale,monkeypatch):
    t=sale
    paid=succeed(t)
    row,state=await consume(t,paid)
    assert state=="PENDING"
    o=t.x.store.get(t.order.purchase_id)
    ledger=get_stripe_delivery_store(t.x.s.stripe_delivery_db_path)
    op=ledger.get(o.purchase_id)
    outputs=("0x"+"57"*32,"0x"+"89"*32)
    from solslot_api.stripe_delivery_finality import DeliveryFinality
    finality = DeliveryFinality(o.network,240,"0x"+"65"*32,242,"0x"+"67"*32,3)
    completed=replace(op,state="FINALIZED",confirmation_height=240,expected_delivery_output_coin_ids=outputs,finality=finality)
    monkeypatch.setattr(ledger,"get",lambda _:completed)
    shallow = replace(completed,finality=replace(finality,peak_height=241))
    monkeypatch.setattr(ledger,"get",lambda _:shallow)
    assert events.card_status(t.x.app,t.x.s,o)=="PROCESSING"
    monkeypatch.setattr(ledger,"get",lambda _:completed)
    assert events.card_status(t.x.app,t.x.s,o)=="DELIVERED"
    t.charge["disputed"]=True
    dispute=dict(id="dp_AchReturn",object="dispute",livemode=False,charge=t.charge["id"],payment_intent=t.pid,
                 currency="usd",amount=o.amount_minor,status="lost",balance_transactions=[])
    t.stripe.retrieve_dispute.return_value=dispute
    notice=event_for(t,"charge.dispute.created","evt_BankReturn",dispute)
    _,outcome=await consume(t,notice)
    assert outcome=="REVIEW" and events.card_status(t.x.app,t.x.s,o)=="REVIEW_REQUIRED"
    projection=checkout.receipt(t.x.app,t.x.s,o,"REVIEW_REQUIRED")
    assert projection["bankPayment"]["status"]=="RETURNED" and projection["delivery"]["deedOutputCoinIds"]==list(outputs)
    monkeypatch.setattr(ledger,"get",lambda _:shallow)
    assert "delivery" not in checkout.receipt(t.x.app,t.x.s,o,"REVIEW_REQUIRED")
    t.release.assert_not_awaited()
    t.stripe.refund_payment.assert_not_awaited()


@pytest.mark.parametrize("wrong",["mode","account","amount","method","config","charge","currency","vault"])
@pytest.mark.asyncio
async def test_bank_mismatch_cannot_create_payment_or_delivery(sale,wrong):
    t=sale
    if wrong=="mode":t.intent["livemode"]=True
    if wrong=="account":t.stripe.account.return_value={"id":"acct_elsewhere"}
    if wrong=="amount":t.session["amount_total"]+=1
    if wrong=="method":t.charge["payment_method_details"]={"type":"link"}
    if wrong=="config":t.session["payment_method_configuration_details"]={"id":"pmc_Wrong"}
    if wrong=="charge":t.charge["payment_intent"]="pi_Unrelated"
    if wrong=="currency":t.charge["currency"]="cad"
    if wrong=="vault":t.intent["metadata"]={**t.intent["metadata"],"vault_launcher_id":t.order.collection_id}
    with pytest.raises(events.EvidenceMismatch):
        await bank.reconcile_bank(t.x.app,t.x.s,t.inbox,t.x.store,t.stripe,t.order,t.now)
    assert not t.inbox.bank_evidence(t.order) and not t.inbox.settlement(t.order.purchase_id)
    t.release.assert_not_awaited()


@pytest.mark.asyncio
async def test_authenticated_vault_history_on_fresh_device_with_sales_closed(sale):
    t=sale
    x=t.x
    x.s.vault_card_checkout_enabled=False
    url="/customer/purchases/"+t.order.vault_launcher_id+"/card-orders"
    async with x.client as client:
        assert (await client.get(url)).status_code==401
        client.cookies.set(credential_auth.VAULT_SESSION_COOKIE,x.r.token)
        result=await client.get(url)
        assert result.status_code==200 and result.headers["cache-control"]=="private, no-store"
        assert result.json()["orders"]==[dict(collection=t.order.collection_id,purchase=t.order.purchase_id)]
        assert all(value not in result.text for value in [t.order.session_id,t.pid,t.order.owner_key])
        assert (await client.get(url.replace(t.order.vault_launcher_id,t.order.collection_id))).status_code==403
        args=dict(vault=t.order.vault_launcher_id,owner_key=t.order.owner_key,auth_type=t.order.owner_auth_type,
                  generation=t.order.generation_id,network=t.order.network,account=t.order.account_id,mode=t.order.mode)
        for key in ("owner_key","generation","network","account","mode"):
            assert x.store.owner_orders(x.s.payment_purchase_db_path, **{**args,key:"wrong"})==[]


@pytest.mark.asyncio
async def test_missed_pending_bank_event_is_rediscovered_while_session_is_current(sale):
    t=sale
    assert bank.due_order(t.inbox,t.now)==t.order.purchase_id and bank.due_order(t.inbox,t.now) is None
    assert await bank.reconcile_bank(t.x.app,t.x.s,t.inbox,t.x.store,t.stripe,t.order,t.now)=="PENDING"
    assert t.inbox.bank_evidence(t.x.store.get(t.order.purchase_id))["status"]=="PENDING"
    t.intent["latest_charge"]={**t.charge,"id":"ch_Substitute"}
    with pytest.raises(events.EvidenceMismatch):
        await bank.reconcile_bank(t.x.app,t.x.s,t.inbox,t.x.store,t.stripe,t.order,t.now+100)
    t.stripe.create_session.assert_not_awaited()


@pytest.mark.asyncio
async def test_uncertain_bank_dispatch_searches_only_its_original_session(sale):
    from solslot_api.vault_card_recovery import recover_expired
    t = sale
    t.stripe.recover_session = AsyncMock(side_effect=AssertionError("recovery created a checkout"))
    original = replace(t.order, session_id=None, session_expires_at=None)
    outcome = await recover_expired(t.x.app,t.x.s,t.inbox,t.x.store,t.stripe,original,now=t.now+60)
    assert outcome == "PENDING"
    assert t.stripe._api.await_args.args == ("GET","/v1/checkout/sessions")
    t.stripe.create_session.assert_not_awaited()
    t.stripe.recover_session.assert_not_awaited()


@pytest.mark.asyncio
async def test_bank_window_reserves_processing_and_delivery_time_before_first_hold(sale):
    from solslot_api.vault_bank_policy import BANK_COVERAGE_SECONDS
    t = sale
    scope = t.x.n.scope.model_copy(update={"bankPaymentConfiguration": t.order.bank_payment_configuration})
    t.x.n.scope = scope
    last = scope.expiresAt - BANK_COVERAGE_SECONDS - 1950
    t.x.service.clock = lambda: last - 1
    assert t.x.service.active_time()
    t.x.service.clock = lambda: last
    assert not t.x.service.active_time()
    # Ordinary cards retain their reviewed, shorter reservation window.
    t.x.n.scope = scope.model_copy(update={"bankPaymentConfiguration": None})
    assert t.x.service.active_time()


@pytest.mark.asyncio
async def test_order_history_cursor_stays_inside_the_signed_in_vault(sale):
    t = sale
    route = "/customer/purchases/" + t.order.vault_launcher_id + "/card-orders"
    async with t.x.client as client:
        client.cookies.set(credential_auth.VAULT_SESSION_COOKIE,t.x.r.token)
        result = await client.get(route, params={"before": t.order.purchase_id})
        assert result.status_code == 200 and result.json()["orders"] == []
        result = await client.get(route,params={"before": "0x"+"01"*32})
        assert result.status_code == 404 and result.headers["cache-control"] == "private, no-store"


@pytest.mark.asyncio
async def test_authenticated_polling_keeps_order_without_competing_for_native_proofs(tmp_path,monkeypatch):
    from solslot_api.protocol_funding_store import ProtocolFundingStore
    x = setup(tmp_path,monkeypatch)
    order = (await x.n.reconstruct(x.r.customers,x.r.snapshot)).order
    x.store.save(order)
    funds = ProtocolFundingStore(str(tmp_path/'receipt-funding.sqlite3'))
    x.app.state.stripe_delivery_worker.submitter.funding_store = funds
    proof = AsyncMock(side_effect=AssertionError("A receipt refresh requested validator work"))
    monkeypatch.setattr(x.n,"reconstruct",proof)
    try:
        async with x.client as client:
            client.cookies.set(credential_auth.VAULT_SESSION_COOKIE,x.r.token)
            for _ in range(2):
                response = await client.get(x.url, params={"purchase": order.purchase_id})
                assert response.status_code == 200
                assert response.json()["state"] == "AWAITING_RESERVATION"
                assert response.json()["amountMinor"] == 606000
            proof.assert_not_awaited()
            assert not x.store.dispatch(order.purchase_id)
    finally:
        funds.close()


@pytest.mark.asyncio
async def test_initial_click_reads_native_inventory_once_and_completed_worker_yields_to_buyer(tmp_path,monkeypatch):
    from solslot_api.protocol_funding_store import ProtocolFundingStore
    x = setup(tmp_path,monkeypatch)
    evidence = await x.n.reconstruct(x.r.customers,x.r.snapshot)
    order = evidence.order
    reconstruct = AsyncMock(wraps=x.n.reconstruct)
    stage = AsyncMock(wraps=x.n.stage)
    monkeypatch.setattr(x.n,"reconstruct",reconstruct)
    monkeypatch.setattr(x.n,"stage",stage)
    async with x.client as client:
        client.cookies.set(credential_auth.VAULT_SESSION_COOKIE,x.r.token)
        client.headers['Origin'] = x.s.vault_card_return_origin
        response = await client.post(x.url+'/checkout', json={
            'intent':'prepare','purchaseId':order.purchase_id,'batchHash':order.batch_hash})
        assert response.status_code == 200 and response.json()['reservationRequested']
        assert x.service.reservation_requested.is_set()
        saved = x.store.by_release(x.n.release_id)
        assert saved.purchase_id == order.purchase_id
        reconstruct.assert_awaited_once()
        stage.assert_awaited_once()

    await x.service.advance(x.app, x.r.customers, x.r.snapshot, saved)
    assert x.purchases.get(order.purchase_id).inventory_state == 'SUBMITTED'
    assert reconstruct.await_count == 2
    assert stage.await_count == 2

    funds = ProtocolFundingStore(str(tmp_path/'complete-allocation.sqlite3'))
    x.app.state.stripe_delivery_worker.submitter.funding_store = funds
    allocation = dict(state="ALLOCATED", binding=vault_stripe_protection.bound(order))
    monkeypatch.setattr(funds.cards,"get",lambda _:allocation)
    try:
        await x.service.advance(x.app,x.r.customers,x.r.snapshot,order)
        assert reconstruct.await_count == 2
        assert stage.await_count == 2
        assert not x.store.dispatch(order.purchase_id)
    finally:
        funds.close()


@pytest.mark.asyncio
async def test_separate_success_notices_use_one_original_payment_and_delivery(sale):
    t = sale
    original = succeed(t)
    row,state = await consume(t,original)
    assert state == "PENDING"
    o = t.x.store.get(t.order.purchase_id)
    initial = t.inbox.settlement(o.purchase_id)
    ledger = get_stripe_delivery_store(t.x.s.stripe_delivery_db_path)
    first_receipt = ledger.get(o.purchase_id).receipt_hash
    duplicate = {**original, "id": "evt_SecondNotification", "created": t.now+1}
    t.stripe.retrieve_event.side_effect = lambda value: {original["id"]:original, duplicate["id"]:duplicate}[value]
    row,state = await consume(t,duplicate)
    assert state == "PENDING" and t.inbox.settlement(o.purchase_id) == initial
    assert t.inbox.bank_evidence(o)["chargeId"] == t.charge["id"]
    assert ledger.get(o.purchase_id).receipt_hash == first_receipt
    t.stripe.create_session.assert_not_awaited()


@pytest.mark.asyncio
async def test_return_before_durable_success_cannot_mark_debit_as_settled(sale):
    t = sale
    o = t.x.store.bind_payment_intent(t.order.purchase_id,t.order.session_id,t.pid)
    t.inbox.bank_observation(o,t.charge["id"],"RETURNED",t.now)
    with pytest.raises(events.EvidenceMismatch,match="returned before"):
        t.inbox.paid(o,"evt_Stale",{"methodFamily":2},t.pid,bank_charge=t.charge["id"],observed_at=t.now)
    assert t.inbox.settlement(o.purchase_id) is None
    assert t.inbox.bank_evidence(o)["status"] == "RETURNED"


@pytest.mark.asyncio
async def test_buyer_receipt_distinguishes_closed_payment_window_from_held_inventory(tmp_path,monkeypatch):
    x = setup(tmp_path,monkeypatch)
    order = (await x.n.reconstruct(x.r.customers,x.r.snapshot)).order
    x.store.save(order)
    before = checkout.checkout_deadline(order.expires_at,None)
    document = checkout.dto(x.s,order.vault_launcher_id,order.collection_id,"UNAVAILABLE",order,True)
    assert "paymentWindowClosed" not in checkout.attach_closed_payment_window(dict(document),x.store,order,before-1)
    closed = checkout.attach_closed_payment_window(dict(document),x.store,order,before)
    assert closed["paymentWindowClosed"] and not closed["paymentReceived"]
    assert before < order.expires_at and closed["purchaseId"] == order.purchase_id
    body = provider.session_params(order,x.s.generation_customer_public_origin,before-100)
    x.store.begin_dispatch(order,body,now=before-100)
    assert "paymentWindowClosed" not in checkout.attach_closed_payment_window(dict(document),x.store,order,before+1)
    assert "paymentWindowClosed" not in checkout.attach_closed_payment_window(
        dict(document,paymentReceived=True),x.store,order,before+1)


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["disputed","refunded","charge","eligible"])
async def test_bank_refund_rechecks_original_charge_immediately_before_provider_request(sale,change, monkeypatch):
    t = sale
    succeed(t)
    o = t.x.store.bind_payment_intent(t.order.purchase_id,t.order.session_id,t.pid)
    api = provider.VaultCardProvider(t.x.s)
    monkeypatch.setattr(api, "account", AsyncMock(return_value={"id": o.account_id}))
    monkeypatch.setattr(api, "retrieve_payment_intent", AsyncMock(return_value=t.intent))
    monkeypatch.setattr(api, "retrieve_session", AsyncMock(return_value=t.session))
    payment = AsyncMock(return_value={"id":"re_OneRefund"})
    monkeypatch.setattr(api, "_api", payment)
    original = t.charge["id"]
    if change=="eligible":
        result = await api.refund_payment(o,t.pid,bank_charge_id=original)
        assert result=={"id":"re_OneRefund"}
        assert payment.await_args.args==("POST","/v1/refunds")
        assert payment.await_args.kwargs["data"]["payment_intent"]==t.pid
    else:
        if change in {"disputed","refunded"}:
            t.charge[change]=True
        else:
            t.charge["id"]="ch_Different"
        with pytest.raises(events.EvidenceMismatch):
            await api.refund_payment(o,t.pid,bank_charge_id=original)
        payment.assert_not_awaited()
