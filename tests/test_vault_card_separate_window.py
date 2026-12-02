"""Card v3 binds an independent Stripe intake to the same immutable native order."""
from dataclasses import replace
from hashlib import sha256
import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from urllib.parse import parse_qs

import pytest

from solslot_api import credential_auth, vault_card_events as events, vault_card_native as native
from solslot_api import vault_card_provider as provider, vault_card_reservations as reservations
from solslot_api import vault_card_recovery, vault_card_settlement, vault_stripe_protection as protection
from solslot_api.stripe_delivery_store import get_stripe_delivery_store, StripeDeliveryNotFound
from solslot_api.vault_card_store import VaultCardStore
from .test_vault_card_checkout import setup


def separate_case(tmp_path, monkeypatch):
    # An independently pinned synthetic mint, fee and date fixture for the normal receipt endpoints.
    def window(doc):
        last = doc['validFrom'] + 7200
        scope = dict(doc, schemaVersion='solslot.vault-card-release.v3', senderSourceCommit=native.R3_SENDER,
                     paymentExpiresAt=last, expiresAt=last+14400)
        raw = json.dumps(scope, sort_keys=True, separators=(',', ':')).encode()
        monkeypatch.setattr(native, 'EASTMORELAND_SEPARATE_CARD_RELEASE', '0x'+sha256(raw).hexdigest())
        return scope
    return setup(tmp_path,monkeypatch,bank_scope=window)


def test_card_scope_owns_both_dates_and_preserves_old_receipts(tmp_path, monkeypatch):
    x = separate_case(tmp_path,monkeypatch)
    s = x.n.scope
    assert s.paymentExpiresAt == s.validFrom+7200 and s.expiresAt == s.paymentExpiresAt+14400
    for changed in ({'paymentExpiresAt':s.paymentExpiresAt+1},{'expiresAt':s.expiresAt+1},
                    {'originalCoinIds':list(reversed(s.originalCoinIds))},{'vaultLauncherId':s.authorizationNonce},
                    {'validFrom':s.validFrom+1,'expiresAt':s.expiresAt+1,'paymentExpiresAt':s.paymentExpiresAt+1},
                    {'network':'mainnet','mode':'live'},{'schemaVersion':'solslot.vault-card-release.v2'},
                    {'bankPaymentConfiguration':'pmc_123'},{'senderSourceCommit':None}):
        with pytest.raises(ValueError):
            native.VaultCardRelease.model_validate({**x.scope,**changed})
    old = dict(x.scope,schemaVersion='solslot.vault-card-release.v2',expiresAt=s.validFrom+7200)
    del old['paymentExpiresAt'], old['senderSourceCommit']
    assert 'paymentExpiresAt' not in native.VaultCardRelease.model_validate(old).model_dump()


async def reserve_and_open(x, monkeypatch):
    cutoff = x.n.scope.paymentExpiresAt-1950
    async with x.client as client:
        assert (await client.get(x.url)).status_code==401
        client.cookies.set(credential_auth.VAULT_SESSION_COOKIE,x.r.recovery)
        assert (await client.get(x.url)).status_code==403
        client.cookies.set(credential_auth.VAULT_SESSION_COOKIE,x.r.token)
        client.headers['Origin']=x.s.vault_card_return_origin
        first=(await client.get(x.url)).json()
        assert first['quantity']==2 and first['paymentExpiresAt']+14400==first['expiresAt']
        assert first['checkoutCreationEndsAt']==cutoff
        params=dict(purchaseId=first['purchaseId'],batchHash=first['batchHash'],intent='prepare')
        url=x.url+'/checkout'
        assert (await client.post(url,json=params)).json()['reservationRequested']
        orig=x.store.get(first['purchaseId'])
        proof=await x.n.reconstruct(x.r.customers,x.r.snapshot)
        assert all(t.reservation.expires_at==first['expiresAt'] for t in proof.transitions)
        await x.service.advance(x.app,x.r.customers,x.r.snapshot,orig)
        x.confirm_chain(proof)
        await x.service.advance(x.app,x.r.customers,x.r.snapshot,orig)
        assert (await client.get(x.url)).json()['state']=='READY'
        x.service.clock=lambda:cutoff-1
        monkeypatch.setattr(provider,'time',SimpleNamespace(time=lambda:x.service.clock()))
        click={**params,'intent':'checkout'}
        a,b=await asyncio.gather(client.post(url,json=click),client.post(url,json=click))
        assert a.status_code==b.status_code==200,(a.text,b.text)
        assert a.json()['checkoutUrl']==b.json()['checkoutUrl']=='https://checkout.stripe.com/c/pay/cs_test_synthetic'
        posted=[req for req in x.seen if req.method=='POST']
        assert len(posted)==1
        body={k:v[0] for k,v in parse_qs(posted[0].content.decode()).items()}
        assert body['expires_at']==body['metadata[payment_expires_at]']==str(x.n.scope.paymentExpiresAt)
        assert body['metadata[vault_launcher_id]']==orig.vault_launcher_id
        assert body['metadata[destination_puzzle_hash]']==orig.destination_puzzle_hash
        assert body['payment_intent_data[metadata][payment_expires_at]']==body['expires_at']
        x.service.clock=lambda:cutoff
        assert not x.service.active_time()
        assert (await client.post(url,json=click)).json()['checkoutUrl']==a.json()['checkoutUrl']
        x.service.clock=lambda:x.n.scope.paymentExpiresAt
        expired=(await client.post(url,json=click)).json()
        assert expired['checkoutUrl'] is None and expired['state']=='PROCESSING'
        assert len([req for req in x.seen if req.method=='POST'])==1
        return x.store.get(orig.purchase_id)


@pytest.mark.asyncio
async def test_sessions_and_private_signers_observe_separate_boundaries(tmp_path,monkeypatch):
    x=separate_case(tmp_path,monkeypatch)
    o=await reserve_and_open(x,monkeypatch)
    reopened=VaultCardStore(x.store.path).get(o.purchase_id)
    assert reopened==o and protection.bound(o)['payment_expires_at']==o.payment_expires_at
    cutoff=o.payment_expires_at-1950
    with pytest.raises(ValueError,match='intake'):
        provider.session_params(o,x.s.vault_card_return_origin,cutoff)
    with pytest.raises(ValueError,match='after intake'):
        await x.prov.create_session(o,x.store.dispatch(o.purchase_id)['params'])
    contact=reservations.request_for(o)
    settings=x.signer_settings(0)
    with pytest.raises(ValueError):
        await reservations.sign_reservation(settings,x.ledgers[0],x.r.provider,contact,clock=lambda:cutoff)
    with pytest.raises(ValueError):
        vault_card_settlement.check_release(x.app,replace(o,payment_expires_at=o.payment_expires_at+1))
    assert o.expires_at-o.payment_expires_at==14400


@pytest.mark.asyncio
async def test_lost_session_lookup_after_cutoff_never_creates(tmp_path,monkeypatch):
    x=separate_case(tmp_path,monkeypatch)
    evidence=await x.n.reconstruct(x.r.customers,x.r.snapshot)
    o=x.store.save(evidence.order)
    cutoff=o.payment_expires_at-1950
    body=provider.session_params(o,x.s.vault_card_return_origin,cutoff-1)
    with pytest.raises(ValueError,match='deadline'):
        x.store.begin_dispatch(o,{**body,'expires_at':str(o.expires_at)},now=cutoff-1)
    assert x.store.begin_dispatch(o,body,now=cutoff-1)==body
    with pytest.raises(ValueError,match='closed'):
        x.store.begin_dispatch(o,body,now=cutoff)
    lookup=AsyncMock(return_value=None)
    monkeypatch.setattr(x.prov,'find_dispatched_session',lookup)
    post=AsyncMock(side_effect=AssertionError)
    monkeypatch.setattr(x.prov,'create_session',post)
    with pytest.raises(ValueError,match='read-only'):
        await x.prov.recover_session(o,x.store,now=cutoff)
    lookup.assert_awaited_once()
    assert not x.store.fence_undispatched_order(o.purchase_id,now=o.expires_at+1)
    inbox=events.CardInbox(x.store.path)
    monkeypatch.setattr(vault_card_recovery,'matching_object',AsyncMock(return_value=None))
    assert await vault_card_recovery.recover_expired(x.app,x.s,inbox,x.store,x.prov,o,now=o.payment_expires_at)=='PENDING'
    assert await vault_card_recovery.recover_expired(x.app,x.s,inbox,x.store,x.prov,o,now=o.expires_at+7200)=='REVIEW'
    post.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize('seconds_to_cutoff,eligible',[(1,True),(0,False),(-1,False)])
async def test_real_payment_time_controls_delivery_and_refund(tmp_path,monkeypatch,seconds_to_cutoff,eligible):
    x=separate_case(tmp_path,monkeypatch)
    o=await reserve_and_open(x,monkeypatch)
    observed=o.payment_expires_at-seconds_to_cutoff
    pid='pi_Card123'; event_id='evt_Card123'
    m=provider.metadata(o)
    charge=dict(id='ch_Card123',livemode=False,currency='usd',payment_intent=pid,paid=True,captured=True,
                amount_captured=o.amount_minor,refunded=False,amount_refunded=0,disputed=False,
                payment_method_details=dict(type='card',card=dict(funding='debit')))
    intent=dict(id=pid,livemode=False,created=observed-10,status='succeeded',currency='usd',
                amount=o.amount_minor,amount_received=o.amount_minor,metadata=m,latest_charge=charge)
    event=dict(id=event_id,object='event',type=events.PAID,created=observed,livemode=False,
               data={'object':dict(id=pid,metadata=m)})
    session={**x.external[o.session_id],'status':'complete','payment_status':'paid','url':None,'payment_intent':pid}
    monkeypatch.setattr(x.prov,'retrieve_event',AsyncMock(return_value=event))
    monkeypatch.setattr(x.prov,'retrieve_payment_intent',AsyncMock(return_value=intent))
    monkeypatch.setattr(x.prov,'retrieve_session',AsyncMock(return_value=session))
    monkeypatch.setattr(events,'configured_validator_pubkeys',lambda _:x.r.items[0].terms.validator_pubkeys)
    monkeypatch.setattr(protection,'bind_card_payment',Mock())
    can_refund=AsyncMock(return_value=False)
    monkeypatch.setattr(protection,'prepare_card_refund',can_refund)
    refund=AsyncMock(return_value={'id':'re_original','status':'succeeded','payment_intent':pid,'currency':'usd','amount':o.amount_minor,'metadata':{'purchase_id':o.purchase_id}})
    monkeypatch.setattr(x.prov,'refund_payment',refund)
    monkeypatch.setattr(vault_card_recovery,'recover_refund',AsyncMock(return_value=None))
    monkeypatch.setattr(protection,'mark_card_refunded',Mock())
    inbox=events.CardInbox(x.store.path); inbox.receive((event_id,events.PAID,pid,o.purchase_id,pid))
    row=inbox.claim(o.payment_expires_at+2)
    assert await events.advance(x.app,x.s,inbox,row,o.payment_expires_at+2)=='PENDING'
    saved=inbox.settlement(o.purchase_id)
    assert saved['payment_id']==pid and not saved['refunded']
    ledger=get_stripe_delivery_store(x.s.stripe_delivery_db_path)
    if eligible:
        operation=ledger.get(o.purchase_id)
        assert operation.state=='PAYMENT_VERIFIED' and operation.evidence['observedAt']==str(observed)
        assert await events.advance(x.app,x.s,inbox,row,o.expires_at-1)=='PENDING'
        assert ledger.get(o.purchase_id).receipt_hash==operation.receipt_hash
    else:
        with pytest.raises(StripeDeliveryNotFound):ledger.get(o.purchase_id)
    can_refund.assert_not_awaited()
    assert await events.advance(x.app,x.s,inbox,row,o.expires_at)=='PENDING'
    can_refund.assert_awaited_once()
    refund.assert_not_awaited()
    # The separate native reconciler is responsible for proving both original returns.
    can_refund.return_value=True
    assert await events.advance(x.app,x.s,inbox,row,o.expires_at+30)=='DONE'
    refund.assert_awaited_once()
    assert inbox.settlement(o.purchase_id)['refunded']
    assert await events.advance(x.app,x.s,inbox,row,o.expires_at+31)=='DONE'
    refund.assert_awaited_once()

@pytest.mark.asyncio
async def test_validator_independently_requires_one_paid_session_and_its_saved_deadlines(tmp_path,monkeypatch):
    import httpx
    from solslot_puzzles.payment_artifacts_v3 import stripe_settlement_evidence_to_json
    from solslot_api import validator_service as validator

    x=separate_case(tmp_path,monkeypatch)
    o=await reserve_and_open(x,monkeypatch)
    paid_at=o.payment_expires_at-1
    pid='pi_Card123'
    charge=dict(id='ch_Card123',livemode=False,currency='usd',payment_intent=pid,paid=True,captured=True,status='succeeded',
                amount_captured=o.amount_minor,amount=o.amount_minor,refunded=False,amount_refunded=0,disputed=False,
                payment_method_details=dict(type='card',card=dict(funding='credit')))
    intent=dict(id=pid,livemode=False,created=paid_at-10,status='succeeded',currency='usd',amount=o.amount_minor,
                amount_received=o.amount_minor,metadata=provider.metadata(o),latest_charge=charge)
    event=dict(id='evt_Card123',type=events.PAID,created=paid_at,livemode=False,data={'object':{'id':pid}})
    session={**x.external[o.session_id],'status':'complete','payment_status':'paid','payment_intent':pid,'url':None}
    evidence=events.payment_evidence(o,intent,session,event,paid_at+2)
    claim=SimpleNamespace(stripe_evidence=stripe_settlement_evidence_to_json(evidence),purchase_artifact=o.batch)
    sessions={'object':'list','data':[session],'has_more':False}
    calls=[]
    def remote(request):
        calls.append(request.url.path)
        assert request.method=='GET'
        if request.url.path=='/v1/checkout/sessions':
            assert request.url.params['payment_intent']==pid
            return httpx.Response(200,json=sessions)
        if request.url.path=='/v1/payment_intents/'+pid:return httpx.Response(200,json=intent)
        if request.url.path=='/v1/events/evt_Card123':return httpx.Response(200,json=event)
        raise AssertionError(request.url)
    factory=httpx.Client
    monkeypatch.setattr(validator,'httpx',SimpleNamespace(Client=lambda **kw:factory(**kw,transport=httpx.MockTransport(remote)),HTTPError=httpx.HTTPError))
    monkeypatch.setattr(validator,'load_stripe_restricted_key',lambda *a,**kw:'local-synthetic')
    monkeypatch.setattr(validator,'time',SimpleNamespace(time=lambda:o.expires_at-1))
    validator._verify_stripe_provider_evidence(x.s,claim,current_order=replace(o,session_id=None))
    assert len(calls)==3
    for key,bad in [('expires_at',o.expires_at),('metadata',{**provider.metadata(o),'vault_launcher_id':o.collection_id}),
                    ('payment_intent','pi_other'),('payment_method_types',['us_bank_account'])]:
        sessions['data']=[{**session,key:bad}]
        with pytest.raises(validator.ValidatorEvidenceError):
            validator._verify_stripe_provider_evidence(x.s,claim,current_order=o)
    sessions['data']=[session,session]
    with pytest.raises(validator.ValidatorEvidenceError):
        validator._verify_stripe_provider_evidence(x.s,claim,current_order=o)
    sessions['data']=[session]
    event['created']=o.payment_expires_at
    with pytest.raises(validator.ValidatorEvidenceError):
        validator._verify_stripe_provider_evidence(x.s,claim,current_order=o)
    event['created']=paid_at
    monkeypatch.setattr(validator,'time',SimpleNamespace(time=lambda:o.expires_at))
    with pytest.raises(validator.ValidatorEvidenceError):
        validator._verify_stripe_provider_evidence(x.s,claim,current_order=o)


@pytest.mark.asyncio
async def test_dispatched_v3_lookup_remains_read_only_after_payment_expires(tmp_path, monkeypatch):
    x = separate_case(tmp_path, monkeypatch)
    order = (await x.n.reconstruct(x.r.customers, x.r.snapshot)).order
    created = order.payment_expires_at - 3600
    params = provider.session_params(order, x.s.vault_card_return_origin, created)
    session = await x.prov.create_session(order, params)
    dispatch = dict(first_dispatch=created, session_expires_at=order.payment_expires_at)
    search = []
    duplicate = False

    async def retrieve(method, path, **kwargs):
        assert method == 'GET'
        if path == '/v1/account':
            return {'object':'account','id':order.account_id}
        if path == '/v1/checkout/sessions/' + session['id']:
            return session
        assert path == '/v1/checkout/sessions'
        query = kwargs['params']
        search.append(dict(query))
        assert query['created[lte]'] == order.payment_expires_at
        if 'starting_after' in query:
            return dict(object='list',data=[session] if duplicate else [],has_more=False)
        return dict(object='list',data=[session],has_more=True)

    monkeypatch.setattr(x.prov, '_api', retrieve)
    assert (await x.prov.find_dispatched_session(order, dispatch, now=order.expires_at+1))['id'] == session['id']
    duplicate = True
    with pytest.raises(provider.EvidenceMismatch, match='More than one'):
        await x.prov.find_dispatched_session(order, dispatch, now=order.expires_at+1)
    assert len(search) == 4
    assert await x.prov.find_dispatched_session(order, dispatch, now=order.expires_at+7200) is None
    assert len(search) == 4


@pytest.mark.asyncio
async def test_precharge_requires_both_private_readers_to_cover_each_original_date(tmp_path, monkeypatch):
    import httpx

    x = separate_case(tmp_path, monkeypatch)
    order = (await x.n.reconstruct(x.r.customers, x.r.snapshot)).order
    keys = x.r.items[0].terms.validator_pubkeys
    responses = []
    for index in x.n.scope.signerIndices:
        responses.append(dict(releaseId=order.release_id,purchaseId=order.purchase_id,
            batchHash=order.batch_hash,reservedCoinIds=list(order.reserved_coin_ids),network=order.network,
            signerIndex=index,validatorPubkey='0x'+bytes(keys[index]).hex(),paymentExpiresAt=order.payment_expires_at,
            nativeExpiresAt=order.expires_at,readUntil=order.expires_at+7200))

    def handle(request):
        assert request.method == 'GET' and request.url.path == '/v1/generation/vault-card/ready'
        index = x.s.zkpassport_validator_urls.index('https://' + request.url.host)
        return httpx.Response(200,json=responses[index])

    monkeypatch.setattr(vault_card_settlement, '_private_validator_client',
                        lambda _: httpx.AsyncClient(transport=httpx.MockTransport(handle)))
    await vault_card_settlement.validator_coverage(x.s, order)
    for name in ('paymentExpiresAt','nativeExpiresAt','readUntil'):
        saved = responses[1].pop(name)
        with pytest.raises(ValueError, match='Two independent validators'):
            await vault_card_settlement.validator_coverage(x.s, order)
        responses[1][name] = saved-1
        with pytest.raises(ValueError, match='Two independent validators'):
            await vault_card_settlement.validator_coverage(x.s, order)
        responses[1][name] = saved


@pytest.mark.asyncio
async def test_v3_funding_requires_explicit_reconciled_coins_on_the_original_company_lineage(monkeypatch):
    from chia_rs import Coin
    from chia_rs.sized_bytes import bytes32
    from chia_rs.sized_ints import uint64
    from solslot_api import vault_card_runtime as runtime

    puzzle = bytes32.from_hexstr(runtime.EASTMORELAND_FEE_PUZZLE)
    roots = [Coin(bytes32(bytes([n])*32), puzzle, uint64(1000)) for n in range(1,9)]
    returned = Coin(roots[0].name(), puzzle, uint64(800))
    previous_generation = Coin(bytes32.zeros, puzzle, uint64(600))
    ids = lambda coins: ['0x'+c.name().hex() for c in coins]
    monkeypatch.setattr(runtime, 'EASTMORELAND_DECEMBER_2_FEE_INPUTS', frozenset(c.name().hex() for c in roots))
    inbound = AsyncMock(return_value=[{'coin':c.to_json_dict()} for c in [*roots,returned,previous_generation]])
    provider = SimpleNamespace(primary=object(),get_coin_records_by_puzzle_hash_primary=inbound)
    settings = SimpleNamespace(protocol_fee_native_admission_enabled=True,protocol_fee_estimate_buffer_bps=12_500,
                   vault_card_fee_puzzle_hash=runtime.EASTMORELAND_FEE_PUZZLE, vault_bank_fee_input_ids=ids(roots))
    def adapter(release=runtime.EASTMORELAND_SEPARATE_CARD_RELEASE):
        return runtime.CardPrimary.for_release(provider,release,343089406,settings,separated_card=True)

    with pytest.raises(ValueError,match='reconciled company fee inputs'):
        adapter()
    settings.vault_card_retest_fee_input_ids = ids([returned, roots[2], previous_generation])
    with pytest.raises(ValueError,match='exact reviewed bytes'):
        adapter('0x'+'ff'*32)
    current = adapter()
    assert current.external_advice_limit == 343089406*10000//12500
    result = await current.get_coin_records_by_puzzle_hash(runtime.EASTMORELAND_FEE_PUZZLE,include_spent=False)
    assert ids(Coin.from_json_dict(row['coin']) for row in result) == ids([roots[2],returned])
    for wrong in ([],ids([roots[1], roots[1]]), ['0xnot-an-id']):
        settings.vault_card_retest_fee_input_ids = wrong
        with pytest.raises(ValueError,match='reconciled company fee inputs'):
            adapter()
    settings.vault_card_retest_fee_input_ids = ids([returned])
    settings.vault_card_fee_puzzle_hash = '0x'+'11'*32
    with pytest.raises(ValueError,match='reconciled company fee inputs'):
        adapter()
