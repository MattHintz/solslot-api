"""Buyer-visible delivery milestones through the existing owner-authenticated receipt."""
import json
import sqlite3
import time
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
import pytest_asyncio

from solslot_api import credential_auth, vault_card_checkout as checkout, vault_card_events as events
from solslot_api import vault_card_progress as progress
from solslot_api.governed_output_index import get_governed_output_index
from solslot_api.stripe_delivery_store import get_stripe_delivery_store
from solslot_api.stripe_delivery_finality import DeliveryFinality
from .test_governed_output_index import _coin, _expectation
from .test_vault_bank_payment import consume, event_for, sale, succeed
from .test_vault_card_events import notify, scenario


def digest(number):
    return '0x' + f'{number:064x}'


async def read_order(app, order, token=None, **coordinates):
    vault = coordinates.get('vault', order.vault_launcher_id)
    collection = coordinates.get('collection', order.collection_id)
    purchase = coordinates.get('purchase', order.purchase_id)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='https://buyer.invalid') as client:
        if token:
            client.cookies.set(credential_auth.VAULT_SESSION_COOKIE, token)
        response = await client.get(f'/customer/purchases/{vault}/card/{collection}', params={'purchase': purchase})
        assert response.headers['cache-control'] == 'private, no-store'
        assert 'set-cookie' not in response.headers
        return response


@pytest_asyncio.fixture
async def paid(scenario):
    t = scenario
    t.r.app.include_router(checkout.router)
    assert (await notify(t)).status_code == 200
    row = t.inbox.claim(t.r.now)
    assert await events.advance(t.r.app, t.s, t.inbox, row, t.r.now) == 'PENDING'
    return t, get_stripe_delivery_store(t.s.stripe_delivery_db_path)


def prepare_receipt(ledger, purchase):
    ledger.record_receipt_prepared(purchase, input_coin_id=digest(31), protocol_bundle={'test':'receipt'},
        receipt_coin_id=digest(33), receipt_puzzle_hash=digest(35))
    ledger.record_receipt_funding(purchase, bundle_id=digest(37), receipt_coin_id=digest(33),
        receipt_puzzle_hash=digest(35), fee_mojos=4, mempool_observed_at='test node')
    ledger.record_receipt_confirmed(purchase)


def deed_outputs(order):
    # Opposite ordering makes independently sorting and zipping the two lists observable.
    coins = sorted((_coin(65, 66), _coin(67, 68)), key=lambda coin:coin.name(), reverse=True)
    return tuple(replace(_expectation(i, coin, 1), deed_launcher_id=launcher)
                 for i,(coin,launcher) in enumerate(zip(coins, order.deed_launcher_ids, strict=True)))


def prepare_deeds(ledger, purchase, ids):
    args = dict(delivery_output_coin_ids=ids, treasury_output_coin_id=digest(39), signer_indices=(0, 1))
    ledger.record_delivery_prepared(purchase, protocol_bundle={'test':'delivery'}, **args)
    return args


def submit_deeds(ledger, purchase, args):
    ledger.record_delivery_submission(purchase, bundle_id=digest(41), fee_mojos=7, mempool_observed_at='test node', **args)


def finality(depth=2, *, network='testnet11', height=501):
    return DeliveryFinality(network, height, digest(height), height + depth - 1, digest(height + depth - 1), 3)


def confirmed_manifest(settings, order, outputs, proof, *, artifact=None):
    index = get_governed_output_index(settings.payment_purchase_db_path)
    index.prepare(purchase_id=order.purchase_id, artifact_hash=artifact or order.batch_hash,
        rail='stripe', delivery_kind='smartdeed', quantity=len(outputs), input_coin_ids=order.reserved_coin_ids,
        protocol_bundle_id=digest(40), outputs=outputs)
    index.bind_submission(order.purchase_id, spend_bundle_id=digest(41), input_coin_ids=order.reserved_coin_ids,
        mempool_observed_at='test node')
    index.record_confirmed(order.purchase_id, confirmation_height=proof.height, stripe_finality=proof)


@pytest.mark.asyncio
async def test_signed_event_and_owner_receipt_track_the_original_two_deeds(paid):
    t, ledger = paid
    o = t.o
    async def receipt():
        response = await read_order(t.r.app, o, t.r.token)
        assert response.status_code == 200, response.text
        result = response.json()
        assert result['vaultLauncherId'] == o.vault_launcher_id and result['deedLauncherIds'] == list(o.deed_launcher_ids)
        return result
    assert (await read_order(t.r.app, o)).status_code == 401
    assert (await read_order(t.r.app, o, t.r.token, vault=digest(303))).status_code == 403
    assert (await read_order(t.r.app, o, t.r.recovery)).status_code == 403
    assert (await read_order(t.r.app, o, t.r.token, collection=digest(300))).status_code == 404
    assert (await read_order(t.r.app, o, t.r.token, purchase=digest(301))).status_code == 404
    initial = await receipt()
    assert initial['state'] == 'PROCESSING' and initial['paymentReceived']
    assert initial['deliveryProgress'] == {'phase':'PREPARING'} and 'delivery' not in initial
    prepare_receipt(ledger, o.purchase_id)
    ledger.record_error(o.purchase_id, 'Delivery observation timed out.')
    delayed = await receipt()
    assert delayed['deliveryProgress'] == {'phase':'PREPARING','delayed':True}
    outputs = deed_outputs(o)
    ids = tuple(sorted(output.coin_id for output in outputs))
    args = prepare_deeds(ledger, o.purchase_id, ids)
    assert (await receipt())['deliveryProgress']['phase'] == 'PREPARING'
    submit_deeds(ledger, o.purchase_id, args)
    assert (await receipt())['deliveryProgress']['phase'] == 'SUBMITTED'
    ledger.observe_delivery(o.purchase_id, finality())
    confirming = await receipt()
    assert confirming['deliveryProgress']['phase'] == 'CONFIRMING' and 'delivery' not in confirming
    observation = confirming['deliveryProgress']['confirmation']
    assert (observation['height'], observation['observedHeight'], observation['required']) == (501,502,3)
    mature = finality(3)
    ledger.observe_delivery(o.purchase_id, mature)
    ledger.record_finalized(o.purchase_id, confirmation_height=mature.height, finality=mature)
    assert 'deeds' not in (await receipt())['delivery']
    confirmed_manifest(t.s, o, outputs, mature)
    delivered = await receipt()
    assert 'deliveryProgress' not in delivered and delivered['state']=='DELIVERED'
    assert delivered['delivery']['deeds'] == [
        {'launcherId':row.deed_launcher_id, 'outputCoinId':row.coin_id} for row in outputs]
    assert delivered == await receipt()
    assert t.inbox.settlement(o.purchase_id)['refunded'] == 0
    t.provider.refund_payment.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize('change', ['foreignPayment','foreignPurchase','wrongAmount','missingOperation','missingBundle','duplicateOutputs','partialFinality','differentArtifact'])
async def test_foreign_or_incomplete_evidence_cannot_complete_the_receipt(paid, monkeypatch, change):
    t,ledger=paid
    o=t.o
    from solslot_api.stripe_delivery_store import StripeDeliveryNotFound
    op=ledger.get(o.purchase_id)
    ids=tuple(row.coin_id for row in deed_outputs(o))
    if change == 'missingOperation':
        def absent(_):
            raise StripeDeliveryNotFound('Missing synthetic operation')
        monkeypatch.setattr(ledger,'get',absent)
    else:
        edits={
            'foreignPayment':dict(external_payment_id='pi_foreign'),
            'foreignPurchase':dict(purchase_id=digest(125)),
            'wrongAmount':dict(evidence={**op.evidence,'amountMinor':'1'}),
            'missingBundle':dict(state='DELIVERY_CONFIRMING',expected_delivery_output_coin_ids=ids,finality=finality()),
            'duplicateOutputs':dict(state='DELIVERY_SUBMITTED',delivery_bundle_id=digest(41),expected_delivery_output_coin_ids=(ids[0],ids[0])),
            'partialFinality':dict(state='FINALIZED',confirmation_height=501,expected_delivery_output_coin_ids=ids[:1],finality=finality(3)),
            'differentArtifact':dict(state='FINALIZED',delivery_bundle_id=digest(41),confirmation_height=501,expected_delivery_output_coin_ids=ids,finality=finality(3)),
        }
        altered=replace(op,**edits[change])
        monkeypatch.setattr(ledger,'get',lambda _:altered)
    if change=='differentArtifact':
        confirmed_manifest(t.s,o,deed_outputs(o),finality(3),artifact=digest(487))
    response=await read_order(t.r.app,o,t.r.token)
    assert response.status_code==200
    doc=response.json()
    assert doc['paymentReceived'] and 'deliveryProgress' not in doc
    if change=='differentArtifact':
        assert 'deeds' not in doc['delivery']
    else:
        assert 'delivery' not in doc


@pytest.mark.asyncio
async def test_optional_history_database_failure_keeps_paid_receipt_and_basic_stage(paid, monkeypatch):
    t,ledger=paid
    def unavailable(*_):
        raise sqlite3.OperationalError('Synthetic timing records unavailable')
    monkeypatch.setattr(ledger,'recent_delivery_seconds',unavailable)
    response=await read_order(t.r.app,t.o,t.r.token)
    assert response.status_code==200
    document=response.json()
    assert document['paymentReceived'] and document['deliveryProgress']=={'phase':'PREPARING'}


@pytest.mark.asyncio
async def test_returned_bank_receipt_preserves_only_confirmed_prior_delivery(sale):
    t=sale
    o=t.order
    original = event_for(t,'checkout.session.completed','evt_PendingBank',t.session)
    row,state=await consume(t,original)
    t.inbox.finish(row,state)
    pending=(await read_order(t.x.app,o,t.x.r.token)).json()
    assert pending['bankPayment']['status']=='PENDING' and 'deliveryProgress' not in pending
    row,state=await consume(t,succeed(t))
    assert state=='PENDING'
    ledger=get_stripe_delivery_store(t.x.s.stripe_delivery_db_path)
    prepare_receipt(ledger,o.purchase_id)
    outputs=deed_outputs(o)
    args=prepare_deeds(ledger,o.purchase_id,tuple(row.coin_id for row in outputs))
    submit_deeds(ledger,o.purchase_id,args)
    proof=finality(3)
    ledger.observe_delivery(o.purchase_id,proof)
    ledger.record_finalized(o.purchase_id,confirmation_height=proof.height,finality=proof)
    confirmed_manifest(t.x.s,o,outputs,proof)
    t.charge['disputed']=True
    dispute=dict(id='dp_Return',object='dispute',livemode=False,charge=t.charge['id'],payment_intent=t.pid,
        currency='usd',amount=o.amount_minor,status='lost',balance_transactions=[])
    t.stripe.retrieve_dispute.return_value=dispute
    _,outcome=await consume(t,event_for(t,'charge.dispute.created','evt_BankReturn',dispute))
    assert outcome=='REVIEW'
    returned=(await read_order(t.x.app,o,t.x.r.token)).json()
    assert returned['state']=='REVIEW_REQUIRED' and returned['bankPayment']['status']=='RETURNED'
    assert 'deliveryProgress' not in returned and len(returned['delivery']['deeds'])==2
    t.release.assert_not_awaited()


@pytest.mark.asyncio
async def test_estimate_uses_only_matching_recent_mature_deliveries(paid):
    t,ledger=paid
    order=t.o
    now=int(time.time())
    op=ledger.get(order.purchase_id)
    family=op.evidence['methodFamily']
    observed=replace(op,evidence={**op.evidence,'observedAt':now-10})

    def history(seed, duration, *, account=None, net=None, live=False, quantity=2, method=None, age=5):
        ended=now-age
        purchase=digest(1000+seed)
        evidence={**op.evidence,'paymentIntentId':'pi_History'+str(seed),'observedAt':ended-duration,
                  'stripeAccountId':account or order.account_id,'livemode':live,
                  'methodFamily':method if method is not None else family}
        ledger.queue(purchase_id=purchase,evidence=evidence,receipt_hash=digest(2000+seed))
        # Seed retained historical rows, without rewriting the active purchase or using a real provider.
        proof=finality(3,network=net or order.network)
        outputs=[digest(3000+seed*4+i) for i in range(quantity)]
        with ledger._connect() as db:
            db.execute('''UPDATE stripe_delivery_operations SET confirmation_height=?,chia_finality_json=?,
                   expected_delivery_output_coin_ids_json=?,updated_at=?,state='FINALIZED' WHERE purchase_id=?''',
                   (proof.height,json.dumps(proof.document()),json.dumps(outputs),ended,purchase))

    for i in range(7):
        history(i,30+i*10)
    for i,edit in enumerate(({'method':family+1},{'account':'acct_Other'},{'net':'mainnet'},
                              {'live':True},{'quantity':1},{'age':8*86400}),10):
        history(i,1000,**edit)
    assert sorted(ledger.recent_delivery_seconds(order,family,now))==list(range(30,91,10))
    assert progress.paid_delivery_progress(order,observed,ledger,now)=={'phase':'PREPARING'}
    history(7,100)
    expected={'phase':'PREPARING','estimatedRemainingSeconds':{'min':30,'max':90}}
    assert progress.paid_delivery_progress(order,observed,ledger,now)==expected
    late=replace(observed,evidence={**observed.evidence,'observedAt':now-101})
    assert progress.paid_delivery_progress(order,late,ledger,now)=={'phase':'PREPARING','delayed':True}


@pytest.mark.asyncio
async def test_block_range_requires_recent_matching_head_and_keeps_optional_rpc_failure_local(paid):
    t,ledger=paid
    order=t.o
    prepare_receipt(ledger,order.purchase_id)
    args=prepare_deeds(ledger,order.purchase_id,tuple(row.coin_id for row in deed_outputs(order)))
    submit_deeds(ledger,order.purchase_id,args)
    proof=finality()
    ledger.observe_delivery(order.purchase_id,proof)
    end=int(time.time())
    def records(height):
        age={502:0,478:480,454:1200}.get(height)
        if age is None:
            raise ValueError('unexpected synthetic height')
        return {'success':True,'block_record':{'height':height,'header_hash':digest(height),'timestamp':end-age}}
    node=AsyncMock()
    node.get_block_record_by_height.side_effect=records
    t.r.app.state.coinset=SimpleNamespace(primary=node)

    async def observed():
        response=await read_order(t.r.app,order,t.r.token)
        assert response.status_code==200
        return response.json()['deliveryProgress']['confirmation']
    assert (await observed())['estimatedRemainingSeconds']=={'min':20,'max':30}
    assert (await observed())['estimatedRemainingSeconds']=={'min':20,'max':30}
    assert node.get_block_record_by_height.await_count==3
    ledger.observe_delivery(order.purchase_id,replace(proof,peak_hash=digest(788)))
    assert 'estimatedRemainingSeconds' not in await observed()
    assert node.get_block_record_by_height.await_count>3
    # On a new observation, an unavailable sampler cannot hide the receipt.
    node.get_block_record_by_height.side_effect=TimeoutError()
    ledger.observe_delivery(order.purchase_id,replace(proof,peak_hash=digest(789)))
    assert (await observed())['observedHeight']==502
    assert 'estimatedRemainingSeconds' not in await observed()
    node.get_block_record_by_height.side_effect=records
    t.r.app.state.delivery_timing_sample=None
    end-=600
    ledger.observe_delivery(order.purchase_id,proof)
    assert 'estimatedRemainingSeconds' not in await observed()
