"""Signed synthetic Stripe notifications, restarted SQLite journals and two individually confirmed deeds."""
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
import hmac
import json
import secrets

import httpx
import pytest
from fastapi import FastAPI

from solslot_api import mainnet_card_validator_reader as reader
from solslot_api import vault_card_events as events
from solslot_api import vault_stripe_protection as protection
from solslot_api.config import get_settings
from solslot_api.stripe_delivery_store import get_stripe_delivery_store, StripeDeliveryNotFound
from solslot_api.vault_card_store import VaultCardStore
from solslot_api.vault_card_provider import metadata, VaultCardProvider
from .test_mainnet_card_validator_reader import ACCOUNT, ANCHOR, EVENT, GENERATION, INTENT, SESSION, WHEN, env, order
from .test_vault_card_progress import confirmed_manifest, deed_outputs, finality, prepare_receipt, prepare_deeds, submit_deeds


@pytest.fixture
def flow(tmp_path, env, monkeypatch):
    webhook_key = tmp_path / 'webhook'
    webhook_key.write_text('whsec_' + secrets.token_hex(24))
    webhook_key.chmod(0o600)
    s = SimpleNamespace(network='mainnet', stripe_mode='live', stripe_account_id=ACCOUNT,
        deployment_generation_id=GENERATION, generation_chain_anchor_hash=ANCHOR,
        stripe_restricted_key_file=str(env.key), stripe_api_url='https://api.stripe.com',
        vault_card_webhook_key_file=str(webhook_key), payment_purchase_db_path=str(tmp_path/'orders.sqlite'),
        stripe_delivery_db_path=str(tmp_path/'deliver.sqlite'))
    o = env.order
    def save():
        store = VaultCardStore(s.payment_purchase_db_path)
        store.save(o)
        store.begin_dispatch(o, {'expires_at': str(o.session_expires_at)}, now=WHEN-10)
        store.bind_session(o.purchase_id, SESSION)
        events.get_payment_purchase_store(s.payment_purchase_db_path).save(
            purchase_intent_id=o.purchase_id, rail='stripe', offer_artifact_hash=o.batch_hash,
            offer_artifact={'batchHash':o.batch_hash}, purchase_artifact=o.batch, created_at=WHEN)
    app = FastAPI()
    app.include_router(events.router)
    app.dependency_overrides[get_settings] = lambda:s
    host_key = reader._ReadOnlyProvider.__init__
    def init(self, profile, *, transport=None):
        assert transport is None  # Production never accepts a URL or transport from the notice.
        host_key(self,profile,transport=env.transport)
    monkeypatch.setattr(reader._ReadOnlyProvider, '__init__',init)
    provider = VaultCardProvider(s,transport=env.transport)
    app.state.vault_card_checkout = SimpleNamespace(provider=provider)
    app.state.stripe_delivery_worker = SimpleNamespace(notify_new_payment=Mock())
    monkeypatch.setattr(protection,'bind_card_payment',Mock())
    no_refund=AsyncMock(side_effect=AssertionError('unexpected refund preparation'))
    monkeypatch.setattr(protection,'prepare_card_refund',no_refund)
    from chia_rs import AugSchemeMPL
    keys=tuple(bytes(AugSchemeMPL.key_gen(secrets.token_bytes(32)).get_g1()) for _ in range(3))
    monkeypatch.setattr(events,'configured_validator_pubkeys',lambda _:keys)
    inbox=events.CardInbox(s.payment_purchase_db_path)
    notice = env.docs['/v1/events/'+EVENT]
    notice['data']['object']['metadata'] = metadata(o)
    async def send(valid=True):
        body=json.dumps(notice,separators=(',',':')).encode()
        now=int(events.time.time())
        mac=hmac.digest(webhook_key.read_bytes(),str(now).encode()+b'.'+body,'sha256').hex()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://buyer.invalid') as cli:
            return await cli.post('/stripe/vault-card/webhook',content=body,
                                  headers={'Stripe-Signature':f't={now},v1={mac if valid else "0"*64}'})
    return SimpleNamespace(**locals())


@pytest.mark.asyncio
@pytest.mark.parametrize('wrong_deed',[True,False])
async def test_notified_original_session_to_existing_delivery_queue_and_exact_deeds(flow, wrong_deed):
    t=flow; o=t.o
    t.save()
    assert (await t.send(False)).status_code==401 and t.inbox.claim(WHEN+5) is None
    assert (await t.send()).status_code==(await t.send()).status_code==200
    row=t.inbox.claim(WHEN+5)
    assert t.inbox.claim(WHEN+5) is None
    assert await events.advance(t.app,t.s,t.inbox,row,WHEN+5)=='PENDING'
    ledger=get_stripe_delivery_store(t.s.stripe_delivery_db_path)
    first=ledger.get(o.purchase_id)
    assert t.env.calls[0]=='/v1/account' and set(t.env.calls[1:])=={
        '/v1/events/'+EVENT,'/v1/checkout/sessions/'+SESSION,'/v1/payment_intents/'+INTENT}
    assert first.state=='PAYMENT_VERIFIED' and first.evidence['eventId']==EVENT and first.evidence['livemode']
    assert VaultCardStore(t.s.payment_purchase_db_path).get(o.purchase_id).payment_intent_id==INTENT
    restarted=events.CardInbox(t.s.payment_purchase_db_path)
    assert await events.advance(t.app,t.s,restarted,row,WHEN+10)=='PENDING'
    second=ledger.get(o.purchase_id)
    assert (second.receipt_hash,second.evidence)==(first.receipt_hash,first.evidence)
    assert t.app.state.stripe_delivery_worker.notify_new_payment.call_args.args[0].purchase_id==o.purchase_id
    prepare_receipt(ledger,o.purchase_id)
    outputs=deed_outputs(o)
    ids=tuple(v.coin_id for v in outputs)
    args=prepare_deeds(ledger,o.purchase_id,ids)
    submit_deeds(ledger,o.purchase_id,args)
    proof=finality(3,network='mainnet')
    ledger.observe_delivery(o.purchase_id,proof)
    ledger.record_finalized(o.purchase_id,confirmation_height=proof.height,finality=proof)
    assert events.card_status(t.app,t.s,o)=='PROCESSING'
    assert await events.advance(t.app,t.s,restarted,row,o.expires_at+5)=='PENDING'
    if wrong_deed:
        outputs=(outputs[0],replace(outputs[1],deed_launcher_id='0x'+'45'*32))
    confirmed_manifest(t.s,o,outputs,proof)
    assert events.card_status(t.app,t.s,o)==('PROCESSING' if wrong_deed else 'DELIVERED')
    assert await events.advance(t.app,t.s,restarted,row,o.expires_at+6)==('PENDING' if wrong_deed else 'DONE')
    t.no_refund.assert_not_awaited()


@pytest.mark.asyncio
async def test_recovery_retries_signed_missing_purchase_but_acknowledges_unrelated_notice(flow):
    t=flow
    assert (await t.send()).status_code==503 and t.inbox.claim(WHEN+5) is None
    t.notice['data']['object']['metadata']['rail']='unrelated'
    assert (await t.send()).status_code==200 and t.inbox.claim(WHEN+5) is None
    assert t.env.calls==[]


@pytest.mark.asyncio
@pytest.mark.parametrize('change',['wrong-charge','generation','wrong-anchor','changed-vault','disputed','wrong-network'])
async def test_changed_evidence_does_not_bind_intent_or_queue(flow,change):
    t=flow
    t.save()
    if change=='wrong-anchor':
        t.s.generation_chain_anchor_hash='0x'+'34'*32
        assert (await t.send()).status_code==409 and t.inbox.claim(WHEN+5) is None
        return
    assert (await t.send()).status_code==200
    row=t.inbox.claim(WHEN+5)
    if change=='wrong-charge': t.notice['data']['object']['latest_charge']='ch_other'
    if change=='generation': t.s.deployment_generation_id='0x'+'56'*32
    if change=='changed-vault': t.env.docs['/v1/payment_intents/'+INTENT]['metadata']['vault_launcher_id']='0x'+'78'*32
    if change=='disputed': t.env.docs['/v1/payment_intents/'+INTENT]['latest_charge']['disputed']=True
    if change=='wrong-network': t.s.network='testnet11'
    with pytest.raises(ValueError):
        await events.advance(t.app,t.s,t.inbox,row,WHEN+5)
    assert t.inbox.settlement(t.o.purchase_id) is None
    assert VaultCardStore(t.s.payment_purchase_db_path).get(t.o.purchase_id).payment_intent_id is None
    with pytest.raises(StripeDeliveryNotFound):
        get_stripe_delivery_store(t.s.stripe_delivery_db_path).get(t.o.purchase_id)
    t.app.state.stripe_delivery_worker.notify_new_payment.assert_not_called()


@pytest.mark.asyncio
async def test_crash_between_durable_payment_and_queue_rechecks_charge(flow,monkeypatch):
    t=flow
    t.save()
    assert (await t.send()).status_code==200
    row=t.inbox.claim(WHEN+5)
    real_queue=events.queue_delivery
    monkeypatch.setattr(events,'queue_delivery',Mock(side_effect=OSError('worker interrupted')))
    with pytest.raises(OSError):
        await events.advance(t.app,t.s,t.inbox,row,WHEN+5)
    assert t.inbox.settlement(t.o.purchase_id)['event_id']==EVENT
    monkeypatch.setattr(events,'queue_delivery',real_queue)
    t.env.docs['/v1/payment_intents/'+INTENT]['latest_charge']['refunded']=True
    with pytest.raises(events.EvidenceMismatch):
        await events.advance(t.app,t.s,events.CardInbox(t.s.payment_purchase_db_path),row,WHEN+6)
    t.app.state.stripe_delivery_worker.notify_new_payment.assert_not_called()
    with pytest.raises(StripeDeliveryNotFound):
        get_stripe_delivery_store(t.s.stripe_delivery_db_path).get(t.o.purchase_id)
