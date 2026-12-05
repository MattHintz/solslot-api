"""Original Stripe refund recovery with synthetic provider and durable payment receipts."""
import json
from types import SimpleNamespace

import httpx
import pytest

from solslot_api.mainnet_card_refunds import RefundProvider,heartbeat
from solslot_api.vault_card_events import CardInbox
from solslot_api.vault_card_recovery import recover_refund
from solslot_puzzles.payment_artifacts_v3 import stripe_settlement_evidence_to_json
from .test_mainnet_card_validator_reader import order,env,CHARGE,INTENT,EVENT


async def harness(env,tmp_path,*,inbox=None):
    o=env.order
    evidence=stripe_settlement_evidence_to_json(await env.observe(o))
    paid={'payment_id':INTENT,'event_id':EVENT,'evidence':json.dumps(evidence),'refund_id':None,'refunded':0}
    if inbox is None:inbox=CardInbox(str(tmp_path/'order.db'))
    refunds=[]; writes=[]; state={'lose':False}
    def answer(request):
        path=request.url.path
        if request.method=='POST':
            assert path=='/v1/refunds'
            writes.append(request.headers['Idempotency-Key'])
            refunds.append(dict(object='refund',id='re_Synthetic1',charge=CHARGE,amount=o.amount_minor,
                                payment_intent=INTENT,currency=o.currency,status='succeeded',
                                metadata={'rail':'solslot_vault_card','purchase_id':o.purchase_id}))
            charge=env.docs['/v1/payment_intents/'+INTENT]['latest_charge']
            charge.update(refunded=True,amount_refunded=o.amount_minor)
            if state['lose']:raise httpx.ReadTimeout('response lost',request=request)
            return httpx.Response(200,json=refunds[0])
        if path=='/v1/refunds':
            assert request.url.params['payment_intent']==INTENT
            return httpx.Response(200,json={'object':'list','has_more':False,'data':refunds})
        if path=='/v1/refunds/re_Synthetic1':
            return httpx.Response(200,json=refunds[0])
        return httpx.Response(200,json=env.docs[path])
    def start():
        return RefundProvider(env.profile,inbox=inbox,transport=httpx.MockTransport(answer))
    return SimpleNamespace(**locals())


@pytest.mark.asyncio
async def test_retried_refund_attaches_original_no_second_write(env,tmp_path):
    x=await harness(env,tmp_path)
    p=x.start()
    await p.check_original(x.o,x.paid,x.o.expires_at+1)
    assert await recover_refund(p,x.o,INTENT) is None
    x.state['lose']=True
    with pytest.raises(httpx.ReadTimeout): await p.refund_payment(x.o,INTENT)
    # A new process has only the original order/settlement and the persisted dispatch.
    p=x.start()
    await p.check_original(x.o,x.paid,x.o.expires_at+3)
    refund=await recover_refund(p,x.o,INTENT)
    assert refund['id']=='re_Synthetic1' and refund['amount']==x.o.amount_minor and len(x.writes)==1
    x.paid['refund_id']=refund['id']
    await p.check_original(x.o,x.paid,x.o.expires_at+4)
    assert (await p.retrieve_refund(refund['id']))==refund
    with pytest.raises(ValueError): await p.refund_payment(x.o,INTENT)
    assert len(x.writes)==1


@pytest.mark.asyncio
@pytest.mark.parametrize('wrong',['other refund','missing refund','partial','disputed','charge','currency','duplicate refunds','different event','old dispatch','no authority'])
async def test_conflicting_money_never_writes(env,tmp_path,wrong):
    x=await harness(env,tmp_path);o=x.o;p=x.start()
    await p.check_original(o,x.paid,o.expires_at+1)
    ch=env.docs['/v1/payment_intents/'+INTENT]['latest_charge']
    if wrong in ('other refund','duplicate refunds'):
        x.refunds.append(dict(id='re_Original',object='refund',charge=CHARGE,amount=o.amount_minor,payment_intent=INTENT,
                              currency=o.currency,status='succeeded',metadata={'rail':'solslot_vault_card','purchase_id':o.purchase_id}))
        if wrong=='other refund':x.refunds[0]['charge']='ch_Other'
        else:x.refunds.append(x.refunds[0].copy())
    if wrong=='missing refund':ch.update(refunded=True,amount_refunded=o.amount_minor)
    if wrong=='partial':ch['amount_refunded']=1
    if wrong=='disputed':ch['disputed']=True
    if wrong=='currency':ch['currency']='cad'
    if wrong=='charge':ch['id']='ch_Other'
    if wrong=='different event':x.paid['evidence']='{}'
    if wrong=='no authority':
        with pytest.raises(ValueError):await p._api('POST','/v1/transfers',data={})
    elif wrong=='old dispatch':
        with x.inbox.connect() as db:
            db.execute('CREATE TABLE mainnet_card_refund_dispatch(purchase TEXT PRIMARY KEY,payment TEXT UNIQUE,first_at INTEGER)')
            db.execute('INSERT INTO mainnet_card_refund_dispatch VALUES(?,?,?)',(o.purchase_id,INTENT,o.expires_at-24*3600))
        with pytest.raises(ValueError): await p.refund_payment(o,INTENT)
    else:
        with pytest.raises(ValueError):await p.check_original(o,x.paid,o.expires_at+5)
    assert not x.writes


def test_heartbeat_is_scoped_to_original_release_and_expires(tmp_path):
    inbox=CardInbox(str(tmp_path/'db'));s=SimpleNamespace(deployment_generation_id='generation',stripe_account_id='account',vault_card_release_sha256='release')
    assert not heartbeat(inbox,s,100)
    assert heartbeat(inbox,s,100,record=True)
    assert heartbeat(inbox,s,145) and not heartbeat(inbox,s,146) and not heartbeat(inbox,s,99)
    s.vault_card_release_sha256='other'
    assert not heartbeat(inbox,s,100)
