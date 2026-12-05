"""Exercise the real V6 reservation/return evidence against the original card refund."""
from types import SimpleNamespace

import httpx
import pytest

from solslot_api import mainnet_card_refunds as refunds
from solslot_api.inventory_recovery import hx
from solslot_api.payment_purchase_store import PaymentPurchaseConflict
from solslot_api.inventory_timeout_submission import advance_inventory_timeout
from solslot_api.vault_card_events import PAID,CardInbox,advance,card_status
from solslot_api.vault_card_provider import metadata,EvidenceMismatch
from solslot_api.vault_card_settlement import current_card_artifact,card_return_binding
from solslot_api.vault_card_store import VaultCardStore
from solslot_api.vault_stripe_protection import ReturnSubmitter,bound
from tests.test_inventory_timeout_recovery import record
from tests.test_mainnet_card_refunds import harness
from tests.test_mainnet_card_reservation_recovery import run
from tests.test_mainnet_card_validator_reader import order,env,SESSION,INTENT,EVENT,WHEN


@pytest.mark.asyncio
async def test_post_expiry_card_only_refunds_after_both_deeds_return(run,env,tmp_path,monkeypatch):
    import json
    c=run
    orders=VaultCardStore(c.store.path)
    orders.begin_dispatch(c.order,{'expires_at':str(env.order.session_expires_at)},now=WHEN-1)
    o=orders.bind_session(c.order.purchase_id,SESSION,INTENT)
    env.order=o
    env.docs['/v1/payment_intents/'+INTENT]['metadata']=metadata(o)
    env.docs['/v1/checkout/sessions/'+SESSION].update(metadata=metadata(o),client_reference_id=o.purchase_id,expires_at=o.session_expires_at)
    inbox=CardInbox(c.s.payment_purchase_db_path)
    x=await harness(env,tmp_path,inbox=inbox)
    inbox.receive((EVENT,PAID,INTENT,o.purchase_id,INTENT))
    paid=inbox.paid(o,EVENT,json.loads(x.paid['evidence']),INTENT)
    c.funds.cards.payment(bound(o),INTENT)
    app=SimpleNamespace(state=SimpleNamespace(settings=c.s,generation_admission=c.admission,mainnet_card_funding=c.funds))
    now=o.expires_at+2
    assert not await refunds.confirm_return(app,c.s,inbox,o,paid,now)
    c.funds.cards.transition(o.purchase_id,INTENT,{'PAID'},'RETURNING')
    for tr,ret in zip(c.reserves,c.returns,strict=True):
        c.node.records[hx(tr.reserved_coin.name())]=record(tr.reserved_coin,101,104)
        c.node.records[hx(ret.next_coin.name())]=record(ret.next_coin,104)
        c.node.spends[(hx(tr.reserved_coin.name()),104)]=ret.spend.to_json_dict()
    c.node.time=now
    row=c.funds.cards.get(o.purchase_id)
    recovery=await advance_inventory_timeout(store=c.store,node=c.node,submitter=ReturnSubmitter(c.worker,row),
        purchase_id=o.purchase_id,network='mainnet',release_binding=card_return_binding(o,current_card_artifact(c.s,o),'production-alpha'),
        authorize=lambda:None)
    c.funds.cards.transition(o.purchase_id,INTENT,{'RETURNING'},'RETURNED',recovery['releaseEvidence'])
    c.s.mainnet_card_reconciliation_only=True
    c.s.mainnet_card_refund_only=True
    c.s.mainnet_card_buyer_intake_only=False
    c.s.mainnet_card_hosted_checkout_only=False
    # One missing returned output makes the refund ineligible despite the local release.
    child=c.returns[1].next_coin
    del c.node.records[hx(child.name())]
    with pytest.raises(PaymentPurchaseConflict,match="chain record"):
        await refunds.confirm_return(app,c.s,inbox,o,paid,now)
    assert not x.writes
    # A later resale does not undo the original confirmed return.
    c.node.records[hx(child.name())]=record(child,104,106)
    monkeypatch.setattr(refunds,'RefundProvider',lambda s,*,inbox: x.start())
    monkeypatch.setattr(refunds,'time',SimpleNamespace(time=lambda:now))
    x.state['lose']=True
    with pytest.raises(httpx.ReadTimeout):
        await refunds.poll_refund(app,c.s)
    assert len(x.writes)==1 and not inbox.settlement(o.purchase_id)['refunded']
    # A refund object can update before the charge. Do not mark the buyer refunded yet.
    charge=env.docs['/v1/payment_intents/'+INTENT]['latest_charge']
    charge.update(refunded=False,amount_refunded=0)
    await refunds.poll_refund(app,c.s)
    assert not inbox.settlement(o.purchase_id)['refunded'] and len(x.writes)==1
    charge.update(refunded=True,amount_refunded=o.amount_minor)
    await refunds.poll_refund(app,c.s)
    assert inbox.settlement(o.purchase_id)['refunded'] and c.funds.cards.get(o.purchase_id)['state']=='REFUNDED'
    await refunds.poll_refund(app,c.s)
    assert len(x.writes)==1
    # An authentic later failure for an already known refund still stops the order.
    from types import SimpleNamespace as NS
    app.state.vault_card_checkout=NS(provider=x.start())
    inbox.finish(inbox.claim(now),'DONE')
    def alert(id,kind):
        env.docs['/v1/events/'+id]={'id':id,'type':kind,'livemode':True,'data':{'object':dict(x.refunds[0],status='failed')}}
        inbox.receive((id,kind,'re_Synthetic1',o.purchase_id,INTENT))
        return inbox.claim(now)
    row=alert('evt_RefundFailed','refund.failed')
    with pytest.raises(EvidenceMismatch,match='failed or canceled'):
        await advance(app,c.s,inbox,row,now+1)
    inbox.finish(row,'REVIEW','Refund requires reconciliation')
    assert card_status(app,c.s,o)=='REVIEW_REQUIRED' and len(x.writes)==1
