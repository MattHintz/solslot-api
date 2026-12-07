"""Run the post-reservation buyer HTTP service with real journals and deterministic external observations."""
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock
from urllib.parse import parse_qs

import httpx
import pytest
from solslot_api import config, mainnet_card_reconciliation as service, mainnet_card_hosted_checkout as hosted
from solslot_api.generation_storage import GenerationStorageError,connect_generation_sqlite
from solslot_api.vault_card_events import CardInbox,ALERTS,PAID
from solslot_api.vault_card_provider import VaultCardProvider,metadata
from solslot_api.vault_card_store import VaultCardStore
from .test_vault_card_mainnet_consensus import WHEN,digest,hex_id


async def rehearse(settings,intake,primary,o,tip,evidence,auth,monkeypatch,tmp_path):
    fields={**intake.model_dump(),'mainnet_card_buyer_intake_only':False,'mainnet_card_hosted_checkout_only':True,
        'mainnet_card_stripe_destination_id':'we_Synthetic','stripe_restricted_key_file':settings.stripe_restricted_key_file}
    for bad in ({'mainnet_card_buyer_intake_only':True},{'mainnet_card_stripe_destination_id':''},
                {'mainnet_card_owner_receipts_enabled':False},{'vault_card_webhook_key_file':settings.vault_card_webhook_key_file}):
        with pytest.raises(ValueError):config.Settings.model_validate({**fields,**bad})
    s=config.Settings.model_validate(fields)
    tick=WHEN+4
    monkeypatch.setattr(hosted,'time',SimpleNamespace(time=lambda:tick))
    monkeypatch.setattr(config,'get_settings',lambda:s)
    spec=importlib.util.spec_from_file_location('solslot_api._isolated_hosted',Path(service.__file__).with_name('app.py'))
    http=importlib.util.module_from_spec(spec);spec.loader.exec_module(http)
    monkeypatch.setattr(http,'create_chia_provider',lambda _:primary)
    session={}
    writes=[]
    flag={'drop':True,'callback':True,'funded':False,'payouts':True}
    def answer(r):
        assert r.url.host=='api.stripe.com'
        path=r.url.path
        if path=='/v1/account':
            return httpx.Response(200,json={'object':'account','id':o.account_id,'charges_enabled':True,
                                            'payouts_enabled':flag['payouts']})
        if path=='/v1/webhook_endpoints/we_Synthetic':
            return httpx.Response(200,json={'id':'we_Synthetic','object':'webhook_endpoint','url':hosted.CALLBACK,'livemode':True,
                                            'status':'enabled' if flag['callback'] else 'disabled','enabled_events':sorted(ALERTS|{PAID})})
        if r.method=='GET':
            if path=='/v1/checkout/sessions':
                return httpx.Response(200,json={'object':'list','data':[session] if session else [],'has_more':False})
            assert path=='/v1/checkout/sessions/cs_live_Synthetic'
            return httpx.Response(200,json=session)
        params={k:v[0] for k,v in parse_qs(r.content.decode()).items()}
        assert path=='/v1/checkout/sessions' and r.method=='POST' and r.headers['Idempotency-Key'].startswith('solslot-vault-card-checkout-')
        assert params['success_url']==params['cancel_url'] and params['success_url'].startswith('https://solslot.com/checkout/mainnet/receipt?')
        assert sum(int(v) for k,v in params.items() if k.endswith('[unit_amount]'))==o.amount_minor
        writes.append(r.headers['Idempotency-Key'])
        session.update(object='checkout.session',id='cs_live_Synthetic',mode='payment',livemode=True,currency=o.currency,
                       amount_total=o.amount_minor,client_reference_id=o.purchase_id,metadata=metadata(o),payment_method_types=['card'],
                       status='open',payment_status='unpaid',url='https://checkout.stripe.com/g/pay/cs_live_Synthetic',
                       expires_at=int(params['expires_at']),payment_intent=None)
        if flag['drop']:raise httpx.ReadTimeout('Lost response after original provider record was created',request=r)
        return httpx.Response(200,json=session)
    transport=httpx.MockTransport(answer)
    # Elsewhere in this nested test, the provider __init__ is scoped to the reconciliation transport.
    def provider(settings):
        p=hosted.CheckoutProvider(settings)
        p.transport=transport
        return p
    monkeypatch.setattr(hosted,'live_provider',provider)
    async def local_check(order,expiry):
        assert order.purchase_id==o.purchase_id and expiry<=o.expires_at-120
        return flag['funded']
    monkeypatch.setattr(hosted,'probe',local_check)
    monkeypatch.setattr(hosted,'current_evidence_unchanged',AsyncMock(return_value=True))
    async with http.lifespan(http.app):
        app=http.app
        monkeypatch.setattr(app.state.mainnet_receipt_custody,'current',AsyncMock(return_value=tip))
        native=app.state.mainnet_card_intake
        monkeypatch.setattr(native,'from_primary',AsyncMock(return_value=evidence))
        stage=AsyncMock(return_value=('CONFIRMED',120))
        monkeypatch.setattr(native,'stage',stage)
        u=f'/customer/purchases/{o.vault_launcher_id}/card/{o.collection_id}/hosted-session'
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://solslot.com') as api:
            cmd={'purchaseId':o.purchase_id,'batchHash':o.batch_hash,'intent':'checkout'}
            async def go():return await api.post(u,headers=auth,json=cmd)
            def checkout_readback():
                with service.journals(s,app.state.generation_admission):
                    return VaultCardStore(s.payment_purchase_db_path).get(o.purchase_id)
            assert (await api.get(u)).status_code==401
            assert (await api.post('/stripe/vault-card/webhook')).status_code==404
            assert (await api.post(u,headers={**auth,'Origin':'https://else.invalid'},json=cmd)).status_code==403
            assert (await api.post(u,headers=auth,json={**cmd,'batchHash':hex_id(digest('wrong'))})).status_code==409
            assert (await go()).json()['state']=='AWAITING_RESERVATION'
            with service.journals(s,app.state.generation_admission):
                with pytest.raises(GenerationStorageError):connect_generation_sqlite(s.stripe_delivery_db_path)
                inbox=CardInbox(s.payment_purchase_db_path)
                with VaultCardStore(s.payment_purchase_db_path).db() as db:
                    db.execute("UPDATE payment_purchases SET inventory_state='CONFIRMED', inventory_confirmation_height=120 WHERE purchase_id=?",(o.purchase_id,))
                hosted.mark_receiver_ready(settings,inbox,tick-60)
            assert (await go()).json()['paymentAvailable'] is False
            with service.journals(s,app.state.generation_admission):hosted.mark_receiver_ready(settings,inbox,tick)
            assert (await go()).json()['paymentAvailable'] is False
            from solslot_api.mainnet_card_refunds import heartbeat
            with service.journals(s,app.state.generation_admission):heartbeat(inbox,s,tick,record=True)
            flag.update(funded=True,callback=False)
            assert (await go()).json()['paymentAvailable'] is False
            flag['callback']=True
            flag['payouts']=False
            assert (await go()).json()['paymentAvailable'] is False
            assert not writes and checkout_readback().session_id is None
            flag['payouts']=True
            stage.return_value=('PENDING',None)
            assert (await go()).status_code==409
            stage.return_value=('CONFIRMED',120)
            review=await api.get(u,headers=auth)
            assert review.status_code==200,review.text
            r=review.json()
            assert r['state']=='READY' and r['paymentAvailable'] and r['reservationConfirmed'] and 'checkoutUrl' not in r
            assert not writes and checkout_readback().session_id is None
            assert (await go()).status_code==503
            assert len(writes)==1 and checkout_readback().session_id is None
            flag.update(payouts=False,drop=False)
            accepted=dict(session)
            session.clear()
            assert (await go()).status_code==503
            assert len(writes)==1 and checkout_readback().session_id is None
            session.update(accepted)
            re=await go()
            assert re.status_code==200,re.text
            opened=re.json()
            assert (opened['state'],opened['checkoutUrl'],len(writes))==('CHECKOUT_OPEN',session['url'],1)
            assert re.headers['x-solslot-generation-id']==s.deployment_generation_id and re.headers['x-solslot-vault-destination']==o.destination_puzzle_hash
            assert re.headers['cache-control'].find('no-store')>=0 and 'cookie' in re.headers['vary'].lower()
            assert checkout_readback().session_id==session['id']
            again=await api.get(u,headers=auth)
            assert again.json()['state']=='CHECKOUT_OPEN' and 'checkoutUrl' not in again.json()
            assert (await go()).json()==opened and len(writes)==1
            session['amount_total']-=1
            assert (await go()).status_code==503 and len(writes)==1
            # Retain only synthetic, public contract values for web integration.
            (tmp_path/'hosted-contract-synthetic.json').write_text(json.dumps({'get':r,'post':opened},indent=2))
