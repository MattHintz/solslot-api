import time
from types import SimpleNamespace

import pytest
from solslot_puzzles.payment_artifacts_v3 import purchase_artifact_v3_to_json, stripe_settlement_evidence_to_json
from solslot_api import protocol_artifacts, validator_service
from solslot_api.vault_card_provider import metadata
from tests.test_validator_stripe_evidence import _settings, _purchase_and_evidence, _StripeClient


@pytest.mark.parametrize("method", [None, "us_bank_account"])
def test_two_provider_verifiers_check_actual_bank_charge_and_scoped_session(monkeypatch,tmp_path,method):
    now=int(time.time())
    settings=_settings(tmp_path)
    purchase,e=_purchase_and_evidence(now)
    p=purchase_artifact_v3_to_json(purchase)
    order=SimpleNamespace(purchase_id=p['purchaseId'],batch_hash=p['artifactHash'],generation_id='g',collection_id='c',
        vault_launcher_id='v',destination_puzzle_hash='d',deed_launcher_ids=['l1','l2'],network='testnet11',
        bank_payment_configuration='pmc_Original',bank_checkout_method=method,session_id='cs_test_Held',account_id=e.stripe_account_id,
        amount_minor=e.amount_minor,currency='usd',mode='test')
    md=metadata(order)
    charge={'id':'ch_Original','status':'succeeded','amount':e.amount_minor,'paid':True,'currency':'usd','livemode':False,
            'payment_intent':e.payment_intent_id,'payment_method_details':{'type':'us_bank_account'},
            'refunded':False,'disputed':False,'amount_refunded':0}
    intent={'id':e.payment_intent_id,'livemode':False,'status':'succeeded','created':now-10,'currency':'usd',
            'amount':e.amount_minor,'amount_received':e.amount_minor,'latest_charge':charge,'metadata':md}
    obj={'id':e.payment_intent_id,'latest_charge':charge['id']}
    event={'id':e.event_id,'type':'payment_intent.succeeded','livemode':False,'account':e.stripe_account_id,'data':{'object':obj}}
    ss={'object':'checkout.session','id':order.session_id,'payment_intent':e.payment_intent_id,'client_reference_id':order.purchase_id,
        'mode':'payment','status':'complete','payment_status':'paid','currency':'usd','amount_total':e.amount_minor,'livemode':False,
        'metadata':md,'payment_method_types':['us_bank_account'],
        'payment_method_configuration_details':None if method else {'id':'pmc_Original'}}
    responses={f'/v1/payment_intents/{e.payment_intent_id}':intent,f'/v1/events/{e.event_id}':event,
               '/v1/checkout/sessions':{'has_more':False,'data':[ss]}}
    monkeypatch.setattr(_StripeClient,'responses',responses)
    monkeypatch.setattr(validator_service.httpx,'Client',_StripeClient)
    monkeypatch.setattr(validator_service,'load_stripe_restricted_key',lambda *a,**k:'fixture')
    monkeypatch.setattr(protocol_artifacts,'_stripe_restricted_key',lambda *a,**k:'fixture')
    claim=SimpleNamespace(purchase_artifact=p,stripe_evidence=stripe_settlement_evidence_to_json(e))
    def private():
        validator_service._verify_stripe_provider_evidence(settings,claim,current_order=order)
    def public():
        protocol_artifacts._verify_stripe_provider_evidence(settings,purchase,e)
    private();public()
    for field,bad in [('status','pending'),('paid',False),('disputed',True),('payment_intent','pi_Other'),('amount',1),
                      ('payment_method_details',{'type':'link'}),('payment_method_details',{'type':'card'})]:
        old=charge[field];charge[field]=bad
        for verify in [private,public]:
            with pytest.raises((ValueError,validator_service.ValidatorEvidenceError)):verify()
        charge[field]=old
    obj['latest_charge']='ch_Another'
    for verify in [private,public]:
        with pytest.raises((ValueError,validator_service.ValidatorEvidenceError)):verify()
    obj['latest_charge']=charge['id']
    ss['payment_method_types'].append('card')
    with pytest.raises(validator_service.ValidatorEvidenceError):private()
    ss['payment_method_types'].remove('card')
    ss['payment_method_configuration_details']={'id':'pmc_Other'}
    with pytest.raises(validator_service.ValidatorEvidenceError):private()
