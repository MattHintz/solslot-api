from dataclasses import replace
from hashlib import sha256
import json
from types import SimpleNamespace
import pytest
from solslot_api import vault_card_native as native, vault_card_provider as provider, vault_card_events as events
from .test_vault_card_checkout import setup


def separate_case(tmp_path, monkeypatch):
    case = setup(tmp_path,monkeypatch)
    last = case.scope['validFrom'] + 7200
    doc = dict(case.scope, schemaVersion='solslot.vault-card-release.v3', senderSourceCommit=native.R3_SENDER,
               paymentExpiresAt=last, expiresAt=last+14400)
    raw = json.dumps(doc,sort_keys=True,separators=(',',':')).encode()
    digest = '0x'+sha256(raw).hexdigest()
    monkeypatch.setattr(native,'EASTMORELAND_SEPARATE_CARD_RELEASE',digest)
    case.release_file.write_bytes(raw)
    case.s.vault_card_release_sha256=digest
    case.n=native.VaultCardNative.configured(case.s)
    return case


@pytest.mark.asyncio
async def test_validator_independently_requires_one_paid_session_and_its_saved_deadlines(tmp_path,monkeypatch):
    import httpx
    from solslot_puzzles.payment_artifacts_v3 import stripe_settlement_evidence_to_json
    from solslot_api import validator_service as validator

    x=separate_case(tmp_path,monkeypatch)
    original=(await x.n.reconstruct(x.r.customers,x.r.snapshot)).order
    o=replace(original,session_id='cs_test_CardWindow',payment_intent_id='pi_Card123',session_expires_at=original.payment_expires_at)
    paid_at=o.payment_expires_at-1
    pid='pi_Card123'
    charge=dict(id='ch_Card123',livemode=False,currency='usd',payment_intent=pid,paid=True,captured=True,status='succeeded',
                amount_captured=o.amount_minor,amount=o.amount_minor,refunded=False,amount_refunded=0,disputed=False,
                payment_method_details=dict(type='card',card=dict(funding='credit')))
    intent=dict(id=pid,livemode=False,created=paid_at-10,status='succeeded',currency='usd',amount=o.amount_minor,
                amount_received=o.amount_minor,metadata=provider.metadata(o),latest_charge=charge)
    event=dict(id='evt_Card123',type=events.PAID,created=paid_at,livemode=False,data={'object':{'id':pid}})
    session=dict(id=o.session_id,object='checkout.session',status='complete',payment_status='paid',payment_intent=pid,mode='payment',
                 livemode=False,currency='usd',amount_total=o.amount_minor,client_reference_id=o.purchase_id,metadata=provider.metadata(o),
                 expires_at=o.payment_expires_at,payment_method_types=['card'])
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
    for observed in (o.payment_expires_at,o.payment_expires_at+1):
        event['created']=observed
        exact=events.payment_evidence(o,intent,session,event,o.payment_expires_at+60)
        late_claim=SimpleNamespace(stripe_evidence=stripe_settlement_evidence_to_json(exact),purchase_artifact=o.batch)
        with pytest.raises(validator.ValidatorEvidenceError,match='Card payment did not settle in the original Session window'):
            validator._verify_stripe_provider_evidence(x.s,late_claim,current_order=o)
    event['created']=o.payment_expires_at
    with pytest.raises(validator.ValidatorEvidenceError):
        validator._verify_stripe_provider_evidence(x.s,claim,current_order=o)
    event['created']=paid_at
    monkeypatch.setattr(validator,'time',SimpleNamespace(time=lambda:o.expires_at))
    with pytest.raises(validator.ValidatorEvidenceError):
        validator._verify_stripe_provider_evidence(x.s,claim,current_order=o)
