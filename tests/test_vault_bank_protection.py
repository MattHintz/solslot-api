import json
import time
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from chia_rs import Coin
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64
from solslot_puzzles.payment_artifacts_v3 import (
    purchase_artifact_v3_to_json, stripe_settlement_evidence_to_json,
)
from solslot_api import protocol_artifacts, validator_service, vault_bank_policy as bank, vault_stripe_protection as cover
from solslot_api.protocol_funding_store import ProtocolFundingStore
from solslot_api.vault_card_funding_store import ROLES, hx
from solslot_api.vault_card_native import VaultCardRelease
from solslot_api.vault_card_provider import metadata
from tests.test_validator_stripe_evidence import _settings, _purchase_and_evidence, _StripeClient
from tests.test_vault_card_sender_release import scope_doc as card_scope_doc


@pytest.fixture
def scope_doc(card_scope_doc, monkeypatch):
    from hashlib import sha256
    from solslot_api import vault_card_native as native
    subset = {k:v for k,v in card_scope_doc.items() if k not in {'validFrom','expiresAt','senderSourceCommit',
        'deedLauncherIds','originalCoinIds','authorizationNonce','batchNonce'}}
    monkeypatch.setattr(native,'R3_BANK_COLLECTION_SCOPE',sha256(json.dumps(subset,sort_keys=True,separators=(',',':')).encode()).hexdigest())
    return card_scope_doc


def bank_scope(doc):
    return dict(doc, schemaVersion='solslot.vault-bank-release.v1',bankPaymentConfiguration='pmc_TestAB',
                expiresAt=doc['validFrom']+bank.CHECKOUT_WINDOW_SECONDS+bank.BANK_COVERAGE_SECONDS)


def scoped_order(s):
    return SimpleNamespace(bank_payment_configuration=s.bankPaymentConfiguration, bank_checkout_method=s.bank_checkout_method,
        network=s.network, mode=s.mode,
        account_id=s.accountId, generation_id=s.generationId, generation_anchor_hash=s.generationAnchorHash,
        vault_launcher_id=s.vaultLauncherId,collection_id=s.collectionId,original_coin_ids=s.originalCoinIds,
        deed_launcher_ids=s.deedLauncherIds,expires_at=s.expiresAt,session_id='cs_test_Original',payment_intent_id='pi_Original',
        purchase_id='purchase',currency='usd')


@pytest.mark.parametrize("version", ["solslot.vault-bank-release.v1", "solslot.vault-bank-release.v2"])
def test_original_scope_and_signed_bank_boundary(scope_doc, version):
    card = VaultCardRelease(**scope_doc)
    assert card.expiresAt-card.validFrom == 7200
    assert not bank.bank_window(card, scoped_order(card), now=1000,session_expires_at=2000)
    doc = dict(bank_scope(scope_doc), schemaVersion=version)
    scope = VaultCardRelease(**doc)
    order = scoped_order(scope)
    now=scope.validFrom
    last=now+bank.CHECKOUT_WINDOW_SECONDS
    assert bank.bank_window(scope, order, now=now,session_expires_at=last)
    other_method = "us_bank_account" if order.bank_checkout_method is None else None
    assert not bank.bank_window(scope, SimpleNamespace(**(vars(order) | {"bank_checkout_method": other_method})),
                                now=now, session_expires_at=last)
    assert not bank.bank_window(scope, order, now=now+1,session_expires_at=last+1)
    order.original_coin_ids=order.original_coin_ids[::-1]
    assert not bank.bank_window(scope,order,now=now,session_expires_at=last)
    for bad in ({'schemaVersion':'solslot.vault-card-release.v2'}, {'bankPaymentConfiguration':None},
                {'accountId':'acct_Changed'}, {'senderSourceCommit':None},{'expiresAt':now+7200},
                {'expiresAt':doc['expiresAt']+1}, {'network':'mainnet','mode':'live'}):
        with pytest.raises(ValueError):
            VaultCardRelease(**{**doc,**bad})


def bank_event(order, status='FAILED', **changes):
    return dict(dict(status=status, updatedAt=125, purchaseId=order.purchase_id,generationId=order.generation_id,
        sessionId=order.session_id,paymentIntentId=order.payment_intent_id,accountId=order.account_id,
        mode=order.mode,paymentMethod='us_bank_account',chargeId='ch_Original'),**changes)


@pytest.mark.parametrize('change',[{'status':'PENDING'},{'status':'SETTLED'},{'accountId':'acct_Other'},
    {'purchaseId':'other'},{'generationId':'other'},{'sessionId':'other'},{'mode':'live'},
    {'paymentIntentId':'pi_Other'},{'paymentMethod':'link'},{'chargeId':None},{'updatedAt':301}])
def test_failure_evidence_is_original_and_authenticated(scope_doc,change):
    order=scoped_order(VaultCardRelease(**bank_scope(scope_doc)))
    with pytest.raises(ValueError):
        bank.require_bank_evidence(order,bank_event(order,**change),{'FAILED','RETURNED'},now=300)


def funding(tmp_path,scope_doc):
    s=VaultCardRelease(**bank_scope(scope_doc))
    order=scoped_order(s)
    till=bytes32(b't'*32)
    def coin(i):
        return Coin(bytes32(i.to_bytes(32,'big')),till,uint64(10))
    funds=ProtocolFundingStore(str(tmp_path/'bank.sqlite'))
    fees={r:coin(i) for i,r in enumerate(ROLES,1)}
    reserve=[coin(7),coin(8)]
    binding={'purchase_id':order.purchase_id,'bank_payment_configuration':s.bankPaymentConfiguration,
             'reserved_coin_ids':[hx(c.name()) for c in reserve], 'network':'testnet11'}
    funds.cards.allocate(binding,hx(till),5,fees,reserve)
    return funds,order,binding


@pytest.mark.parametrize('was_paid',[False,True])
def test_reversal_fences_delivery_restarts_and_never_creates_refund(tmp_path,scope_doc,was_paid):
    f,o,binding=funding(tmp_path,scope_doc)
    proof=bank.require_bank_evidence(o,bank_event(o),{'FAILED','RETURNED'},now=300)
    if was_paid: f.cards.payment(binding,o.payment_intent_id,bank_charge=proof['chargeId'])
    f.cards.begin_bank_return(binding,proof)
    restart=ProtocolFundingStore(f.path).cards
    restart.begin_bank_return(binding,bank.require_bank_evidence(o,bank_event(o,'RETURNED',updatedAt=250),{'RETURNED'},now=300))
    assert restart.get(o.purchase_id)['state']=='BANK_RETURNING'
    with pytest.raises(ValueError):restart.payment(binding,o.payment_intent_id,bank_charge=proof['chargeId'])
    with pytest.raises(ValueError):restart.begin_bank_delivery(o.purchase_id,o.payment_intent_id,proof['chargeId'])
    with pytest.raises(ValueError):restart.begin_bank_return(binding,{**proof,'chargeId':'ch_Other'})
    restart.transition(o.purchase_id,o.payment_intent_id,{'BANK_RETURNING'},'BANK_RETURNED',
        {'bankEvidence':proof,'inventory':{'items':binding['reserved_coin_ids']}})
    restart.begin_bank_return(binding,proof)
    assert restart.get(o.purchase_id)['state']=='BANK_RETURNED'
    with pytest.raises(ValueError):
        restart.transition(o.purchase_id,o.payment_intent_id,{'RETURNED'},'REFUNDED','refund')


def test_prepared_or_owned_deeds_require_reconciliation(tmp_path,scope_doc):
    f,o,binding=funding(tmp_path,scope_doc)
    proof=bank.require_bank_evidence(o,bank_event(o,'RETURNED'),{'RETURNED'},now=300)
    f.cards.payment(binding,o.payment_intent_id,bank_charge=proof['chargeId'])
    f.cards.begin_bank_delivery(o.purchase_id,o.payment_intent_id,proof['chargeId'])
    restart=ProtocolFundingStore(f.path).cards
    restart.begin_bank_delivery(o.purchase_id,o.payment_intent_id,proof['chargeId'])
    with pytest.raises(ValueError,match='reconciliation'):
        restart.begin_bank_return(binding,proof)
    with f.cards.writing():
        f.cards.db.execute('INSERT INTO vault_card_funded_stages VALUES(?,?,?,?)',(o.purchase_id,'delivery_fee','test-digest','{}'))
    with pytest.raises(ValueError,match='reconciliation'):
        f.cards.begin_bank_return(binding,proof)
    assert f.cards.get(o.purchase_id)['state']=='PAID'
    from solslot_api.stripe_delivery_finality import DeliveryFinality
    block_proof = DeliveryFinality(o.network,300,'0x'+'65'*32,302,'0x'+'67'*32,3)
    outcome = {'height':300,'bundle':'0x'+'86'*32,'finality':block_proof.document()}
    f.cards.transition(o.purchase_id,o.payment_intent_id,{'PAID'},'DELIVERED',outcome)
    with pytest.raises(ValueError,match='reconciliation'):
        f.cards.begin_bank_return(binding,proof)


def test_settled_evidence_hash_and_intent_are_immutable():
    _,evidence=_purchase_and_evidence(1_700_000_000)
    doc=stripe_settlement_evidence_to_json(evidence)
    op=SimpleNamespace(evidence=doc)
    row=dict(evidence=json.dumps(doc),event_id=evidence.event_id,payment_id=evidence.payment_intent_id)
    bank.require_stored_settlement(evidence.payment_intent_id,op,row)
    for changed in (dict(row,event_id='evt_Other'),dict(row,payment_id='pi_Other')):
        with pytest.raises(ValueError):bank.require_stored_settlement(evidence.payment_intent_id,op,changed)
    other=replace(evidence,event_id='evt_Other',observed_at=evidence.observed_at+1)
    with pytest.raises(ValueError):
        bank.require_stored_settlement(evidence.payment_intent_id,SimpleNamespace(evidence=stripe_settlement_evidence_to_json(other)),row)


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


def test_separate_full_approval_pin_for_a_new_order(tmp_path,monkeypatch,scope_doc):
    from hashlib import sha256
    from solslot_api.vault_card_native import VaultCardNative
    doc=bank_scope(scope_doc)
    doc['originalCoinIds']=['0x'+format(i,'064x') for i in (72,73)]
    doc['deedLauncherIds']=['0x'+format(i,'064x') for i in (69,70)]
    doc['authorizationNonce']='0x'+format(82,'064x')
    doc['batchNonce']='0x'+format(83,'064x')
    path=tmp_path/'bank-scope.json'
    raw=json.dumps(doc).encode()
    path.write_bytes(raw)
    path.chmod(0o600)
    digest='0x'+sha256(raw).hexdigest()
    settings=SimpleNamespace(vault_card_release_file=str(path),vault_card_release_sha256=digest)
    monkeypatch.setattr(VaultCardNative,'check_profile',lambda self: None)
    with pytest.raises(ValueError,match='separate reviewed approval'):VaultCardNative.configured(settings)
    settings.vault_bank_approved_scope_sha256=digest
    assert VaultCardNative.configured(settings).scope.originalCoinIds==tuple(doc['originalCoinIds'])
    doc['originalCoinIds'][0]='0x'+format(76,'064x')
    raw=json.dumps(doc).encode()
    path.write_bytes(raw)
    settings.vault_card_release_sha256='0x'+sha256(raw).hexdigest()
    with pytest.raises(ValueError,match='separate reviewed approval'):VaultCardNative.configured(settings)


@pytest.mark.asyncio
async def test_bank_admission_needs_one_current_funding_and_validator_pass(monkeypatch,scope_doc):
    from solslot_api import vault_card_settlement
    scope=VaultCardRelease(**bank_scope(scope_doc))
    order=scoped_order(scope)
    now=scope.validFrom; expiry=scope.expiresAt-bank.BANK_COVERAGE_SECONDS
    app=settings=object()
    monkeypatch.setattr(vault_card_settlement,'check_release',lambda *_:scope)
    node=object();worker=SimpleNamespace(provider=SimpleNamespace(primary=node))
    monkeypatch.setattr(cover,'work',lambda *_:worker)
    funded=AsyncMock(return_value=True)
    from solslot_api import vault_bank_continuity
    monkeypatch.setattr(cover,'current_card_coverage',funded)
    monkeypatch.setattr(cover,'release_peak',AsyncMock(return_value=(300,'hash')))
    monkeypatch.setattr(cover,'canonical_time',AsyncMock(return_value=now))
    assert not await cover.bank_admission(app,settings,order,now=now,session_expires_at=expiry)
    funded.assert_not_awaited()
    monkeypatch.setattr(vault_bank_continuity,'bank_continuity',lambda *_args,**_kwargs:True)
    assert await cover.bank_admission(app,settings,order,now=now,session_expires_at=expiry)
    funded.assert_awaited_once()
    funded.reset_mock();funded.return_value=False
    assert not await cover.bank_admission(app,settings,order,now=now,session_expires_at=expiry)
    funded.assert_awaited_once()
    funded.reset_mock()
    assert not await cover.bank_admission(app,settings,order,now=now+1,session_expires_at=expiry+1)
    funded.assert_not_awaited()


@pytest.mark.asyncio
async def test_failed_bank_return_confirms_both_original_deeds_after_restart(tmp_path,monkeypatch):
    from hashlib import sha256
    from tests.test_vault_stripe_protection import fixture, record
    from solslot_api import vault_card_native, vault_card_provider
    from solslot_api.inventory_recovery import timeout_items

    def original_bank_scope(card):
        excluded = {'validFrom','expiresAt','deedLauncherIds','originalCoinIds','authorizationNonce','batchNonce'}
        collection = {k:v for k,v in card.items() if k not in excluded}
        digest = sha256(json.dumps(collection,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        monkeypatch.setattr(vault_card_native,'R3_BANK_COLLECTION_SCOPE',digest)
        return {**bank_scope(card),'senderSourceCommit':vault_card_native.R3_SENDER}

    f=await fixture(tmp_path,monkeypatch,bank_scope=original_bank_scope)
    params=vault_card_provider.session_params(f.o,f.x.s.vault_card_return_origin,f.x.now)
    f.x.store.begin_dispatch(f.o,params,now=f.x.now)
    o=f.x.store.bind_session(f.o.purchase_id,'cs_test_Original','pi_OriginalBank')
    assert f.worker.current_card_order()==o
    assert bank.bank_window(f.x.n.scope,o,now=f.x.now,session_expires_at=o.session_expires_at)
    import httpx
    from solslot_api import vault_card_settlement
    parent=hx((await f.worker._select_faucet_coin(2)).name())
    def ready(request):
        index=["one.invalid","two.invalid","three.invalid"].index(request.url.host)
        return httpx.Response(200,json=dict(releaseId=o.release_id,purchaseId=o.purchase_id,batchHash=o.batch_hash,
            reservedCoinIds=list(o.reserved_coin_ids),network=o.network,signerIndex=index,validatorPubkey=f.roster[index],
            readUntil=o.expires_at+bank.BANK_RECOVERY_SECONDS,bankReceiptParentId=parent) if index in (0,1) else {})
    monkeypatch.setattr(vault_card_settlement,"_private_validator_client",
        lambda _:httpx.AsyncClient(transport=httpx.MockTransport(ready)))
    assert await cover.allocate_current_card_coverage(f.x.app,f.x.s,o,now=f.x.now)
    assert await cover.current_card_coverage(f.x.app,f.x.s,o,now=f.x.now)
    read=lambda:bank_event(o,status='FAILED',updatedAt=f.x.now)
    async def recover():
        return await cover.prepare_bank_return(f.x.app,f.x.s,o,now=f.clock[0],read_bank_evidence=read)
    f.clock[0]=f.x.now
    assert not await recover()
    assert f.fondos.cards.get(o.purchase_id)['state']=='BANK_RETURNING'
    f.clock[0]=o.expires_at+1
    f.node.height=139
    assert not await recover()
    items=timeout_items(f.x.purchases,o.purchase_id)
    ops=f.x.purchases.inventory_timeout_operations(o.purchase_id)
    assert len(ops)==2
    held=f.fondos.cards.get(o.purchase_id)
    assert {op["prepared"]["feeCoinId"] for op in ops}=={hx(held["coins"][name].name()) for name in ("return_0","return_1")}
    f.sub.funding_store=ProtocolFundingStore(f.fondos.path)
    def confirm(item,height):
        coin=item.release_spend.coin
        f.node.records[hx(coin.name())]=record(coin,121,height)
        f.node.records[hx(item.successor.name())]=record(item.successor,height)
        f.x.r.spends[hx(coin.name())]=item.release_spend.to_json_dict()
    confirm(items[0],132)
    assert not await recover()
    confirm(items[1],139)
    assert not await recover()
    f.node.height=145
    assert await recover() and await recover()
    done=f.fondos.cards.get(o.purchase_id)
    saved=json.loads(done['outcome'])
    assert done['state']=='BANK_RETURNED'
    assert saved['bankEvidence']['chargeId']=='ch_Original'
    assert [i['reservedCoinId'] for i in saved['inventory']['items']]==list(o.reserved_coin_ids)
    with pytest.raises(ValueError):
        cover.mark_card_refunded(f.x.app,o,o.payment_intent_id,'re_NoMoneyReceived')
