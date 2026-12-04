import copy,hashlib,json
from pathlib import Path
from types import SimpleNamespace
import httpx,pytest
from fastapi import HTTPException
from starlette.requests import Request
from solslot_api.vault_card_field import on_demand_binding as b,on_demand_order as owner,on_demand_route as rail
from solslot_api import field_registration as registration
def data():
 template=json.loads((Path(b.__file__).with_name('on-demand-economic-template.json')).read_bytes())
 i=iter((b'1'*32,b'2'*32));scope=owner.candidate(template,2000000000,lambda n:next(i))
 d=dict(schema='solslot.on-demand-native-card-binding.v1',templateSha256=b.TEMPLATE_SHA,scope=scope,releaseId=b.scope_reference(scope),purchaseId='0x'+'31'*32,batchHash='0x'+'32'*32,originalCoinIds=scope['originalCoinIds'],fundingSource=b.FUNDING,vaultCoinId='0x'+'40'*32,ownerPublicKey='0x'+'41'*48,reservedCoinIds=['0x'+'42'*32,'0x'+'43'*32],recoveryExpiresAt=scope['expiresAt']+7200)
 return d
def state(d,**change):
 s=d['scope'];return dict(schema='solslot.vault-card-order.v1',mode='test',network='testnet11',generationId=s['generationId'],vaultLauncherId=s['vaultLauncherId'],collectionId=s['collectionId'],purchaseId=d['purchaseId'],batchHash=d['batchHash'],amountMinor=606000,quantity=2,currency='usd',deedLauncherIds=s['deedLauncherIds'],expiresAt=s['expiresAt'],**change)
def test_actual_v3_model_selects_the_exact_new_economics_without_day_of_week(monkeypatch):
 from solslot_api import vault_card_native as n
 d=data();monkeypatch.setattr(n,'EASTMORELAND_INDEPENDENT_CARD_RELEASE',d['releaseId'])
 assert n.VaultCardRelease.model_validate(d['scope']).paymentExpiresAt==d['scope']['validFrom']+7200
 assert b.check(d)==hashlib.sha256(b.canonical(d)).hexdigest()
 for key in ('vaultLauncherId','collectionId','originalCoinIds','primaryProceedsPuzzleHash','signerIndices','maximumTotalFeeMojos','expiresAt'):
  other=copy.deepcopy(d);other['scope'][key]=0
  with pytest.raises(ValueError):b.check(other)
def test_retired_order_cannot_return_and_other_bank_inputs_never_validate():
 d=data()
 for key in ('releaseId','purchaseId','batchHash'):
  one=dict(d,**{key:next(iter(b.RETIRED))})
  with pytest.raises(ValueError):b.check(one)
 with pytest.raises(ValueError):b.check(d|{'reservedCoinIds':d['originalCoinIds']})
def test_original_paid_held_and_terminal_read_beats_retry():
 d=data();t=d['scope']['validFrom']+30
 for st,held,paid in [('PROCESSING',True,True),('DELIVERED',True,True),('AWAITING_RESERVATION',True,False),('REFUNDED',True,False)]:
  res=rail.project(state(d,state=st,reservationRequested=held,paymentReceived=paid),d,t,False)
  assert res['cardSelection']['action']=='none' and res['cardSelection']['expiresAt'] is None and 'checkoutUrl' not in res
 for typ,st,held in [('prepare','AWAITING_RESERVATION',False),('checkout','READY',True)]:
  r=rail.project(state(d,state=st,reservationRequested=held,paymentReceived=False),d,t,True)
  assert r['cardSelection']['action']==typ and r['cardSelection']['expiresAt']==d['scope']['paymentExpiresAt']-1950-(900 if typ=='prepare' else 0)
 with pytest.raises(HTTPException):rail.project(state(d,state='AWAITING_RESERVATION',reservationRequested=False,paymentReceived=False),d,t,False)
def test_matching_original_142_receipt_and_ordinary_bank_separation(monkeypatch):
 d=data();monkeypatch.setattr(b,'load_binding',lambda:d)
 def req(query):return Request(dict(type='http',query_string=query.encode(),headers=[]))
 assert rail.selects(req('rail=card'))
 assert rail.selects(req('purchase='+d['purchaseId']),purchase=d['purchaseId'])
 assert rail.selects(req(''),click=SimpleNamespace(purchaseId=d['purchaseId']))
 assert not rail.selects(req('')) and not rail.selects(req('purchase=other'),purchase='other')
def test_registry_uses_same_immutable_current_binding_and_no_other_selection(monkeypatch):
 d=data();t=d['scope']['validFrom']+3;head='a'*40;monkeypatch.setattr(b,'load_binding',lambda:d);monkeypatch.setattr(registration,'code_enrollment',lambda:{'head':head})
 row=dict(schema='solslot.field-validator-registration.v1',action=registration.ACTION,cardDecision=registration.CARD,network='testnet11',schedule='on-demand',release=d['releaseId'],purchase=d['purchaseId'],batch=d['batchHash'],validatorHead=head,mode='OBSERVE',activeScopes=[d['releaseId']],checkedAt=t,bindingSha256=b.check(d))
 assert registration.terms(row,t)[:3]==(d['releaseId'],d['purchaseId'],d['batchHash'])
 with pytest.raises(ValueError):registration.check(row,*registration.HOLD,b.canonical(dict(purchaseId=d['purchaseId'],batchHash=d['batchHash'],releaseId=d['releaseId'])),t)
 with pytest.raises(ValueError):registration.terms(row|{'purchase':'other'},t)
def test_worker_records_no_unsigned_deadline_and_uses_ordinary_purchase_document(monkeypatch,tmp_path):
 from solslot_api.vault_card_field import on_demand_worker_window as w
 from solslot_api import credential_auth as auth
 from solslot_api.vault_card_store import VaultCardStore
 import jwt,sqlite3,time
 d=data();t=int(time.time());s=d['scope'];s.update(validFrom=t-120,paymentExpiresAt=t-120+7200,expiresAt=t-120+21600);d.update(releaseId=b.scope_reference(s),recoveryExpiresAt=s['expiresAt']+7200)
 monkeypatch.setattr(b,'load_binding',lambda:d);secret='disposable-only-'+str(t)*4;monkeypatch.setattr(auth,'_vault_session_secret',lambda st:secret)
 db=tmp_path/'private.sqlite';VaultCardStore(str(db));db.chmod(0o600);settings=SimpleNamespace(payment_purchase_db_path=str(db));limit=t+850
 claims=dict(aud=auth.VAULT_SESSION_AUDIENCE,iss=auth.VAULT_SESSION_ISSUER,exp=t+30,fieldRelease=d['releaseId'],fieldPurchase=d['purchaseId'],fieldBatch=d['batchHash'],fieldBuyerDeadline=limit)
 def req(value):
  tok=jwt.encode(claims,secret,algorithm='HS256')
  return Request(dict(type='http',headers=[(b'authorization',('Bearer '+tok).encode()),(b'x-solslot-field-window-end',str(value).encode())]))
 click=SimpleNamespace(purchaseId=d['purchaseId'],batchHash=d['batchHash'],intent='prepare');r=req(limit);w.retain_from_owner(settings,r,click)
 assert r.state.field_buyer_window_end==limit and w.original_deadline(str(db),d['purchaseId']) is None
 with pytest.raises(HTTPException):w.retain_from_owner(settings,req(limit+1),click)
 with sqlite3.connect(db) as con:
  con.execute('INSERT INTO vault_card_orders (purchase_id,release_id,document) VALUES (?,?,?)',(d['purchaseId'],d['releaseId'],json.dumps({'buyer_window_ends_at':limit})))
 assert w.original_deadline(str(db),d['purchaseId'])==limit
 claims['fieldBuyerDeadline']=limit+1
 with pytest.raises(HTTPException):w.retain_from_owner(settings,req(limit+1),click)

def test_dedicated_worker_never_uses_original_mtls(monkeypatch):
    from types import SimpleNamespace as NS
    from solslot_api import validator_quorum as original
    from solslot_api.vault_card_field import on_demand_binding as b, validator_relay
    fresh='0x'+'41'*32
    monkeypatch.setenv('SOLSLOT_ONE_NATIVE_CARD','1')
    monkeypatch.setattr(b,'load_binding',lambda:{'releaseId':fresh})
    monkeypatch.setattr(validator_relay,'client',lambda s:'original relay')
    settings=NS(vault_card_delivery_enabled=True,vault_card_release_sha256=fresh,vault_card_release_file=str(b.SCOPE_FILE))
    assert original._private_validator_client(settings)=='original relay'
    for key,value in [('vault_card_release_sha256','0x'+'42'*32),('vault_card_release_file','/wrong'),('zkpassport_validator_mtls_key_path','unrelated')]:
        save=getattr(settings,key,None);setattr(settings,key,value)
        with pytest.raises(original.ValidatorQuorumError):original._private_validator_client(settings)
        setattr(settings,key,save)
