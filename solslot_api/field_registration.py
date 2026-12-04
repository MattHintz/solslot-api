"""One explicit application registration, shared by the Azure coordinator and the two enrolled validators."""
from __future__ import annotations
import hashlib,json,os,stat,time
from pathlib import Path
from contextlib import closing

ACTION='AE-SOLSLOT-TESTNET-CARD-VALIDATOR-REGISTRATION-20261203-R1'
CARD='AE-SOLSLOT-EASTMORELAND-INDEPENDENT-CARD-20261203-R1'
REG=Path('/etc/solslot/independent-field-validator/registration.json')
TLS_PEER='fe16a6dcce2c6c28ce308c392b8f0d098fa5f7ae0ec7be1b0447a27103adf993'
HOSTS=('10.77.0.10','10.77.0.11')
BASE='/v1/generation/vault-card/'
GET=('GET',BASE+'ready')
HOLD=('POST',BASE+'reservation')
SETTLE=('POST',BASE+'settlement')
METHODS=(GET,HOLD,SETTLE)
HEADER=b'x-solslot-field-release'
MODE=b'x-solslot-field-inspection'
ZERO=('checkoutSessions','paidIntents','nativeReservations','nativeSubmissions','validator0Authorizations','validator1Authorizations','senderDispatches')
# release, original purchase, batch, validator source, opens, latest admission, native expiry, investigation end
SLOTS={
 'tonight':('0x79ccf8528ae6d2844149a1a0d6f1567c1d0134cc6fa012056e2f5d46d79ec17a','0x94d09c9430f55c24203092678c1d1d55f23199bf53b55259718ae689ab44e12f','0x3ea5f8c849d5c58a34fb23e28466d0bb6d756408267afea750c9c56b3da29d3e','e2dd5fc0d25784b707838267d811ee3f4ca75568',1796355000,1796359500,1796376600,1796383800),
 'tomorrow':('0x9a108446460a447bc84d62fd2c36d51ef2ddc6922a9dc62fa654d2c8a1b361c5','0x3d4b4ff2f509b32abb98ddd81497f1c8418be6b7023cf52e64c1178b72f836b9','0x0db6fcc49c6d76cfa661836010a66c8961ae9abf73c5abef4a1db28caae59684','c521eeea99637ef7a4754659fe487033e670bb26',1796432400,1796436900,1796454000,1796461200),
}
def protected(path,limit):
 path=Path(path)
 for p in path.parents:
  m=p.lstat()
  if not stat.S_ISDIR(m.st_mode) or m.st_uid or m.st_mode & 0o022:raise ValueError('Unprotected registration directory')
 with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
  m=os.fstat(f.fileno())
  if not stat.S_ISREG(m.st_mode) or m.st_uid or m.st_mode & 0o022 or m.st_nlink!=1 or not 0<m.st_size<=limit:raise ValueError('Unprotected registration file')
  return f.read(limit+1)
def document(data):
 def unique(items):
  d=dict(items)
  if len(items)!=len(d):raise ValueError('Duplicate field')
  return d
 return json.loads(data,object_pairs_hook=unique)
def code_enrollment():
 d=document(protected(Path('/etc/solslot/independent-field-validator/source.json'),2048))
 if (set(d)!={'schema','action','head','apiInventory','nativeInventory'} or d['schema']!='solslot.one-card.registered-software.v1' or d['action']!=ACTION or not __import__('re').fullmatch('[0-9a-f]{40}',d['head']) or not __import__('re').fullmatch('[0-9a-f]{64}',d['apiInventory']) or d['nativeInventory']!='a03d92d67eb15d2fdb4211aab33d93bd1e584421a3c1a74850e5268947dbeff5'):raise ValueError('Unrecognized one-order committee software')
 return d
def register_original_field_modules():
 """The underlying unchanged bank build has no vault_card_field namespace. Install only its checked supplement."""
 import importlib.util,sys
 import solslot_api
 name='solslot_api.vault_card_field'
 if name in sys.modules:
  if Path(sys.modules[name].__file__).resolve()!=Path(__file__).with_name('vault_card_field').joinpath('__init__.py').resolve():raise ValueError('Unknown field package already loaded')
  return
 if importlib.util.find_spec(name) is not None:raise ValueError('Existing field namespace must be reviewed')
 pkg=Path(__file__).with_name('vault_card_field')
 spec=importlib.util.spec_from_file_location(name,pkg/'__init__.py',submodule_search_locations=[str(pkg)])
 mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod
 try:spec.loader.exec_module(mod);setattr(solslot_api,'vault_card_field',mod)
 except BaseException:sys.modules.pop(name,None);raise

def terms(row,now):
 if row.get('schedule')=='on-demand':
  from .vault_card_field.on_demand_binding import check,load_binding
  b=load_binding();kind=code_enrollment();s=b['scope']
  fields={'schema','action','cardDecision','network','schedule','release','purchase','batch','validatorHead','mode','activeScopes','checkedAt','bindingSha256'}
  if (set(row)!=fields or row['schema']!='solslot.field-validator-registration.v1' or row['action']!=ACTION or row['cardDecision']!=CARD or
   (row['network'],row['release'],row['purchase'],row['batch'],row['validatorHead'],row['activeScopes'],row['bindingSha256'])!=('testnet11',b['releaseId'],b['purchaseId'],b['batchHash'],kind['head'],[b['releaseId']],check(b)) or
   row['mode'] not in ('OBSERVE','READY') or type(row['checkedAt'])!=int or not s['validFrom']<=row['checkedAt']<=now<b['recoveryExpiresAt'] or
   row['mode']=='READY' and now-row['checkedAt']>=90):raise ValueError('Different verified on-demand order')
  return b['releaseId'],b['purchaseId'],b['batchHash'],kind['head'],s['validFrom'],s['paymentExpiresAt']-1950,s['expiresAt'],b['recoveryExpiresAt']

 day=row.get('schedule')
 if day not in SLOTS:raise ValueError('Unknown schedule')
 release,purchase,batch,head,begin,last,native,end=SLOTS[day]
 keys={'schema','action','cardDecision','network','schedule','release','purchase','batch','validatorHead','mode','activeScopes','checkedAt'}
 if day=='tomorrow':keys.add('tonightUse')
 if (set(row)!=keys or row['schema']!='solslot.field-validator-registration.v1' or row['action']!=ACTION or row['cardDecision']!=CARD or
  (row['network'],row['release'],row['purchase'],row['batch'],row['validatorHead'],row['activeScopes'])!=('testnet11',release,purchase,batch,head,[release]) or
  row['mode'] not in ('OBSERVE','READY') or type(row['checkedAt'])!=int or not begin-7200<=row['checkedAt']<=now<end or
  (row['mode']=='READY' and not 0<=now-row['checkedAt']<90)):raise ValueError('Unverified original enrollment')
 if day=='tomorrow':
  prev=row['tonightUse']
  if not isinstance(prev,dict) or set(prev)!={'release','observedAll',*ZERO} or prev['release']!=SLOTS['tonight'][0] or prev['observedAll'] is not True or any(type(prev[k])!=int or prev[k]!=0 for k in ZERO):raise ValueError('Earlier order not proven unused')
 return release,purchase,batch,head,begin,last,native,end
def registered():return document(protected(REG,8192))
def check(row,method,path,raw,now,*,audit=False):
 release,purchase,batch,head,begin,last,native,end=terms(row,now)
 op=(method,path)
 if op not in METHODS or len(raw)>262144 or (audit and op!=GET):raise ValueError('Outside registered method')
 if op==GET:
  if raw:raise ValueError('Unexpected body')
  return
 if row['mode']!='READY' or not begin<=now<(last if op==HOLD else native):raise ValueError('Card authorization is closed')
 body=document(raw)
 if op==HOLD:
  if body!={'purchaseId':purchase,'batchHash':batch,'releaseId':release}:raise ValueError('Different reservation')
 else:
  if set(body)!={'claim','claimHash'}:raise ValueError('Different settlement')
  claim=body['claim'];a=claim['purchase_artifact']
  if (claim['network'],a['schema'],a['purchaseId'],a['batchHash'])!=('testnet11','solslot.purchase-batch.v1',purchase,batch) or not claim.get('stripe_evidence') or claim.get('base_evidence'):raise ValueError('Different paid order')
def ledger_counts(ledger,row,slot,now):
 release,purchase,batch,*_=terms(row,now)
 if slot not in (0,1) or ledger is None or not ledger.healthcheck():raise ValueError('Enrolled ledger unavailable')
 # Reservations retain per-deed purchase IDs but their original canonical claims retain the batch purchase.
 # Examine only these two domain-specific historical counts, never signature bytes or unrelated customer rows.
 with ledger._lock:
  db=ledger._conn
  holds=db.execute("SELECT count(*) FROM inventory_reservation_history WHERE json_extract(canonical_claim,'$.purchaseId')=? AND json_extract(canonical_claim,'$.batchHash')=? AND json_extract(canonical_claim,'$.releaseId')=?",(purchase,batch,release)).fetchone()[0]
  settlements=db.execute('SELECT count(*) FROM stripe_settlement_signatures WHERE purchase_id=?',(purchase,)).fetchone()[0]
 return dict(release=release,purchaseId=purchase,batchHash=batch,signerIndex=slot,reservationAuthorizations=holds,settlementAuthorizations=settlements,authorizationCount=holds+settlements,checkedAt=int(now))
