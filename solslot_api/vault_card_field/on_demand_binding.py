"""Local design for once-only, on-demand funding and checkout. This module does not authorize an order or request signatures."""
from pathlib import Path
import hashlib,json,os,re,stat

ROOT=Path('/var/lib/solslot-independent-card-on-demand')
SCOPE_FILE=ROOT/'scope.json'
BINDING_FILE=ROOT/'binding.json'
WALLET_PROFILE_FILE=ROOT/'funding-profile.json'
READINESS_FILE=Path('/run/solslot-independent-card/on-demand-readiness.json')
TEMPLATE_SHA='367ab067379b5affcfd2250067bb406a097490ac731650e3a710dea7162d69c5'
FIXED_SCOPE_SHA='ff6d37b7d031e9427128db1bda692a5e8c13662f6c8ecb3d5acf2e03c91d73d7'
RETIRED={
 '0x79ccf8528ae6d2844149a1a0d6f1567c1d0134cc6fa012056e2f5d46d79ec17a',
 '0x9a108446460a447bc84d62fd2c36d51ef2ddc6922a9dc62fa654d2c8a1b361c5',
 '0x94d09c9430f55c24203092678c1d1d55f23199bf53b55259718ae689ab44e12f','0x3d4b4ff2f509b32abb98ddd81497f1c8418be6b7023cf52e64c1178b72f836b9',
 '0x3ea5f8c849d5c58a34fb23e28466d0bb6d756408267afea750c9c56b3da29d3e','0x0db6fcc49c6d76cfa661836010a66c8961ae9abf73c5abef4a1db28caae59684'}
MUTABLE=('validFrom','paymentExpiresAt','expiresAt','authorizationNonce','batchNonce')
FUNDING='0x934a2d1456737d95c02c1e520a488522f2c84973b8974f4636e317132f8fa827'
def canonical(d):return json.dumps(d,sort_keys=True,separators=(',',':')).encode()
def sha(b):return hashlib.sha256(b).hexdigest()
def h32(v):return type(v) is str and bool(re.fullmatch('0x[0-9a-f]{64}',v))
def scope_reference(s):
 if not isinstance(s,dict) or any(k not in s for k in MUTABLE):raise ValueError('Incomplete native scope')
 if sha(canonical({k:v for k,v in s.items() if k not in MUTABLE}))!=FIXED_SCOPE_SHA:raise ValueError('Different original economic terms')
 if any(type(s[k])!=int for k in MUTABLE[:3]) or s['validFrom']<=0 or s['paymentExpiresAt']-s['validFrom']!=7200 or s['expiresAt']-s['paymentExpiresAt']!=14400:raise ValueError('Native and provider expiry differs')
 if any(not h32(s[k]) or int(s[k],16)==0 for k in MUTABLE[3:]) or s['authorizationNonce']==s['batchNonce']:raise ValueError('Missing independent order nonces')
 r='0x'+sha(canonical(s))
 if r in RETIRED:raise ValueError('Retired dated order')
 return r
def funding_profile(scope):
 # Only the original operator can enroll this order. A missing file preserves the treasury path.
 try: rec=protected_json(WALLET_PROFILE_FILE)
 except FileNotFoundError:return TEMPLATE_SHA
 from .reference_card_profile import TEMPLATE
 if rec!={'templateSha256':TEMPLATE,'releaseId':scope_reference(scope)}:raise ValueError('Reference Wallet grant is for a different order')
 return TEMPLATE
def check(binding):
 from . import reference_card_profile as ref
 expected={'schema','templateSha256','releaseId','purchaseId','batchHash','scope','fundingSource','originalCoinIds','recoveryExpiresAt','vaultCoinId','ownerPublicKey','reservedCoinIds'}
 if type(binding)!=dict or set(binding)!=expected:raise ValueError('Different order binding')
 profiles={'solslot.on-demand-native-card-binding.v1':(TEMPLATE_SHA,FUNDING),ref.SCHEMA:(ref.TEMPLATE,ref.SOURCE)}
 if profiles.get(binding['schema'])!=(binding['templateSha256'],binding['fundingSource']):raise ValueError('Different order funding profile')
 s=binding['scope']
 if scope_reference(s)!=binding['releaseId'] or any(not h32(binding[k]) or binding[k] in RETIRED for k in ('purchaseId','batchHash')) or binding['purchaseId']==binding['batchHash']:raise ValueError('Missing fresh native purchase')
 if not isinstance(binding['reservedCoinIds'],list) or len(binding['reservedCoinIds'])!=2 or len(set(binding['reservedCoinIds']))!=2 or any(not h32(x) for x in binding['reservedCoinIds']) or set(binding['reservedCoinIds'])&set(binding['originalCoinIds']):raise ValueError('Unexpected native reservation outputs')
 if not h32(binding['vaultCoinId']) or not isinstance(binding['ownerPublicKey'],str) or not re.fullmatch('0x[0-9a-f]{96}',binding['ownerPublicKey']):raise ValueError('Unconfirmed original vault identity')
 if (binding['fundingSource'],binding['originalCoinIds'],binding['recoveryExpiresAt'])!=(profiles[binding['schema']][1],s['originalCoinIds'],s['expiresAt']+7200):raise ValueError('Different company source or recovery limit')
 return sha(canonical(binding))
def from_verified_native(s,order):
 """Caller must use the normal original chain reconstruction. Validate that produced order, never client input."""
 order.check()
 r=scope_reference(s)
 if (order.release_id,order.network,order.mode,order.vault_launcher_id,order.collection_id,list(order.original_coin_ids),list(order.deed_launcher_ids),order.expires_at,order.payment_expires_at,order.amount_minor)!=(r,'testnet11','test',s['vaultLauncherId'],s['collectionId'],s['originalCoinIds'],s['deedLauncherIds'],s['expiresAt'],s['paymentExpiresAt'],606000):raise ValueError('Different verified native batch')
 from . import reference_card_profile as ref
 digest=funding_profile(s);is_ref=digest==ref.TEMPLATE
 b=dict(schema=ref.SCHEMA if is_ref else 'solslot.on-demand-native-card-binding.v1',templateSha256=digest,scope=s,releaseId=r,purchaseId=order.purchase_id,batchHash=order.batch_hash,originalCoinIds=s['originalCoinIds'],fundingSource=ref.SOURCE if is_ref else FUNDING,vaultCoinId=order.vault_coin_id,ownerPublicKey=order.owner_key,reservedCoinIds=list(order.reserved_coin_ids),recoveryExpiresAt=s['expiresAt']+7200);check(b);return b
def protected_json(path):
 if path not in (SCOPE_FILE,BINDING_FILE,READINESS_FILE,WALLET_PROFILE_FILE):raise ValueError('Not an enrolled filepath')
 for p in path.parents:
  m=p.lstat()
  if not stat.S_ISDIR(m.st_mode) or m.st_uid or m.st_mode&0o022:raise ValueError('Unprotected binding')
 with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
  m=os.fstat(f.fileno())
  if not stat.S_ISREG(m.st_mode) or m.st_uid or m.st_nlink!=1 or m.st_mode&0o022 or not 0<m.st_size<=16384:raise ValueError('Unexpected binding')
  raw=f.read(16385);r=json.loads(raw)
  if raw!=canonical(r):raise ValueError('Noncanonical binding')
  return r
def load_binding():
 b=protected_json(BINDING_FILE);check(b)
 if protected_json(SCOPE_FILE)!=b['scope'] or b['templateSha256']!=funding_profile(b['scope']):raise ValueError('Different operator selected scope or funding profile')
 return b
