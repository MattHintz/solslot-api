"""Selected Testnet field worker reads, answered inside the original authenticated primary application. No signing, provider proxy or submission."""
from __future__ import annotations
import asyncio,contextvars,http.client,json,socket,struct,time
from decimal import Decimal,InvalidOperation
from pathlib import Path
from types import SimpleNamespace
from chia_rs import Coin,CoinSpend,SpendBundle
from chia_rs.sized_bytes import bytes32
from starlette.responses import JSONResponse
from . import on_demand_binding as bindings,original_service_sockets as owners
from .returned_card_split import SOURCE,PUZZLE,CHILDREN
from ..inventory_expiry_clock import parse_peak
from ..chia_provider import ChiaProvider,ChiaProviderError
from ..generation_registry_evidence import _spend
from chia.wallet.util.compute_additions import compute_additions
NATIVE_PATH=owners._SNAPSHOT+'/native-read';PRIVATE={'Cache-Control':'private, no-store'}
SZ=8*1024*1024
def advice_value(raw,cost,seconds):
 from math import isfinite
 from ..cost_fees import CostFeeAdvice,CostFeeTier,integer,tier_for_target
 if raw is None:return None
 check(type(raw) is dict and set(raw)=={'cost','source','receivedAt','tier','fee','rate','target'} and type(raw['cost']) is int and raw['cost']==cost)
 check(raw['source'] in ('primary','coinset-advisory') and raw['tier']==tier_for_target(seconds))
 check(type(raw['receivedAt']) in (int,float) and isfinite(raw['receivedAt']) and raw['receivedAt']>0 and type(raw['rate']) is str and 0<len(raw['rate'])<=64)
 try:rate=Decimal(raw['rate'])
 except InvalidOperation:raise ValueError('Invalid original cost rate') from None
 check(rate.is_finite() and rate>=0);fee=integer(raw['fee'],'fee',minimum=0 if raw['tier']=='economy' else 1);target=integer(raw['target'],'target time',minimum=1,maximum=86400)
 return CostFeeAdvice(cost,CostFeeTier(raw['tier'],fee,rate,target),raw['source'],raw['receivedAt'])
def check(v):
 if not v:raise ValueError('Unavailable selected native observation')
def hx(v):return '0x'+bytes(v).hex()
def primary_config(original):
 cfg=original.config
 check(cfg.network=='testnet11' and original.primary.base_url.rstrip('/')=='https://127.0.0.1:18555' and cfg.primary_url.rstrip('/')=='https://127.0.0.1:18555')
def jsoncopy(v):return json.loads(json.dumps(v,allow_nan=False))
def txid(r):
 check(type(r) is dict and type(r.get('coin')) is dict);return hx(Coin.from_json_dict(r['coin']).name())
def note_heights(r):
 check(type(r['spent_block_index']) is int and type(r['confirmed_block_index']) is int and r['confirmed_block_index']>0 and r['spent_block_index']>=0)
 return {v for v in (r['spent_block_index'],r['confirmed_block_index']) if v}
def valid_coin(r,id):
 if r is not None:check(txid(r)==id);note_heights(r)
 return r
def fees(b=None):
 from . import reference_card_profile as ref
 if b and b.get('schema')==ref.SCHEMA:
  bindings.check(b)
  return tuple(ref.coins().values())
 return tuple(Coin(bytes32.from_hexstr(SOURCE),bytes32.from_hexstr(PUZZLE),n) for n in CHILDREN)
class Trace:
 """Only the original native reconstruction program can populate this index. Caller values never seed it."""
 def __init__(self,orig):
  self.orig=orig;self.reads={};self.heights=set();self.primary=None
 async def get_network_info_primary(self):return await self.orig.get_network_info_primary()
 async def get_blockchain_state_primary(self):return await self.orig.get_blockchain_state_primary()
 async def get_coin_record_by_name_primary(self,id):
  v=await self.orig.get_coin_record_by_name_primary(id);valid_coin(v,id);self.reads[('coin',id)]=v
  if v:self.heights.update(note_heights(v))
  return v
 async def get_puzzle_and_solution_primary(self,id,height):
  v=await self.orig.get_puzzle_and_solution_primary(id,height);self.reads[('reveal',id,height)]=v;return v
async def original_witness(b,original,settings,anchor):
 from ..vault_card_native import VaultCardNative,VaultCardRelease
 # The ordinary application's real ChiaProvider is kept here. Its client credential never leaves its process.
 trace=Trace(original);n=VaultCardNative(settings,VaultCardRelease.for_original_native_read(b),b['releaseId'])
 proof=await n.from_primary(anchor,trace);check(bindings.from_verified_native(b['scope'],proof.order)==b)
 return trace
async def scoped_pending(node,id,expected):
 # The actual full-node RPC response must distinguish an empty mempool from a failed/missing response.
 data=await node._post('/get_mempool_items_by_coin_name',{'coin_name':id})
 check(type(data) is dict and data.get('success') is True and isinstance(data.get('mempool_items'),list) and len(data['mempool_items'])<=32)
 result=[]
 for item in data['mempool_items']:
  check(isinstance(item,dict));name=item.get('spend_bundle_name') or item.get('name')
  if name is None and isinstance(item.get('spend_bundle'),dict):name=hx(SpendBundle.from_json_dict(item['spend_bundle']).name())
  if name and not name.startswith('0x'):name='0x'+name
  check(bindings.h32(name));result.append({'spend_bundle_name':name} if name in expected else {'pending':True})
 return result
class NativeSurface:
 def __init__(self,load,resolve,witness=original_witness,clock=time.time):
  self.load=load;self.resolve=resolve;self.witness=witness;self.clock=clock;self.lock=asyncio.Lock();self.saved=None
 async def view(self,b,p,settings,anchor):
  pin=bindings.check(b)
  async with self.lock:
   now=self.clock()
   if self.saved and self.saved[0]==pin and 0<=now-self.saved[1]<20:return self.saved[2]
   info,state=await asyncio.gather(p.get_network_info_primary(),p.get_blockchain_state_primary());tip=parse_peak(info,state,'testnet11')
   bits=dict(known={b['vaultCoinId'],*b['originalCoinIds'],*b['reservedCoinIds'],*(hx(c.name()) for c in fees(b))},reads={},heights={tip[0]},headers={tip[1]},tip=tip,unlocked=set(),receipts=set())
   self.saved=(pin,self.clock(),bits);return bits
 async def issuance(self,b,p,settings,anchor,v):
  # The two fixed deed inputs, their committed successors, fee coins and public receipts remain individually
  # observable after delivery even when a new sale's current inventory can no longer be reconstructed.
  async with self.lock:
   if 'issuance' in v['unlocked']:return
   async with asyncio.timeout(90):trace=await self.witness(b,p,settings,anchor)
   last=parse_peak(await p.get_network_info_primary(),await p.get_blockchain_state_primary(),'testnet11');tip=v['tip']
   if tip!=last:
    same=await p.primary.get_block_record_by_height(tip[0]);check(same.get('success') is True and ('0x'+same['block_record']['header_hash'].removeprefix('0x'))==tip[1] and last[0]>=tip[0])
   check(len(trace.reads)<=8192);v['reads'].update(trace.reads);v['heights'].update(trace.heights);v['unlocked'].add('issuance')
   if self.saved and self.saved[2] is v:self.saved=(self.saved[0],self.clock(),v)
 async def derived(self,b,p,v):
  # Only canonical first children of the selected reserved singleton coins and the specific receipt-parent fee coin may be added.
  parents=[*(('deed',n) for n in b['reservedCoinIds']),('receipt',hx(fees(b)[1].name()))]
  async def each(kind,id):
   r=valid_coin(await p.get_coin_record_by_name_primary(id),id)
   if not r:return
   v['heights'].update(note_heights(r));ht=r['spent_block_index']
   if not ht:return
   raw=await p.get_puzzle_and_solution_primary(id,ht);coin=Coin.from_json_dict(r['coin']);s=_spend(raw,coin);check(s.coin==coin)
   out=[c for c in compute_additions(s) if c.parent_coin_info==coin.name() and c.amount==(1 if kind=='deed' else 2)]
   check(len(out)<=1)
   if out:
    outid=hx(out[0].name());v['known'].add(outid)
    if kind=='receipt':
     v['receipts'].add(outid);rr=valid_coin(await p.get_coin_record_by_name_primary(outid),outid)
     if rr and rr['spent_block_index']:
      rx=_spend(await p.get_puzzle_and_solution_primary(outid,rr['spent_block_index']),out[0])
      for tc in compute_additions(rx):
       if hx(tc.parent_coin_info)==outid and tc.amount==1 and hx(tc.puzzle_hash) in (b['scope']['technologyFeePuzzleHash'],b['scope']['primaryProceedsPuzzleHash']):v['known'].add(hx(tc.name()))
  await asyncio.gather(*(each(*x) for x in parents));v['unlocked'].add('successors')
 async def call(self,q):
  b=self.load();ref=bindings.check(b);now=self.clock()
  check(type(q) is dict and set(q)=={'binding','op','args'} and q['binding']==ref and b['scope']['validFrom']<=now<b['recoveryExpiresAt'])
  op=q['op'];args=q['args'];check(type(op) is str and type(args) is list and len(args)<=2)
  allowed={'network':0,'peak':0,'coin':1,'reveal':2,'pending':2,'expected_child':1,'header_height':1,'header_hash':1,'changes':1,'fee_outputs':0,'spend_input':1,'estimate':2,'advice':2}
  check(op in allowed and len(args)==allowed[op])
  if op in ('coin','reveal','pending','spend_input','header_hash','changes'):check(bindings.h32(args[0]))
  if op in ('header_height','reveal'):check(type(args[-1]) is int and 0<args[-1]<2**32)
  p,settings,anchor=self.resolve();primary_config(p)
  if op in ('network','peak'):
   network,peak=await asyncio.gather(p.get_network_info_primary(),p.get_blockchain_state_primary());parse_peak(network,peak,'testnet11')
   return network if op=='network' else peak
  # Even the fee interface requires a healthy synced primary and the actual order.
  v=await self.view(b,p,settings,anchor)
  if op=='expected_child':
   d=args[0];check(type(d) is dict and set(d)=={'parent_coin_info','puzzle_hash','amount'});c=Coin.from_json_dict(d);par=hx(c.parent_coin_info)
   if par not in b['reservedCoinIds'] and par!=hx(fees(b)[1].name()) and par not in v['receipts'] and 'successors' not in v['unlocked']:await self.derived(b,p,v)
   check((par==hx(fees(b)[1].name()) and c.amount==2) or (par in b['reservedCoinIds'] and c.amount==1) or (par in v['receipts'] and c.amount==1 and hx(c.puzzle_hash) in (b['scope']['technologyFeePuzzleHash'],b['scope']['primaryProceedsPuzzleHash'])))
   id=hx(c.name());r=valid_coin(await p.get_coin_record_by_name_primary(id),id)
   if r:
    check(Coin.from_json_dict(r['coin'])==c);v['heights'].update(note_heights(r));v['known'].add(id)
    if par==hx(fees(b)[1].name()):v['receipts'].add(id)
   return r
  if op in ('estimate','advice'):
   cost,seconds=args;check(type(cost) is int and 1<=cost<=11_000_000_000 and type(seconds) is int and 1<=seconds<=3600)
   if op=='estimate':
    reply=await p.get_fee_estimate(target_times=[seconds],cost=cost,require_primary=True)
    from ..protocol_admission import primary_admission_state
    primary_admission_state(reply);check(reply.get('target_times')==[seconds]);return reply
   original=await p.get_cost_fee_advice(cost=cost,target_seconds=seconds)
   if original is None:return None  # The ordinary optional adapter found no eligible cost advice.
   q={'cost':original.cost,'source':original.source,'receivedAt':original.received_at,'tier':original.tier.name,'fee':original.tier.fee_mojos,'rate':str(original.tier.fee_rate),'target':original.tier.target_seconds}
   advice_value(q,cost,seconds);return q
  if op=='fee_outputs':
   async def one(c):
    id=hx(c.name());r=valid_coin(await p.get_coin_record_by_name_primary(id),id)
    if not r:return None
    check(Coin.from_json_dict(r['coin'])==c);v['heights'].update(note_heights(r))
    return r if not r['spent_block_index'] and r.get('spent') is False else None
   return [r for r in await asyncio.gather(*(one(c) for c in fees(b))) if r]
  if op in ('coin','reveal','pending','spend_input'):
   id=args[0];hist=(op,*args) if op=='reveal' else (op,id)
   if id not in v['known'] and hist not in v['reads'] and 'successors' not in v['unlocked']:await self.derived(b,p,v)
   if id not in v['known']:
    check(op in ('coin','reveal'))
    if 'issuance' not in v['unlocked']:await self.issuance(b,p,settings,anchor,v)
    check(hist in v['reads']);return v['reads'][hist]
   r=valid_coin(await p.get_coin_record_by_name_primary(id),id)
   if r:v['heights'].update(note_heights(r))
   if op=='spend_input':check(id in ({*b['originalCoinIds'],*b['reservedCoinIds'],*(hx(c.name()) for c in fees(b))}| (v['known']-{b['vaultCoinId']})));return r
   if op=='coin':return r
   if op=='pending':
    check(type(args[1]) is list and len(args[1])<=3 and all(bindings.h32(v) for v in args[1]));return await scoped_pending(p.primary,id,args[1])
   check(r and r['spent_block_index']==args[1]);return await p.get_puzzle_and_solution_primary(id,args[1])
  if op=='header_height':
   height=args[0];check(height in v['heights'])
   res=await p.primary.get_block_record_by_height(height);block=res['block_record']
   check(res.get('success') is True and block['height']==height);hash='0x'+block['header_hash'].removeprefix('0x');check(bindings.h32(hash));v['headers'].add(hash);return res
  hash=args[0];check(hash in v['headers'])
  if op=='header_hash':
   # Expiry clock walks only the canonical contiguous recent headers from the original peak.
   res=await p.primary.get_block_record(hash);h=res['block_record'];check(res.get('success') is True and '0x'+h['header_hash'].removeprefix('0x')==hash)
   previous='0x'+h['prev_hash'].removeprefix('0x')
   if bindings.h32(previous) and v['tip'][0]-128<h['height']<=v['tip'][0]:v['headers'].add(previous)
   return res
  if 'successors' not in v['unlocked']:await self.derived(b,p,v)
  res=await p.primary.get_additions_and_removals(hash);check(res.get('success') is True)
  return {'success':True,**{k:[row for row in res[k] if txid(row) in v['known']] for k in ('additions','removals')}}
def original():
 owners.ids('snapshot')
 from solslot_api.app import app as primary_app
 from solslot_api.config import get_settings
 from ..generation_index import load_generation_read_anchor
 s=get_settings();return primary_app.state.coinset,s,load_generation_read_anchor(s)
def app(*,load=bindings.load_binding,resolve=original,surface=None):
 native=surface or NativeSurface(load,resolve)
 async def inner(scope,receive,send):
  code=503;result={'detail':'Selected native observation unavailable.'}
  if (scope['method'],scope['path'],scope.get('raw_path'),scope['query_string'])!=('POST',NATIVE_PATH,NATIVE_PATH.encode(),b'') or any(k.lower() in (b'cookie',b'authorization',b'proxy-authorization',b'x-forwarded-for') for k,_ in scope['headers']):code=404
  else:
   try:
    raw=await owners.body(receive,640);q=json.loads(raw);check(raw==bindings.canonical(q));data=await native.call(q)
    check(len(bindings.canonical(data))<=SZ);code=200;result={'value':data,'binding':q['binding']}
   except OverflowError:code=413
   except (KeyError,TypeError,ValueError,OSError,RuntimeError,TimeoutError,AttributeError):pass
  return await JSONResponse(result,status_code=code,headers=PRIVATE)(scope,receive,send)
 return inner
def original_call(ref,op,args):
 uid,_,_=owners.ids('worker')
 own,_,leaf,name=owners.ROLES['snapshot'];p=owners.RUN/leaf/name;expected=owners.verify_peer_path(p,own,owners.WORKER)
 raw=bindings.canonical({'binding':ref,'op':op,'args':args});check(len(raw)<=640)
 with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
  s.settimeout(105);s.connect(str(p));check(struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))[1]==expected)
  c=owners._NoTCP('solslot.com');c.sock=s
  try:
   c.request('POST',NATIVE_PATH,body=raw,headers={'Content-Type':'application/json','Connection':'close','Accept-Encoding':'identity'});res=c.getresponse()
   check(res.status==200 and res.getheader('Content-Type','').split(';')[0]=='application/json' and res.getheader('Content-Encoding','identity')=='identity')
   data=res.read(SZ+257);check(len(data)<=SZ+256);d=json.loads(data);check(set(d)=={'binding','value'} and d['binding']==ref);return d['value']
  finally:c.close()
class FieldNativeReader:
 """ChiaProvider-compatible field reader, intentionally without a permissive __getattr__ or raw RPC."""
 def __init__(self,b,*,call=original_call,clock=time.time):
  self.binding=b;self.ref=bindings.check(b);self.primary=self;self.config=SimpleNamespace(network='testnet11',primary_required=True);self.call=call;self.clock=clock;self.worker=None;self.slots=asyncio.Semaphore(3);self.local_bundle=contextvars.ContextVar('field-local-selected-bundle',default=None);self.base_url='field-native-selected-only'
 async def req(self,op,*args):
  check(self.binding['scope']['validFrom']<=self.clock()<self.binding['recoveryExpiresAt'])
  try:
   async with self.slots:return await asyncio.to_thread(self.call,self.ref,op,list(args))
  except (OSError,ValueError,TypeError,KeyError,http.client.HTTPException) as exc:raise ChiaProviderError('Selected original chain reader unavailable') from exc
 async def start(self):
  parse_peak(await self.get_network_info_primary(),await self.get_blockchain_state_primary(),'testnet11')
 def status(self):
  return {'primaryConfigured':True,'primaryRequired':True,'fallbackActive':False,'network':'testnet11'}
 async def close(self):pass
 async def _primary_available(self):
  try:await self.start();return True
  except Exception:return False
 async def get_network_info(self):return await self.req('network')
 get_network_info_primary=get_network_info
 async def get_blockchain_state(self):return await self.req('peak')
 get_blockchain_state_primary=get_blockchain_state
 def attach_worker(self,w):
  check(self.worker is None and w.store is not None);self.worker=w
 def retained(self):
  from ..stripe_delivery_store import StripeDeliveryNotFound
  try:op=self.worker.store.get(self.binding['purchaseId']) if self.worker is not None else None
  except StripeDeliveryNotFound:op=None
  if op is None:return [],{}
  check(op.purchase_id==self.binding['purchaseId'])
  from ..stripe_delivery_worker import _prepared_from_binding
  tx=[];children={}
  if op.receipt_coin_id and op.receipt_puzzle_hash and op.receipt_funding_input_coin_id:
   check(op.receipt_funding_input_coin_id==hx(fees(self.binding)[1].name()))
   c=Coin(fees(self.binding)[1].name(),bytes32.from_hexstr(op.receipt_puzzle_hash),2);check(hx(c.name())==op.receipt_coin_id);children[op.receipt_coin_id]=c
  for entry in (op.receipt_funding_exact_bundle,op.delivery_exact_bundle):
   if entry:
    packed=_prepared_from_binding(entry);bundle=SpendBundle.from_json_dict(entry['spendBundle']);tx.append(hx(bundle.name()))
    for c in bundle.additions():
     if hx(c.name()) in {*op.expected_delivery_output_coin_ids,*op.expected_treasury_output_coin_ids,op.receipt_coin_id}:children[hx(c.name())]=c
  return tx,children
 async def get_coin_record_by_name(self,id):
  _,kids=self.retained()
  if id in kids:return await self.req('expected_child',kids[id].to_json_dict())
  return await self.req('coin',id)
 get_coin_record_by_name_primary=get_coin_record_by_name
 async def get_puzzle_and_solution(self,id,height):return await self.req('reveal',id,height)
 get_puzzle_and_solution_primary=get_puzzle_and_solution
 async def get_coin_records_by_puzzle_hash(self,puzzle_hash,*,include_spent=False):
  check(puzzle_hash==hx(fees(self.binding)[0].puzzle_hash) and not include_spent);return await self.req('fee_outputs')
 get_coin_records_by_puzzle_hash_primary=get_coin_records_by_puzzle_hash
 async def get_mempool_items_by_coin_name(self,id):
  saved,_=self.retained();bound=self.local_bundle.get()
  if bound and bound not in saved:saved.append(bound)
  entries=await self.req('pending',id,saved)
  if saved and any(v.get('pending') for v in entries):raise ChiaProviderError('A competing pending input needs reconciliation')
  return entries
 async def get_block_record_by_height(self,height):return await self.req('header_height',height)
 async def get_block_record(self,hash):return await self.req('header_hash',hash)
 async def get_additions_and_removals(self,hash):return await self.req('changes',hash)
 async def get_cost_fee_advice(self,*,cost,target_seconds):
  return advice_value(await self.req('advice',cost,target_seconds),cost,target_seconds)
 async def get_fee_estimate(self,*,target_times,spend_bundle=None,cost=None,require_primary=False):
  check(type(target_times) is list and len(target_times)==1 and type(target_times[0]) is int and 0<target_times[0]<=3600 and ((spend_bundle is None)!=(cost is None)))
  if spend_bundle is not None:
   # Source bytes never travel over the read endpoint. Consensus CLVM executes in the original worker.
   from ..protocol_admission import admission_conditions
   check(type(spend_bundle) is dict and len(spend_bundle.get('coin_spends',[])) in range(1,21))
   bundle=SpendBundle.from_json_dict(spend_bundle);check(len(bytes(bundle))<=2*1024*1024)
   external={hx(c.name()) for c in bundle.removals()}-{hx(c.name()) for c in bundle.additions()}
   check(external and len(external)<=10)
   # Each external coin must actually belong to the bound mutable order. Historical authority records are excluded here.
   for id in external:
    row=await self.req('spend_input',id);check(row is not None and txid(row)==id)
   info,chain=await asyncio.gather(self.get_network_info(),self.get_blockchain_state());height,_=parse_peak(info,chain,'testnet11')
   measured=admission_conditions(bundle,height,'testnet11');cost=int(measured.cost)
  check(type(cost) is int and 0<cost<=11_000_000_000)
  return await self.req('estimate',cost,target_times[0])
 async def observe_exact_protocol_bundle(self,bundle):
  mark=self.local_bundle.set(hx(SpendBundle.from_json_dict(bundle).name()))
  try:return await ChiaProvider.observe_exact_protocol_bundle(self,bundle)
  finally:self.local_bundle.reset(mark)
 async def _primary_inputs_clear(self,bundle):return await ChiaProvider._primary_inputs_clear(self,bundle)
 async def primary_expiry_input_evidence(self,bundle,*,height):return await ChiaProvider.primary_expiry_input_evidence(self,bundle,height=height)
 async def push_tx(self,*a,**kw):raise ChiaProviderError('There is no submission through the field read service')
 push_tx_confirmed_in_primary_mempool=push_tx
