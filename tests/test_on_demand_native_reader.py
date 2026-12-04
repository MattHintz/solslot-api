import asyncio,copy,time,types,json
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock
import httpx,pytest
from solslot_api.vault_card_field import on_demand_native_reader as n
from tests.test_on_demand_facade import specimen
def h(v):return '0x'+format(v,'02x')*32
def selected():
 b=specimen();return b,int(time.time())
class PrivateNode:
 def __init__(self):
  self.base_url='https://127.0.0.1:18555';self.rpc=[];self.records={};self.pending={};self.blocks={}
 async def _post(self,path,data):
  self.rpc.append((path,data));return self.pending.get(data['coin_name'],{'success':True,'mempool_items':[]})
 async def get_block_record_by_height(self,ht):return {'success':True,'block_record':{'height':ht,'header_hash':h(91)}}
 async def get_block_record(self,hash):return {'success':True,'block_record':{'height':22,'header_hash':hash,'prev_hash':h(90)}}
 async def get_additions_and_removals(self,hash):return {'success':True,'additions':list(self.records.values()),'removals':[]}
class Original:
 def __init__(self):
  self.primary=PrivateNode();self.config=NS(network='testnet11',primary_url=self.primary.base_url);self.read=[];self.audit=[]
 async def get_network_info_primary(self):return {'success':True,'network_name':'testnet11'}
 async def get_blockchain_state_primary(self):return {'success':True,'blockchain_state':{'sync':{'synced':True,'sync_mode':False},'peak':{'height':200,'header_hash':h(91)}}}
 async def get_coin_record_by_name_primary(self,id):self.read.append(id);return self.primary.records.get(id)
 async def get_puzzle_and_solution_primary(self,*a):self.audit.append(a);return None
 def get_coin_records_by_puzzle_hash_primary(self,*a,**kw):raise AssertionError('Unauthorized full treasury enumeration')
 def push_tx(self,*a,**kw):raise AssertionError('The original RPC cannot submit for this client')
async def witness(b,p,s,a):
 t=n.Trace(p);t.reads[('coin',h(72))]={'only':'actual-synthetic-issuer-record'};return t
def args(b,op,*xs):return {'binding':n.bindings.check(b),'op':op,'args':list(xs)}
@pytest.mark.asyncio
async def test_exact_funding_names_pending_privacy_and_no_arbitrary_rpc():
 b,now=selected();p=Original();x=n.NativeSurface(lambda:b,lambda:(p,{},None),witness,lambda:now)
 other=n.Coin(n.bytes32.from_hexstr(n.SOURCE),n.bytes32.from_hexstr(n.PUZZLE),123)
 for c in [*n.fees(),other]:
  p.primary.records[n.hx(c.name())]={'coin':c.to_json_dict(),'spent':False,'confirmed_block_index':188,'spent_block_index':0}
 assert len(await x.call(args(b,'fee_outputs')))==6
 assert set(p.read)=={n.hx(c.name()) for c in n.fees()} and n.hx(other.name()) not in p.read
 coin=n.hx(n.fees()[0].name());p.primary.pending[coin]={'success':True,'mempool_items':[{'spend_bundle_name':h(23),'privateMempool':'never-export-this'}]}
 assert await x.call(args(b,'pending',coin,[h(23)]))==[{'spend_bundle_name':h(23)}]
 assert await x.call(args(b,'pending',coin,[]))==[{'pending':True}]
 p.primary.pending[coin]={'success':False,'mempool_items':[]}
 with pytest.raises(ValueError):await x.call(args(b,'pending',coin,[]))
 for op,vals in [('push_tx',[]),('coin',[n.hx(other.name())]),('pending',[h(72),[]]),('reveal',[coin,193]),('spend_input',[b['vaultCoinId']]),('header_height',[100]),('header_hash',[h(0x56)]),('estimate',[2**60,300])]:
  with pytest.raises(ValueError):await x.call(args(b,op,*vals))
 assert n.hx(other.name()) not in p.read and await x.call(args(b,'coin',h(72)))=={'only':'actual-synthetic-issuer-record'}
 assert (await x.call(args(b,'header_height',188)))['success']
 changes=await x.call(args(b,'changes',h(91)));assert len(changes['additions'])==6 and 'removals' in changes
@pytest.mark.asyncio
async def test_expired_or_wrong_binding_wrong_primary_and_wrong_worker_routes_are_closed():
 b,now=selected();p=Original();clock=[now];x=n.NativeSurface(lambda:b,lambda:(p,{},None),witness,lambda:clock[0])
 a=n.app(surface=x);body=n.bindings.canonical(args(b,'network'))
 async with httpx.AsyncClient(transport=httpx.ASGITransport(app=a),base_url='https://original.invalid') as c:
  assert (await c.post(n.NATIVE_PATH,content=body)).json()['value']['network_name']=='testnet11'
  assert (await c.post(n.NATIVE_PATH+'?order=wrong',content=body)).status_code==404
  assert (await c.post(n.NATIVE_PATH,headers={'cookie':'bad=wallet'},content=body)).status_code==404
  assert (await c.post(n.NATIVE_PATH,content=n.bindings.canonical(dict(args(b,'network'),binding='0'*64)))).status_code==503
  clock[0]=b['recoveryExpiresAt'];assert (await c.post(n.NATIVE_PATH,content=body)).status_code==503
  clock[0]=now;p.primary.base_url='https://example.invalid';assert (await c.post(n.NATIVE_PATH,content=body)).status_code==503
  assert (await c.post(n.NATIVE_PATH,content=b' '*2000)).status_code==413
@pytest.mark.asyncio
async def test_native_order_reconstruction_using_original_proof(tmp_path,monkeypatch):
 from tests.test_independent_card import fixture
 f=await fixture(tmp_path,monkeypatch);order=f.p;scope=f.x.n.scope.model_dump(mode='json');b={'scope':scope,'releaseId':f.route.release,'purchaseId':order.purchase_id}
 from solslot_api.vault_card_native import VaultCardRelease
 monkeypatch.setattr(VaultCardRelease,'for_original_native_read',classmethod(lambda cls,retained:cls.model_validate(retained['scope'])))
 monkeypatch.setattr(n.bindings,'from_verified_native',lambda s,o:b if (s,o)==(scope,order) else None)
 orig=Original();orig.get_network_info_primary=AsyncMock(return_value={'network_name':'testnet11'})
 t=await n.original_witness(b,orig,f.x.s,f.x.r.customers.index.anchor)
 assert type(t) is n.Trace and not hasattr(t,'push_tx')
@pytest.mark.asyncio
async def test_worker_cardonly_client_refuses_submit_and_nonselected_treasury():
 b,now=selected();calls=[];orig=Original();surface=n.NativeSurface(lambda:b,lambda:(orig,{},None),witness,lambda:now)
 def tx(ref,op,args):calls.append(op);return asyncio.run(surface.call({'binding':ref,'op':op,'args':args}))
 r=n.FieldNativeReader(b,call=tx,clock=lambda:now);await r.start()
 for k in ('push_tx','push_tx_confirmed_in_primary_mempool'):
  with pytest.raises(n.ChiaProviderError):await getattr(r,k)({})
 with pytest.raises(ValueError):await r.get_coin_records_by_puzzle_hash(h(66),include_spent=False)
 assert (await r.get_coin_records_by_puzzle_hash(n.PUZZLE,include_spent=False))==[] and set(calls)=={'network','peak','fee_outputs'}

@pytest.mark.asyncio
async def test_unconfirmed_receipt_and_immutable_child_scope_avoid_unrelated_node_reads():
 b,now=selected();o=Original();s=n.NativeSurface(lambda:b,lambda:(o,{},None),witness,lambda:now)
 parent=n.fees()[1];child=n.Coin(parent.name(),n.bytes32.from_hexstr(h(92)),2)
 rejected=n.Coin(parent.name(),n.bytes32.from_hexstr(h(92)),3)
 with pytest.raises(ValueError):await s.call(args(b,'expected_child',rejected.to_json_dict()))
 assert n.hx(rejected.name()) not in o.read
 assert await s.call(args(b,'expected_child',child.to_json_dict())) is None
 parent_id=n.hx(parent.name());p=n.FieldNativeReader(b,call=lambda pin,op,params:None,clock=lambda:now)
 from solslot_api.stripe_delivery_store import StripeDeliveryNotFound
 def miss(id):raise StripeDeliveryNotFound('no private order')
 p.attach_worker(NS(store=NS(get=miss)));assert p.retained()==([], {})
 with pytest.raises(ValueError):p.attach_worker(NS(store=NS()))
 op=NS(purchase_id=b['purchaseId'],receipt_coin_id=n.hx(child.name()),receipt_puzzle_hash=n.hx(child.puzzle_hash),receipt_funding_input_coin_id=parent_id,receipt_funding_exact_bundle=None,delivery_exact_bundle=None)
 p.worker.store.get=lambda _:op;assert p.retained()[1]=={n.hx(child.name()):child}
 op.receipt_funding_input_coin_id=h(37)
 with pytest.raises(ValueError):p.retained()

@pytest.mark.asyncio
async def test_worker_exact_bundle_context_does_not_emit_unrelated_tx_or_mempool_data():
 b,now=selected();p=Original();s=n.NativeSurface(lambda:b,lambda:(p,{},None),witness,lambda:now);id=n.hx(n.fees()[0].name());other=h(27)
 p.primary.pending[id]={'success':True,'mempool_items':[{'spend_bundle_name':other,'unrelatedContents':'sensitive'}]}
 out=await s.call(args(b,'pending',id,[h(26)]));assert out==[{'pending':True}] and other not in json.dumps(out)
 with pytest.raises(ValueError):await s.call(args(b,'pending',h(56),[other]))
 assert all(body['coin_name']==id for rpc,body in p.primary.rpc)

def test_reviewed_read_scope_accepts_actual_bound_dynamic_order_without_enabling_ordinary_write_selector(monkeypatch):
 from solslot_api.vault_card_native import VaultCardRelease
 b,now=selected();monkeypatch.setattr(n.bindings,'load_binding',lambda:b)
 dynamic=VaultCardRelease.for_original_native_read(b);assert dynamic.paymentExpiresAt==b['scope']['paymentExpiresAt']
 with pytest.raises(ValueError):VaultCardRelease.model_validate(b['scope'])
 wrong=dict(b,purchaseId=h(51))
 with pytest.raises(ValueError):VaultCardRelease.for_original_native_read(wrong)

@pytest.mark.asyncio
async def test_fee_request_executes_actual_native_clvm_locally_and_sends_cost_only():
 from tests.test_relative_protocol_admission import timed_bundle
 b,now=selected();bundle=timed_bundle([[80,86400]]);raw=bundle.to_json_dict();external=bundle.removals()[0];calls=[]
 def call(ref,op,args):
  calls.append((op,args))
  if op=='spend_input':return {'coin':external.to_json_dict()}
  if op=='network':return {'success':True,'network_name':'testnet11'}
  if op=='peak':return {'success':True,'blockchain_state':{'sync':{'synced':True,'sync_mode':False},'peak':{'height':4_800_000,'header_hash':h(91)}}}
  if op=='estimate':return {'cost':args[0]}
 r=n.FieldNativeReader(b,call=call,clock=lambda:now)
 quote=await r.get_fee_estimate(target_times=[60],spend_bundle=raw,require_primary=True)
 assert 0<quote['cost']<=11_000_000_000 and all('coin_spends' not in json.dumps(q) and 'aggregated_signature' not in json.dumps(q) for _,q in calls)

@pytest.mark.asyncio
async def test_exact_retained_deed_funding_and_confirmation_survive_a_closed_sale():
 b,now=selected();o=Original();ran=[]
 async def closed(*_):ran.append(True);raise ValueError('Both deeds already left the sale')
 nread=n.NativeSurface(lambda:b,lambda:(o,{},None),closed,lambda:now)
 assert await nread.call(args(b,'coin',b['reservedCoinIds'][0])) is None and not ran
 assert await nread.call(args(b,'fee_outputs'))==[] and not ran
 with pytest.raises(ValueError):await nread.call(args(b,'coin',h(72)))
 assert ran

@pytest.mark.parametrize('source',['primary','coinset-advisory',None])
@pytest.mark.asyncio
async def test_cost_advice_preserves_original_provider_source_and_optional_absence(source):
 from decimal import Decimal
 from solslot_api.cost_fees import CostFeeAdvice,CostFeeTier
 from solslot_api.vault_card_runtime import CardPrimary
 b,now=selected();p=Original();x=n.NativeSurface(lambda:b,lambda:(p,{},None),witness,lambda:now)
 price=CostFeeAdvice(100,CostFeeTier('standard',81,Decimal('0.81'),240),source,1700000000.) if source else None
 p.get_cost_fee_advice=AsyncMock(return_value=price);z=n.FieldNativeReader(b,clock=lambda:now)
 async def req(op,*v):return await x.call(args(b,op,*v))
 z.req=req
 assert await z.get_cost_fee_advice(cost=100,target_seconds=300)==price;p.get_cost_fee_advice.assert_awaited_once_with(cost=100,target_seconds=300)
 wrapper=CardPrimary(z,external_advice_limit=80)
 assert await wrapper.get_cost_fee_advice(cost=100,target_seconds=300)==(None if source=='coinset-advisory' else price)

@pytest.mark.asyncio
async def test_real_reader_errors_and_mandatory_native_estimate_never_become_optional():
 from solslot_api.chia_provider import ChiaProviderError
 b,now=selected();p=Original();x=n.NativeSurface(lambda:b,lambda:(p,{},None),witness,lambda:now)
 p.get_cost_fee_advice=AsyncMock(side_effect=ChiaProviderError('Original primary unavailable'))
 with pytest.raises(ChiaProviderError):await x.call(args(b,'advice',100,300))
 p.get_fee_estimate=AsyncMock(return_value={'success':True,'target_times':[300]})
 with pytest.raises((ValueError,RuntimeError)):await x.call(args(b,'estimate',100,300))
 p.get_cost_fee_advice.assert_awaited_once()
 base=dict(cost=100,source='primary',receivedAt=1.,tier='standard',fee=10,rate='0.1',target=300)
 for ch in ({'cost':99},{'source':'interpolated'},{'rate':'NaN'},{'target':False},{'tier':'urgent'},{'receivedAt':float('inf')}):
  with pytest.raises(ValueError):n.advice_value({**base,**ch},100,300)
