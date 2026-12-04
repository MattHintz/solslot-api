import asyncio,time
from unittest.mock import AsyncMock
from types import SimpleNamespace as NS
import httpx,pytest
from solslot_api import field_registered_pending as field
from solslot_api.generation_primary_reader_app import create_primary_reader_app
from solslot_api.vault_card_pending_read import ROUTE,SCHEMA
from tests.test_on_demand_facade import specimen
from tests.test_vault_card_pending_read import setup

@pytest.mark.asyncio
@pytest.mark.parametrize('peer',['10.77.0.10','10.77.0.11'])
async def test_original_pending_reader_keeps_bank_and_only_one_field_both_roles(monkeypatch,peer):
 b=specimen();c=setup(monkeypatch);app=field.in_original(c.app,c.node,load=lambda:b)
 async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app,client=(peer,80)),base_url='https://reader') as cl:
  req=lambda d:cl.post(ROUTE,json=d)
  bank=dict(releaseId=c.order.release_id,purchaseId=c.order.purchase_id,coinId='0x'+'17'*32)
  old=await req(bank);assert old.status_code==200 and old.json()['purchaseId']==c.order.purchase_id
  f=dict(releaseId=b['releaseId'],purchaseId=b['purchaseId'],coinId=b['vaultCoinId'])
  for cid in [b['vaultCoinId'],*b['originalCoinIds'],*b['reservedCoinIds']]:
   response=await req(dict(f,coinId=cid));assert response.status_code==200 and response.json()==dict(schema=SCHEMA,releaseId=f['releaseId'],purchaseId=f['purchaseId'],coinId=cid,pending=False,readUntil=b['recoveryExpiresAt'])
  c.rpc.return_value={'success':True,'mempool_items':[{'private':'must not return'}]}
  yes=await req(f);assert yes.json()['pending'] is True and 'private' not in yes.text
  c.rpc.return_value={'success':True};assert (await req(f)).status_code==503
  c.rpc.return_value={'success':True,'mempool_items':[]};assert (await req(dict(f,purchaseId=bank['purchaseId']))).status_code==503
  c.node.get_coin_record_by_name_primary=AsyncMock(return_value={'coin_record':None})
  assert (await req(dict(f,coinId='0x'+'67'*32))).status_code==503
  assert (await req(bank)).json()==old.json()

@pytest.mark.asyncio
async def test_original_reader_denies_foreign_peer_and_absent_or_expired_binding(monkeypatch):
 b=specimen();c=setup(monkeypatch)
 body=dict(releaseId=b['releaseId'],purchaseId=b['purchaseId'],coinId=b['vaultCoinId'])
 for ip,load,clock in [('10.77.0.12',lambda:b,time.time),('10.77.0.2',lambda:b,time.time),('10.77.0.10',lambda:None,time.time),('10.77.0.11',lambda:b,lambda:b['recoveryExpiresAt'])]:
  app=field.in_original(c.app,c.node,load=load,clock=clock)
  async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app,client=(ip,80)),base_url='https://reader') as cl:
   assert (await cl.post(ROUTE,json=body)).status_code in (403,400,503)
 assert c.rpc.await_count==0

@pytest.mark.asyncio
async def test_only_single_two_mojo_child_of_verified_receipt_parent(monkeypatch):
 from chia_rs import Coin
 from chia_rs.sized_bytes import bytes32
 from tests.test_vault_stripe_protection import record
 b=specimen();c=setup(monkeypatch);app=field.in_original(c.app,c.node,load=lambda:b)
 parent=Coin(bytes32.from_hexstr(b['fundingSource']),bytes32.from_hexstr(field.ORIGINAL),b['scope']['maximumFeePerStageMojos']+4)
 good=Coin(parent.name(),bytes32(b'K'*32),2);bad=Coin(parent.name(),bytes32(b'K'*32),3);other=Coin(bytes32(b'L'*32),bytes32(b'K'*32),2)
 async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app,client=('10.77.0.11',80)),base_url='https://reader') as cl:
  for coin,expected in ((good,200),(bad,503),(other,503)):
   c.node.get_coin_record_by_name_primary=AsyncMock(return_value=record(coin,190))
   r=await cl.post(ROUTE,json=dict(releaseId=b['releaseId'],purchaseId=b['purchaseId'],coinId='0x'+coin.name().hex()))
   assert r.status_code==expected
