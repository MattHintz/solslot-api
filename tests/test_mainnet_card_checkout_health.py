import asyncio
import json
import os
from types import SimpleNamespace
import pytest

from solslot_api import mainnet_card_checkout_health as h
from .test_mainnet_card_validator_reader import order


@pytest.mark.asyncio
@pytest.mark.parametrize('case',['ready','wrong-nonce','stale','future','wrong-worker','denied','wrong-coins'])
async def test_local_worker_bound_to_order_and_one_check(case,order,monkeypatch,tmp_path):
    sock=tmp_path/'reader.sock'
    monkeypatch.setattr(h,'ADDRESS',sock)
    monkeypatch.setattr(h,'verify_peer_path',lambda *_:os.geteuid()+(case=='wrong-worker'))
    received=[]
    async def check(r,w):
        try:
            raw=await r.readline()
            if not raw:return
            data=json.loads(raw);received.append(data)
            data.update(ready=case!='denied',checkedAt=int(h.time.time())+({'future':8,'stale':-20}.get(case,0)))
            if case=='wrong-nonce':data['nonce']='0'*48
            if case=='wrong-coins':data['binding']='e'*64
            w.write(json.dumps(data).encode()+b'\n');await w.drain()
        finally:w.close();await w.wait_closed()
    async with await asyncio.start_unix_server(check,path=sock):
        if case=='ready':
            assert await h.probe(order,order.expires_at)
            assert received[0]['purchase']==order.purchase_id and len(received[0]['nonce'])==48
        else:
            with pytest.raises(ValueError):
                await h.probe(order,order.expires_at)
    await asyncio.sleep(0)
