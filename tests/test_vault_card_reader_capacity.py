"""Exercise the same private listener limit and complete cold proofs used by card readiness."""
import asyncio
from collections import Counter
from contextlib import asynccontextmanager
import socket
import ssl
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
import uvicorn

from solslot_api import generation_primary_reader as reader
from solslot_api import vault_card_settlement as settlement
from solslot_api import vault_stripe_protection as protection
from solslot_api.generation_primary_reader_app import create_primary_reader_app
from tests.test_generation_primary_reader import Node
from tests.test_vault_stripe_protection import fixture


@asynccontextmanager
async def private_listener(app):
    connections=set()
    async def enrolled_local_peer(scope, receive, send):
        if scope['type']=='http':
            connections.add(scope['client'][1])
            scope={**scope,'client':('10.77.0.10',scope['client'][1])}
        await app(scope,receive,send)

    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0))
        sock.listen(32)
        port=sock.getsockname()[1]
        server=uvicorn.Server(uvicorn.Config(enrolled_local_peer,log_level='critical',access_log=False,
            limit_concurrency=24,backlog=32,lifespan='on'))
        runner=asyncio.create_task(server.serve(sockets=[sock]))
        try:
            async with asyncio.timeout(5):
                while not server.started:
                    await asyncio.sleep(.005)
            yield f'http://127.0.0.1:{port}/v1/generation/chain',connections
        finally:
            server.should_exit=True
            await runner


@pytest.mark.asyncio
async def test_three_cold_readers_stay_within_original_socket_and_native_limits(monkeypatch):
    node=Node()
    seen=Counter()
    active=peak=0
    async def lookup(method,body):
        nonlocal active,peak
        assert method=='/get_coin_record_by_name'
        active+=1
        peak=max(peak,active)
        try:
            await asyncio.sleep(.02)
            seen[body['name']]+=1
            return {'success':True,'coin_record':{'name':body['name']}}
        finally:
            active-=1
    node.primary._post=lookup
    names=['0x'+f'{i:064x}' for i in range(48)]
    async with private_listener(create_primary_reader_app(provider=node)) as (url,connections):
        monkeypatch.setattr(reader,'PRIMARY_READER_URL',url)
        settings=SimpleNamespace(network='testnet11',generation_primary_url=url,
            generation_primary_ca_cert_path=ssl.get_default_verify_paths().cafile,
            generation_primary_client_cert_path=None,generation_primary_client_key_path=None)
        readers=[reader.private_primary_reader(settings) for _ in range(3)]
        try:
            rows=await asyncio.gather(*(readers[i%3].primary.get_coin_record_by_name(name) for i,name in enumerate(names)))
            assert [r['name'] for r in rows]==names
            assert 4<=peak<=8
            assert len(connections)<=3*reader.PRIVATE_READER_CONNECTIONS
            assert seen==Counter(names)
            # A subsequent read of the same coin must ask the native node again.
            assert (await readers[0].primary.get_coin_record_by_name(names[0]))['name']==names[0]
            assert seen[names[0]]==2
            with pytest.raises(ValueError,match='METHOD_REJECTED'):
                await readers[0].primary._post('/push_tx',{})
        finally:
            await asyncio.gather(*(p.close() for p in readers))


def roster(monkeypatch,handler):
    now=int(time.time())
    order=SimpleNamespace(release_id='release',purchase_id='purchase',batch_hash='batch',reserved_coin_ids=('a','b'),
        network='testnet11',expires_at=now+7200,session_id=None)
    scope=SimpleNamespace(expiresAt=order.expires_at,signerIndices=(0,1))
    native=SimpleNamespace(release_id=order.release_id,scope=scope)
    keys=tuple(bytes([i])*48 for i in (1,2,3))
    urls=tuple(f'https://peer{i}.invalid' for i in range(3))
    settings=SimpleNamespace(zkpassport_validator_urls=urls)
    monkeypatch.setattr(settlement.VaultCardNative,'configured',lambda _:native)
    monkeypatch.setattr(settlement,'configured_validator_pubkeys',lambda _:keys)
    monkeypatch.setattr(settlement,'_private_validator_client',lambda _:httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    def response(i):
        return dict(releaseId=order.release_id,purchaseId=order.purchase_id,batchHash=order.batch_hash,
            reservedCoinIds=list(order.reserved_coin_ids),network=order.network,signerIndex=i,validatorPubkey='0x'+keys[i].hex())
    return settings,order,native,response


@pytest.mark.asyncio
async def test_cold_proofs_run_together_and_every_new_check_reads_both_pinned_signers(monkeypatch):
    calls=[]
    witnesses=set()
    opened=asyncio.Event()
    stale=False
    async def handler(request):
        i=int(request.url.host[4])
        calls.append(i)
        witnesses.add(i)
        if len(witnesses)==2:opened.set()
        await opened.wait()
        assert 40<request.extensions['timeout']['read']<=settlement.COLD_VALIDATOR_PROOF_SECONDS
        result=response(i)
        if stale and i==1:result['reservedCoinIds']=['old','b']
        return httpx.Response(200,json=result)
    settings,order,_,response=roster(monkeypatch,handler)
    await settlement.validator_coverage(settings,order)
    stale=True
    with pytest.raises(ValueError,match='independent validators'):
        await settlement.validator_coverage(settings,order)
    assert Counter(calls)=={0:2,1:2}


@pytest.mark.asyncio
@pytest.mark.parametrize('field,wrong',[('releaseId','other'),('purchaseId','other'),('batchHash','other'),
    ('reservedCoinIds',['b','a']),('network','mainnet'),('signerIndex',2),('validatorPubkey','different')])
async def test_foreign_original_field_at_one_peer_cannot_be_replaced_by_third(monkeypatch,field,wrong):
    calls=[]
    async def handler(request):
        i=int(request.url.host[4]);calls.append(i)
        return httpx.Response(200,json={**response(i),**({field:wrong} if i==1 else {})})
    settings,order,_,response=roster(monkeypatch,handler)
    with pytest.raises(ValueError,match='independent validators'):
        await settlement.validator_coverage(settings,order)
    assert sorted(calls)==[0,1]


@pytest.mark.asyncio
async def test_stalled_native_proof_is_cancelled_and_a_fresh_call_can_succeed(monkeypatch):
    active=set()
    stall=True
    async def handler(request):
        i=int(request.url.host[4]);active.add(i)
        try:
            if stall:await asyncio.Event().wait()
            return httpx.Response(200,json=response(i))
        finally:
            active.remove(i)
    settings,order,_,response=roster(monkeypatch,handler)
    monkeypatch.setattr(settlement,'COLD_VALIDATOR_PROOF_SECONDS',.025)
    with pytest.raises(ValueError,match='in time'):
        await settlement.validator_coverage(settings,order)
    assert not active
    stall=False
    await settlement.validator_coverage(settings,order)


@pytest.mark.asyncio
async def test_proof_that_finishes_after_the_last_original_dispatch_is_rejected(monkeypatch):
    calls=[]
    async def handler(request):
        i=int(request.url.host[4]);calls.append(i)
        assert 0<request.extensions['timeout']['read']<=3
        clock[0]=order.expires_at-1950
        return httpx.Response(200,json=response(i))
    settings,order,_,response=roster(monkeypatch,handler)
    clock=[order.expires_at-1953]
    monkeypatch.setattr(settlement,'time',SimpleNamespace(time=lambda:clock[0]))
    with pytest.raises(ValueError,match='Insufficient time'):
        await settlement.validator_coverage(settings,order)
    assert sorted(calls)==[0,1]
    with pytest.raises(ValueError,match='Insufficient time'):
        await settlement.validator_coverage(settings,order)
    assert len(calls)==2


@pytest.mark.asyncio
async def test_waiting_receipt_and_stalled_allocation_do_not_claim_funds(tmp_path,monkeypatch):
    f=await fixture(tmp_path,monkeypatch)
    never=asyncio.Event()
    check=AsyncMock(side_effect=never.wait)
    monkeypatch.setattr(protection,'precharge_services',check)
    assert not await protection.current_card_coverage(f.x.app,f.x.s,f.o,now=f.x.now)
    check.assert_not_awaited()
    async def stall(*_args):
        await never.wait()
    check.side_effect=stall
    monkeypatch.setattr(settlement,'CHECKOUT_READINESS_SECONDS',.025)
    with pytest.raises(ValueError,match='did not finish in time'):
        await protection.allocate_current_card_coverage(f.x.app,f.x.s,f.o,now=f.x.now)
    check.assert_awaited_once()
    assert f.fondos.cards.get(f.o.purchase_id) is None


def test_bound_session_uses_original_provider_expiry_and_native_margin(monkeypatch):
    order = SimpleNamespace(expires_at=10_000, session_id=None, session_expires_at=None)
    monkeypatch.setattr(settlement, 'time', SimpleNamespace(time=lambda: 9_000))
    assert settlement.checkout_readiness_seconds(order, 9_000) <= 0
    order.session_id = 'cs_test_original'
    assert settlement.checkout_readiness_seconds(order, 9_000) <= 0
    order.session_expires_at = 9_800
    assert settlement.checkout_readiness_seconds(order, 9_700) == 90
    assert settlement.checkout_readiness_seconds(order, 9_790) == 10
    assert settlement.checkout_readiness_seconds(order, 9_800) <= 0
    order.session_expires_at = 10_800
    assert settlement.checkout_readiness_seconds(order, 9_870) == 10
    assert settlement.checkout_readiness_seconds(order, 9_880) <= 0
