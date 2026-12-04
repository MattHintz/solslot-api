"""Vault-authenticated history over the real journal. No public node or wallet is used."""
import json
from secrets import token_urlsafe
from types import SimpleNamespace as NS

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from solslot_api import credential_auth
from solslot_api.secondary_journal import Market
from solslot_api.secondary_routes import get_settings, router


def hx(i):
    return "0x"+format(i,"064x")


@pytest.mark.asyncio
async def test_private_history_keeps_only_real_participants_and_current_generation(tmp_path, monkeypatch):
    seller, buyer, third, generation = map(hx,[1,2,3,4])
    owners = {v: bytes([i])*48 for i,v in enumerate((seller,buyer,third),start=1)}
    cfg=NS(vault_session_jwt_secret=token_urlsafe(32),vault_session_ttl_seconds=600,network="testnet11",
           deployment_generation_id=generation,secondary_resale_enabled=False,alpha_writes_enabled=False)
    def record(v):
        return NS(launcher_id=bytes.fromhex(v[2:]),auth_type=1,owner_pubkey=owners[v],owner_evm_address=None)
    monkeypatch.setattr(credential_auth,"require_vault_record",record)
    def headers(v):
        who=credential_auth.VerifiedOwner(owner_key="0x"+owners[v].hex(),auth_type="chia_bls",vault_record=record(v))
        token=credential_auth.issue_vault_session(cfg,who,scope="vault")[0]
        return {"Cookie":credential_auth.VAULT_SESSION_COOKIE+"="+token}
    chain=NS(clock=lambda:100)
    market=Market(tmp_path/"receipts.sqlite",chain)
    def row(i,src,dst,status,gen=generation):
        body=dict(seller_vault=src,deed_id=hx(100+i),price_mojos="1000",expires_at=50 if status=="EXPIRED" else 200,generation=gen)
        return (hx(i),json.dumps(body),status,dst)
    with market.db() as db:
        db.executemany("INSERT INTO sale (id,body,status,buyer) VALUES(?,?,?,?)",[
            row(5,seller,None,"DRAFT"),row(6,seller,buyer,"STALE"),row(7,third,None,"DRAFT"),
            row(8,seller,None,"EXPIRED",hx(99)),row(9,buyer,None,"EXPIRED")])
        # A preview or checkout attempt is not a signed purchase or a listing in a third wallet's history.
        db.execute("INSERT INTO review(id,listing,actor,action,payload) VALUES(?,?,?,?,?)",(hx(13),hx(6),third,"take","{}"))
    app=FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_settings]=lambda:cfg
    app.state.secondary_market=Market(market.path,chain)
    route=lambda v:f"/customer/vaults/{v}/secondary/listings"
    async with AsyncClient(transport=ASGITransport(app=app),base_url="https://test.invalid") as client:
        assert (await client.get(route(seller))).status_code==401
        assert (await client.get(route(seller),headers=headers(buyer))).status_code==403
        for actor,ids in ((seller,[6,5]),(buyer,[9,6]),(third,[7])):
            r=await client.get(route(actor),headers=headers(actor))
            assert r.status_code==200,r.text
            assert "no-store" in r.headers["Cache-Control"]
            assert r.json()["vaultId"]==actor and r.json()["generationId"]==generation
            assert [x["listing_id"] for x in r.json()["listings"]]==list(map(hx,ids))
        # Even an expired unpublished draft cannot be recovered by its ID from a different vault or public link.
        assert (await client.get(route(seller)+"/"+hx(9),headers=headers(seller))).status_code==404
        assert (await client.get("/secondary/listings/"+hx(9))).status_code==404


def test_private_history_returns_a_bounded_recent_page(tmp_path):
    m=Market(tmp_path/"receipts.sqlite",NS(clock=lambda:200))
    with m.db() as d:
        for i in range(60):
            d.execute("INSERT INTO sale(id,body,status) VALUES(?,?,?)",
                (hx(300+i), json.dumps(dict(generation=hx(3),seller_vault=hx(2),deed_id=hx(i),price_mojos="1",expires_at=50)), "EXPIRED"))
    result=m.history(hx(2),hx(3))
    assert result["hasMore"] and len(result["listings"])==50
    assert result["listings"][0]["listing_id"]==hx(359) and result["listings"][-1]["listing_id"]==hx(310)


@pytest.mark.asyncio
async def test_public_availability_distinguishes_closed_unavailable_generation_and_node(tmp_path, monkeypatch):
    from solslot_api.secondary_chain import SecondaryChain, PaidSaleProgramUnavailable
    from solslot_api import secondary_chain as native
    cfg=NS(network='testnet11',secondary_resale_enabled=False,alpha_writes_enabled=True,launch_control_enabled=False)
    fixed=NS(vault_module=bytes.fromhex('11'*32))
    def checked(_settings,_index,*,now,paid_sale=False):
        if paid_sale: raise ValueError("verified original generation")
        return fixed
    r=NS(provider=NS(config=NS(network='testnet11',primary_required=True)),index=object(),settings=cfg)
    from tests.test_verified_peer_purchase_evidence import make_journals
    store = make_journals(tmp_path,'0x'+'31'*32)
    chain=SecondaryChain(r,store)
    monkeypatch.setattr(native,'current_customer_launch_bindings',checked)
    with pytest.raises(PaidSaleProgramUnavailable): chain.bindings()
    app=FastAPI();app.include_router(router);app.dependency_overrides[get_settings]=lambda:cfg
    app.state.secondary_market=Market(tmp_path/'status.sqlite',chain)
    async with AsyncClient(transport=ASGITransport(app=app),base_url='https://test.invalid') as api:
        for expected in ('closed','sale_program_unavailable','temporarily_unavailable','ready'):
            cfg.secondary_resale_enabled=expected!='closed'
            if expected=='temporarily_unavailable':
                def stale(*args,**kwargs):raise ValueError('stale independent evidence')
                monkeypatch.setattr(native,'current_customer_launch_bindings',stale)
            if expected=='ready':
                async def ready():return bytes.fromhex('31'*32)
                monkeypatch.setattr(chain,'ready',ready)
            resp=await api.get('/secondary/listings')
            assert resp.status_code==200,resp.text
            assert resp.json()['availability']==expected and resp.json()['listings']==[]
            assert set(resp.json()['capabilities'].values())=={expected=='ready'}
