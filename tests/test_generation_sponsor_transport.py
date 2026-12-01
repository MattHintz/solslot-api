import json
from dataclasses import replace
from time import time
from types import SimpleNamespace as NS

import pytest
from chia.types.blockchain_format.program import Program
from chia_rs import Coin
from chia_rs.sized_bytes import bytes32
from solslot_api.faucet import Faucet
from solslot_api.generation_deed_swap_scope import CompanySwapGrant
from solslot_api.generation_sponsor_transport import ApprovedFeeSpend,CompanyFeeClient,FeeRequests,SponsorSigningJournal,sign_reviewed_testnet_fee
from solslot_api.protocol_submission import ProtocolFeePolicy
from solslot_api.sols_swap_funding import hx
from solslot_api.sols_swap_store import SolsSwapStore


@pytest.mark.asyncio
@pytest.mark.parametrize("kind",["TRANSFER","SWAP"])
async def test_private_sign_by_id_exact_output_and_durable_caps(kind,tmp_path):
    company=Faucet.from_seed_hex("12"*32,"testnet11")
    amount=50000000
    owner="0x"+"16"*20
    ends=int(time())+180
    coins={stage:Coin(bytes32(bytes([i+1])*32),company.address_puzzle_hash,amount) for i,stage in enumerate(("TRANSFER","SWAP"))}
    grants={stage:CompanySwapGrant(owner,hx(coin.name()),company.address_hex,10000,900900 if stage=="SWAP" else 0,amount)
            for stage,coin in coins.items()}
    chosen=coins[kind]
    fee=802
    backing=99 if kind=="SWAP" else 0
    inputs=tuple(bytes32(bytes([100+n])*32) for n in range(8 if kind=="SWAP" else 3))
    def create(change):
        return Program.to([[52,fee],[51,company.address_puzzle_hash,change],[85,ends-10],*[[64,n] for n in inputs]])
    conditions=create(amount-fee-backing)
    operation=hx(bytes32(bytes([80])*32))
    packet=ApprovedFeeSpend(kind,operation,chosen,conditions,ends-10,fee,backing,inputs)
    journal=SponsorSigningJournal(SolsSwapStore(str(tmp_path/"signing.sqlite")))
    calls=0
    async def read(k,o):
        assert k==kind and o==operation
        return packet
    def sign(coin,cond):
        nonlocal calls
        calls+=1
        return company.sign_delegated_spend(coin,cond)
    async def request(k,o):
        return await sign_reviewed_testnet_fee(k,o,grants=grants,ends=ends,reconstruct=read,record=journal,sign=sign)
    provider=NS(config=NS(network="testnet11",primary_required=True))
    client=CompanyFeeClient(provider=provider,public_key=company.key.wallet_pk,policy=ProtocolFeePolicy(enabled=True),
                            request_signature=request,grants=grants,ends=ends,requests=FeeRequests(journal.store))
    assert not hasattr(client.faucet,"sign_delegated_spend") and not hasattr(client.faucet.key,"wallet_sk")
    sig=await client.sign_saved_fee(kind,operation,chosen,conditions)
    journal=SponsorSigningJournal(SolsSwapStore(str(tmp_path/"signing.sqlite")))
    assert sig==await client.sign_saved_fee(kind,operation,chosen,conditions) and calls==1
    with pytest.raises(ValueError):
        await client.sign_saved_fee(kind,operation,chosen,create(amount-fee-backing-1))
    other=replace(packet,operation=hx(bytes32.zeros))
    with pytest.raises(ValueError):
        journal.reserve(kind,other.operation,other.verify(grants[kind],time()),other)
    for changed in (replace(packet,conditions=create(amount-fee-backing-1)),replace(packet,fee=10001),
                    replace(packet,expires=int(time())-1),replace(packet,protocol_inputs=inputs[:-1])):
        with pytest.raises(ValueError):
            changed.verify(grants[kind],time())


def test_sponsored_scope_and_host_routes_are_exact(monkeypatch):
    from starlette.responses import JSONResponse
    from fastapi.testclient import TestClient
    from solslot_api.generation_deed_swap_scope import NativeDeedSwapGate,NativeDeedSwapScope
    from solslot_api.generation_verified_deed_transfer import VerifiedTransferScope
    from solslot_api.generation_verified_transfer_routes import VerifiedTransferGate
    hashes=["0x"+(f"{n:02x}"*32) for n in range(1,10)]
    generation,source,recipient,deed,held,puzzle,fee,swap_fee,operation=hashes
    value=dict(owner="0x"+"ad"*20,coin=fee,puzzle=puzzle,maximum_fee=100000000,maximum_backing=0,coin_amount=200000000)
    for field,bad in [("maximum_fee",100000001),("maximum_backing",900901)]:
        with pytest.raises(ValueError):
            CompanySwapGrant(**(value|{field:bad}))
    grant=CompanySwapGrant(**value)
    swap=CompanySwapGrant(**(value|dict(coin=swap_fee,maximum_backing=900900)))
    now=int(time())
    transfer_scope=VerifiedTransferScope(generation,source,recipient,deed,held,grant,now-3,now+60)
    swap_scope=NativeDeedSwapScope(generation,recipient,deed,held,now-3,now+60,True,swap)
    async def covered(scope,receive,send): await JSONResponse({"scope":"active"})(scope,receive,send)
    async def other(scope,receive,send): await JSONResponse({"scope":"retained"})(scope,receive,send)
    base=NativeDeedSwapGate(covered,other,swap_scope)
    route=f"/customer/vaults/{source}/verified-deed-transfers/{deed}"
    app=TestClient(VerifiedTransferGate(covered,base,transfer_scope))
    for method,suffix in [("POST","review"),("GET","review"),("GET",operation),("POST",operation+"/sender-return"),
                          ("POST",operation+"/recipient-return"),("POST",operation+"/submit")]:
        assert app.request(method,route+"/"+suffix).json()=={"scope":"active"}
    for method,path in [("POST",route.replace(source,recipient)+"/review"),("GET",route+"/"+operation+"/submit"),
                        ("POST",route+"/"+operation+"/submit?send=1"),("POST",route+"/review/sender-return")]:
        assert app.request(method,path).status_code==404
    prefix=f"/customer/vaults/{recipient}/deed-swaps/{deed}/operations/{operation}/"
    for suffix in ["sponsor-review","sponsor-return","submit"]:
        assert app.post(prefix+suffix).json()=={"scope":"active"}
    assert app.post(prefix+"wallet-return").status_code==404 and app.get("/health").json()=={"scope":"retained"}
    closed=TestClient(VerifiedTransferGate(covered,base,replace(transfer_scope,begins=now-90,ends=now-1)))
    assert closed.post(route+"/review").status_code==404 and closed.get(route+"/"+operation).status_code==200
