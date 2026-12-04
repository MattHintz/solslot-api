"""Real mainnet-domain SpendSim coins, actual HTTP routes and persisted founder signatures."""
import time
import sqlite3

import pytest
import httpx
from fastapi import FastAPI
from eth_account.messages import encode_typed_data

from solslot_api.config import get_settings
from solslot_api.genesis import get_genesis_store
from solslot_api.generation_preparation import MainnetGenerationPreparation
from solslot_api.generation_preparation_store import GenerationPreparationStore, MainnetFounderPreparationStore
from solslot_api.generation_storage import GenerationStorageError
from solslot_api.launch_control import require_launch_session
from solslot_api.mainnet_founder_consent import router, consent_journal, observe_selected_custody, observe_configured_founder_custody
from tests.test_generation_preparation import manifest, bind_custody, reservation
from tests.test_generation_genesis_core import core
from tests.test_mainnet_founder_allocation_review import inputs


@pytest.mark.asyncio
@pytest.mark.parametrize("core", ["mainnet"], indirect=True)
async def test_complete_receipts_use_three_independent_wallets_and_confirmed_custody(core, tmp_path):
    s, st, session, _, rows = inputs(tmp_path)
    st.path = str(tmp_path / "enrollment.sqlite3")
    raw = core.prep.model_dump(by_alias=True, mode="json")
    raw["generationId"] = s.deployment_generation_id
    bind_custody(raw)
    def pin():
        p = MainnetGenerationPreparation.model_validate(raw)
        (tmp_path / "proposed.json").write_text(p.model_dump_json(by_alias=True))
        s.mainnet_founder_allocation_hash = p.manifest_hash
        return p
    p = pin()
    _, accounts = manifest()
    def sign(slot, typed):
        return "0x" + accounts[slot-1].sign_message(encode_typed_data(full_message=typed)).signature.hex()
    async def state():
        return {"blockchain_state":{"sync":{"synced": True, "sync_mode": False}}}
    core.provider.get_blockchain_state_primary = state
    app=FastAPI();app.include_router(router)
    app.dependency_overrides[get_settings] = lambda:s
    app.dependency_overrides[get_genesis_store] = lambda:st
    app.dependency_overrides[require_launch_session] = lambda:session
    base="/admin/launch/recipient-review/"
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://example.test") as c:
        journal = consent_journal(s,st,session)
        assert (await c.post(base+"prepare")).status_code == 409
        assert journal.signatures()=={}
        for slot in (1,2,3):
            session.slot=slot; session.wallet=rows[slot]["wallet_address"]
            await observe_configured_founder_custody(s,st,slot=slot,primary=core.provider)
            prep=(await c.post(base+"prepare")).json()
            assert prep["typedData"]==p.acknowledgement(slot)
            assert [(v["slot"],v["receivingVault"],v["amountSGT"]) for v in prep["allocation"]["recipients"]]==[
                (a.slot,a.custody.launcher_id,10_000) for a in p.administrators]
            assert prep["allocation"]["reserve"]=={"recipientPuzzle":p.reserve_owner_puzzle_hash,"amountSGT":970_000}
            assert prep["allocation"]["totalSGT"]==1_000_000
            assert prep["confirmedHeight"]==core.evidence.recipients[slot-1].confirmed_height
            assert prep["typedData"]["message"]["preparationManifest"]==p.manifest_hash
            msg=prep["typedData"]
            body={"signature":sign(slot,msg),"preparationManifest":p.manifest_hash}
            for fields in ({"signature":sign(slot%3+1,msg)},{"preparationManifest":"0x"+"ad"*32},
                           {"signature":sign(slot,{**msg,"message":{**msg["message"],"amount":9999}})},
                           {"signature":"0x"+"00"*65}):
                assert (await c.post(base+"acknowledge",json={**body,**fields})).status_code==409
            assert (await c.post(base+"acknowledge",json={**body,"slot":2})).status_code==422
            assert len(journal.signatures())==slot-1
            result=await c.post(base+"acknowledge",json=body)
            assert result.status_code==200, result.text
            saved=result.json()
            assert saved["acknowledgedCount"]==slot and saved["allThreeAcknowledged"] is (slot==3)
            assert saved["genesisAuthorized"] is False and saved["amountSGT"]==10_000
            assert (await c.post(base+"acknowledge",json=body)).json()==saved
            assert (await c.post(base+"prepare")).json()["typedData"] is None
        original=journal.signatures()
        p.verify_acknowledgements(original)
        # Select a genuinely different complete plan. Old receipts are preserved and never counted for it.
        raw["administrators"][1]["custody"]=reservation(99);bind_custody(raw); replacement=pin()
        fresh=consent_journal(s,st,session)
        assert fresh.signatures()=={} and journal.signatures()==original
        assert (await c.post(base+"acknowledge",json=body)).status_code==409
        assert (await c.post(base+"acknowledge",json={**body,"preparationManifest":replacement.manifest_hash})).status_code==409
        assert (await c.post(base+"prepare")).status_code==409
        assert (await c.post(base+"check", json={"confirmedHeight": 300})).status_code==404
        assert (await c.post(base+"submit", json={})).status_code==404
        s.mainnet_founder_allocation_hash="0x"+"ab"*32
        from solslot_api.genesis_store import GenesisConflict
        with pytest.raises(GenesisConflict):
            await observe_configured_founder_custody(s,st,slot=3,primary=core.provider)
        # Returning to the original correct plan can recover the same three exact receipts.
        s.mainnet_founder_allocation_hash=p.manifest_hash
        (tmp_path / "proposed.json").write_text(p.model_dump_json(by_alias=True))
        assert (await c.post(base+"prepare")).json()["allThreeAcknowledged"]
        with sqlite3.connect(journal.path) as con:
            con.execute("UPDATE generation_recipient_evidence SET acknowledgement=? WHERE manifest=? AND slot=1",
                        ("0x"+"00"*65,p.manifest_hash))
        assert (await c.post(base+"prepare")).status_code==503


@pytest.mark.asyncio
@pytest.mark.parametrize("core", ["mainnet"], indirect=True)
async def test_node_must_be_synced_and_prove_mainnet_challenge(core,tmp_path):
    journal=MainnetFounderPreparationStore(str(tmp_path/"founders.sqlite3"),core.prep)
    async def wrong_sync():
        return {"blockchain_state":{"sync":{"synced":False,"sync_mode":True}}}
    core.provider.get_blockchain_state_primary=wrong_sync
    async def check():
        await observe_selected_custody(journal,trusted_preparation_hash=core.prep.manifest_hash,slot=1,primary=core.provider)
    with pytest.raises(RuntimeError):await check()
    assert journal.review(int(time.time()))["recipients"][0]["errorCode"]=="NODE_UNAVAILABLE"
    async def ok():
        return {"blockchain_state":{"sync":{"synced":True,"sync_mode":False}}}
    async def false_network():
        return {"network_name":"mainnet","network_prefix":"xch","genesis_challenge":"ab"*32}
    core.provider.get_blockchain_state_primary=ok
    core.provider.get_network_info_primary=false_network
    with pytest.raises(ValueError):await check()
    assert journal.review(int(time.time()))["recipients"][0]["errorCode"]=="RECIPIENT_NOT_CONFIRMED"
    assert not journal.signatures()


def test_neither_existing_journal_nor_default_store_can_change_its_network(tmp_path):
    s,st,session,raw,_=inputs(tmp_path)
    st.path=str(tmp_path/"enroll.sqlite3")
    p=MainnetGenerationPreparation.model_validate(raw)
    test_p,_=manifest()
    obj=test_p.model_dump(by_alias=True,mode="json",exclude_none=True)
    obj["generationId"]=p.generation_id;bind_custody(obj)
    from solslot_api.generation_preparation import GenerationPreparation
    staging=GenerationPreparation.model_validate(obj)
    path=str(tmp_path/"recipient.sqlite")
    GenerationPreparationStore(path,staging)
    with pytest.raises(GenerationStorageError):MainnetFounderPreparationStore(path,p)
    with pytest.raises(ValueError):GenerationPreparationStore(str(tmp_path/"other"),p)
    with pytest.raises(ValueError):MainnetFounderPreparationStore(str(tmp_path/"other"),staging)
