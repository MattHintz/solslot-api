"""Read-only preparation joins independent mainnet release, enrollment and allocation records."""
from types import SimpleNamespace
import json

from eth_keys import keys
from eth_account.messages import encode_typed_data
import pytest

from solslot_api.genesis_store import GenesisConflict
from solslot_api.generation_preparation import MainnetGenerationPreparation
from solslot_api.mainnet_founder_enrollment import mainnet_invitation
from solslot_api.mainnet_founder_allocation_review import own_allocation_review
from tests.test_generation_preparation import manifest, bind_custody
from tests.test_mainnet_founder_enrollment import released, h


def inputs(tmp):
    s,d,_,_=released(tmp); gen=s.deployment_generation_id
    s.mainnet_founder_enrollment_only=True
    p,accounts=manifest()
    raw=p.model_dump(by_alias=True,mode="json")
    raw.update(network="mainnet",generationId=gen,sourceCommits=d["sourceShas"].copy())
    # Choosing a different receiver than the administrator login is intentional.
    raw["administrators"][0]["custodyOwnerPublicKey"]="0x"+keys.PrivateKey(bytes([71])*32).public_key.to_compressed_bytes().hex()
    bind_custody(raw)
    prepared=MainnetGenerationPreparation.model_validate(raw); rows={}
    s.mainnet_founder_allocation_path=str(tmp/"proposed.json")
    s.mainnet_founder_allocation_hash=prepared.manifest_hash
    (tmp/"proposed.json").write_text(prepared.model_dump_json(by_alias=True))
    def lookup(ceremony,slot):
        assert ceremony==gen
        return rows[slot]
    st=SimpleNamespace(network="mainnet",generation_id=gen,get=lambda k:dict(ceremony_id=gen,draft=d),get_invitation=lookup)
    for admin,a in zip(prepared.administrators,accounts):
        row=dict(ceremony_id=gen,slot=admin.slot,nonce=h(admin.slot+6),expires_at=200,
                 created_at=10,consumed_at=105,wallet_address=a.address.lower(),
                 compressed_pubkey="0x"+keys.PrivateKey(a.key).public_key.to_compressed_bytes().hex())
        sign=mainnet_invitation(s,st,row,a.address)
        row["enrollment_signature"]="0x"+a.sign_message(encode_typed_data(full_message=sign)).signature.hex()
        rows[admin.slot]=row
    session=SimpleNamespace(setup=False,slot=1,wallet=accounts[0].address,ceremony_id=gen,generation_id=gen)
    return s,st,session,raw,rows


def test_own_frozen_destination_read(tmp_path):
    s,st,session,raw,rows=inputs(tmp_path)
    for slot in (1,2,3):
        session.slot=slot;session.wallet=rows[slot]["wallet_address"]
        r=own_allocation_review(s,st,session)
        assert r["proposedReceivingVault"]==raw["administrators"][slot-1]["custody"]["launcherId"]
        assert (r["plannedAllocationSGT"],r["plannedReserveSGT"],r["totalPlannedSGT"])==(10000,970000,1000000)
        assert not r["canSubmit"] and not r["consentRecordedByThisRead"]
        for i in (1,2,3):
            if i!=slot: assert rows[i]["wallet_address"] not in str(r) and raw["administrators"][i-1]["custody"]["launcherId"] not in str(r)


def test_incomplete_returns_no_defaults(tmp_path):
    s,st,session,raw,rows=inputs(tmp_path)
    s.mainnet_founder_allocation_path=None;s.mainnet_founder_allocation_hash=None
    r=own_allocation_review(s,st,session)
    assert r["status"]=="awaiting_reviewed_destinations" and r["proposedReceivingVault"] is None and not r["canSubmit"]


@pytest.mark.parametrize("fault", ["wallet","unconsumed","receiptTime","receiptSignature","enrollmentKey","storeNetwork",
    "preparationNetwork","pin","sources","otherFounder","allocation","otherCeremony","setup","generation","releaseBytes","custody"])
def test_reject_wrong_binding(tmp_path,fault):
    s,st,session,raw,rows=inputs(tmp_path)
    if fault=="wallet":session.wallet=rows[2]["wallet_address"]
    if fault=="unconsumed":rows[2]["consumed_at"]=None
    if fault=="receiptTime":rows[3]["consumed_at"]=201
    if fault=="receiptSignature":rows[2]["enrollment_signature"]=rows[1]["enrollment_signature"]
    if fault=="enrollmentKey":rows[2]["compressed_pubkey"]=rows[1]["compressed_pubkey"]
    if fault=="storeNetwork":st.network="testnet11"
    if fault=="preparationNetwork":raw["network"]="testnet11"
    if fault=="pin":s.mainnet_founder_allocation_hash=h(42)
    if fault=="sources":raw["sourceCommits"]["protocol"]="34"*20
    if fault=="otherFounder":raw["administrators"][1]["wallet"]="0x"+"cd"*20
    if fault=="allocation":raw["administrators"][0]["initialSgt"]=20000
    if fault=="otherCeremony":session.ceremony_id=h(4)
    if fault=="setup":session.setup=True
    if fault=="generation":session.generation_id=h(4)
    if fault=="releaseBytes":s.launch_source_evidence_sha256="5a"*32
    if fault=="custody":raw["administrators"][0]["sgtOwnerPuzzleHash"]=h(43)
    if fault in {"sources","otherFounder"}:
        s.mainnet_founder_allocation_hash=MainnetGenerationPreparation.model_validate(raw).manifest_hash
    (tmp_path/"proposed.json").write_text(json.dumps(raw))
    with pytest.raises((ValueError,GenesisConflict)):
        own_allocation_review(s,st,session)
