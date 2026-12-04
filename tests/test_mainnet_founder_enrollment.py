import asyncio, json, hashlib, time
from types import SimpleNamespace
from unittest.mock import patch
import pytest
from eth_account import Account
from eth_account.messages import encode_typed_data
from fastapi import HTTPException
from solslot_api.genesis import accept_invitation,_invitation_typed_data,InvitationAcceptRequest
from solslot_api.genesis_store import GenesisNotFound
from solslot_api.generation_preparation import SOURCE_KEYS
from solslot_api.launch_control import _source_manifest_hash

TOKEN = "synthetic-only-operator-test-token"

def h(n): return "0x"+("%02x"%n)*32
def released(tmp):
    ref="rehearsal-unsigned"; shas={k:"12"*20 for k in SOURCE_KEYS}
    m=dict(kind="solslot-release-source-manifest",sourceShas=shas,network="mainnet",testOnly=False,releaseId=ref,generationId=h(2),evmChainId=8453)
    m["manifestHash"]=_source_manifest_hash(m)
    e=dict(network="mainnet",testOnly=False,releaseId=ref,releaseTag=ref,completeReleaseManifest=True,
           releaseRefsVerified=True,sourceManifest=m,manifestHash=m["manifestHash"])
    file=tmp/"fixture.json";raw=json.dumps(e).encode();file.write_bytes(raw);pin=hashlib.sha256(raw).hexdigest()
    s=SimpleNamespace(network="mainnet",launch_source_evidence_sha256=pin,launch_source_evidence_path=file,
                      deployment_generation_id=h(2),launch_release_tag=ref,eip712_chain_id=8453)
    d=dict(network="mainnet",generationId=h(2),releaseTag=ref,sourceShas=shas,releaseEvidenceHash="0x"+pin,evmChainId=8453)
    inv=dict(ceremony_id=h(1),slot=1,nonce=h(3),expires_at=int(time.time())+300,consumed_at=None)
    def consume(**kw):
        assert kw["signature"] and kw["wallet_address"]
        assert inv["consumed_at"] is None
        inv["consumed_at"]=int(time.time())
        return {"state":"roster_open"}
    def lookup(token_hash):
        if hashlib.sha256(TOKEN.encode("utf-8")).hexdigest()!=token_hash:
            raise GenesisNotFound("Invitation not found")
        return inv
    st=SimpleNamespace(network="mainnet",generation_id=h(2),invitation_for_token=lookup,
        get=lambda _:dict(ceremony_id=h(1),draft=d),consume_invitation=consume)
    return s,d,inv,st
def test_existing_prepare_and_accept_routes(tmp_path):
    s,d,i,st=released(tmp_path); key=Account.create()
    with patch("solslot_api.genesis.get_settings",return_value=s):
        with pytest.raises(HTTPException) as missing:
            _invitation_typed_data(st, "different-invitation", key.address)
        assert missing.value.status_code == 404
        _,data=_invitation_typed_data(st,TOKEN,key.address)
        assert data["message"]["network"]=="mainnet"
        req=lambda sig: InvitationAcceptRequest(token=TOKEN,wallet=key.address,signature=sig)
        wrong=Account.create().sign_message(encode_typed_data(full_message=data)).signature.hex()
        with pytest.raises(HTTPException):asyncio.run(accept_invitation(req("0x"+wrong),st))
        assert i["consumed_at"] is None
        sig=key.sign_message(encode_typed_data(full_message=data)).signature.hex()
        assert asyncio.run(accept_invitation(req("0x"+sig),st))["enrolled"]
        with pytest.raises(HTTPException): asyncio.run(accept_invitation(req("0x"+sig),st))
@pytest.mark.parametrize("fault",["unpinned","expired","release","chain","testnet","generation","sources","missing","bad-file","test-evidence"])
def test_reject_wrong_release_or_invitation(tmp_path,fault):
    s,d,i,st=released(tmp_path)
    if fault=="unpinned":s.launch_source_evidence_sha256=""
    if fault=="expired":i["expires_at"]=1
    if fault=="release":d["releaseEvidenceHash"]=h(55)
    if fault=="chain":d["evmChainId"]=1
    if fault=="testnet":d["network"]="testnet11"
    if fault=="generation":d["generationId"]=h(77)
    if fault=="sources":d["sourceShas"]={}
    if fault=="test-evidence":
        evidence=json.loads(s.launch_source_evidence_path.read_bytes())
        evidence["testOnly"]=True
        raw=json.dumps(evidence).encode()
        s.launch_source_evidence_path.write_bytes(raw)
        s.launch_source_evidence_sha256=hashlib.sha256(raw).hexdigest()
        d["releaseEvidenceHash"]="0x"+s.launch_source_evidence_sha256
    if fault=="missing":s.launch_source_evidence_path.unlink()
    if fault=="bad-file":s.launch_source_evidence_path.write_bytes(b"{}")
    with patch("solslot_api.genesis.get_settings",return_value=s),pytest.raises(HTTPException):
        _invitation_typed_data(st,TOKEN,Account.create().address)

def test_production_journal_enrolls_each_wallet_once_and_reopens(tmp_path):
    from solslot_api.genesis_store import GenesisStore, GenesisConflict
    from solslot_api.generation_storage import GenerationStorageError
    settings, draft, invitation, _ = released(tmp_path)
    db = tmp_path/"founders.sqlite"
    ceremony = invitation["ceremony_id"]
    def reopen():
        return GenesisStore(db, generation_id=h(2), network="mainnet", mainnet_enrollment=True)
    store = reopen()
    state = store.claim_or_create_draft(token_hash="owner-link-for-test", ceremony_id=ceremony, draft=draft)
    assert state["network"] == "mainnet"
    with pytest.raises(GenesisConflict):
        store.claim_or_create_draft(token_hash="owner-link-for-test", ceremony_id=ceremony, draft=draft)
    chosen = []
    with patch("solslot_api.genesis.get_settings", return_value=settings):
        for slot in (1,2,3):
            key = Account.create()
            chosen.append(key.address.lower())
            token = TOKEN+str(slot)
            store.issue_invitation(ceremony, slot=slot, token_hash=hashlib.sha256(token.encode()).hexdigest(),
                                   nonce=h(10+slot),expires_at=int(time.time())+300)
            _, data = _invitation_typed_data(store,token,key.address)
            sig = key.sign_message(encode_typed_data(full_message=data)).signature.hex()
            req = InvitationAcceptRequest(token=token,wallet=key.address,signature="0x"+sig)
            assert asyncio.run(accept_invitation(req,store))["enrolled"]
            store = reopen()
            with pytest.raises(HTTPException):
                asyncio.run(accept_invitation(req,store))
    assert [store.get_invitation(ceremony,slot)["wallet_address"].lower() for slot in (1,2,3)] == chosen
    with pytest.raises(GenerationStorageError):
        GenesisStore(db,generation_id=h(2),network="testnet11")
    with pytest.raises(GenerationStorageError):
        GenesisStore(db,generation_id=h(4),network="mainnet",mainnet_enrollment=True)
    with pytest.raises(GenesisConflict):
        GenesisStore(db,generation_id=h(2),network="mainnet")
    with pytest.raises(GenesisConflict):
        store.create_draft(h(22), {**draft, "network":"testnet11"})

def test_mainnet_enrollment_will_not_adopt_existing_testnet_file(tmp_path):
    from solslot_api.genesis_store import GenesisStore
    from solslot_api.generation_storage import GenerationStorageError, connect_generation_sqlite
    for name, old_generation in (("legacy.sqlite",None),("staging.sqlite",h(2))):
        db = tmp_path/name
        old = GenesisStore(db,generation_id=old_generation,network="testnet11")
        old.create_draft(h(1),{"network":"testnet11"})
        before = hashlib.sha256(db.read_bytes()).digest()
        with pytest.raises(GenerationStorageError):
            GenesisStore(db,generation_id=h(2),network="mainnet",mainnet_enrollment=True)
        assert hashlib.sha256(db.read_bytes()).digest() == before
        assert old.get(h(1))["network"] == "testnet11"
    # Other services retain their original network policy.
    with pytest.raises(GenerationStorageError):
        connect_generation_sqlite(":memory:",generation_id=h(2),generation_network="mainnet")


@pytest.mark.parametrize("native_slots", [(), (1, 3), (1, 2, 3)])
def test_owner_claim_to_three_verified_invitations(tmp_path, monkeypatch, native_slots):
    """Each founder claims their own slot. No genesis spend, unlock or issued asset."""
    import os
    # Use an isolated process profile, without the suite-wide Testnet write flags.
    for name in list(os.environ):
        if name.startswith("SOLSLOT_"):
            monkeypatch.delenv(name)
    from fastapi import Response
    from solslot_api.genesis_store import GenesisStore
    from solslot_api.launch_control import (
        OwnerClaimRequest, claim_owner_link, prepare_launch_invitation, InvitationPrepareRequest,
        InviteProfileRequest, issue_launch_invitation,
        resume_challenge, resume_login, ResumeChallengeRequest, ResumeLoginRequest,
        _decode_session, LAUNCH_COOKIE_NAME,
    )
    from solslot_api.config import Settings
    mock, _, _, _ = released(tmp_path)
    st = GenesisStore(str(tmp_path/"production.sqlite"),generation_id=h(2),network="mainnet",mainnet_enrollment=True)
    from secrets import token_urlsafe
    secret=token_urlsafe(40)
    mock.launch_source_evidence_path=str(mock.launch_source_evidence_path)
    production=Settings(_env_file=None,**vars(mock),runtime_environment="test", launch_control_enabled=True,
        mainnet_founder_enrollment_only=True, launch_cookie_path="/genesis-admin/mainnet/api/admin",
        genesis_db_path=str(tmp_path/"genesis.sqlite3"),challenge_store_path=str(tmp_path/"challenges.sqlite3"),
        launch_owner_claim_token=secret,launch_session_secret=token_urlsafe(40),
        public_artifact_path=str(tmp_path/"artifact"),bootstrap_manifest_path=str(tmp_path/"lock"))
    call=asyncio.run
    claimed=call(claim_owner_link(OwnerClaimRequest(token=secret),Response(),production,st))
    assert claimed["ceremonyId"]==h(2)
    with pytest.raises(HTTPException) as repeated:
        call(claim_owner_link(OwnerClaimRequest(token=secret),Response(),production,st))
    assert repeated.value.status_code==409
    owner=None
    with patch("solslot_api.genesis.get_settings",return_value=production):
        for slot in (1,2,3):
            key=Account.create()
            from chia_rs import AugSchemeMPL
            from chia.types.blockchain_format.program import Program
            native = slot in native_slots
            bls = AugSchemeMPL.key_gen(bytes([slot])*32)
            address = "chia_bls:0x"+bytes(bls.get_g1()).hex() if native else key.address
            def sign_review(review):
                if not native:
                    return "0x"+key.sign_message(encode_typed_data(full_message=review["typedData"])).signature.hex()
                assert review["wallet"] == address and review["signerType"] == "chia_bls" and review["typedData"] is None
                assert bytes.fromhex(review["messageHex"][2:]).decode() == review["message"]
                digest = Program.to(("Chia Signed Message", review["message"].encode())).get_tree_hash()
                return "0x"+bytes(AugSchemeMPL.sign(bls,digest)).hex()
            token=(claimed['ownerEnrollmentToken'] if slot==1 else call(issue_launch_invitation(slot,
                InviteProfileRequest(displayName=f"Test founder {slot}"),production,st,owner))["invitationFragment"].split("=",1)[1])
            review=call(prepare_launch_invitation(InvitationPrepareRequest(token=token,wallet=address),st))
            assert review["slot"]==slot and review["ceremonyBinding"]==dict(ceremonyId=h(2),evmChainId=8453,generationId=h(2))
            assert call(accept_invitation(InvitationAcceptRequest(token=token,wallet=address,signature=sign_review(review)),st))["enrolled"]
            challenge=call(resume_challenge(ResumeChallengeRequest(wallet=address),production,st))
            result=Response()
            signed=ResumeLoginRequest(wallet=address,nonce=challenge["nonce"],signature=sign_review(challenge))
            assert call(resume_login(signed,result,production,st))["slot"]==slot
            from http.cookies import SimpleCookie
            cookie=SimpleCookie();cookie.load(result.headers["set-cookie"])
            session=_decode_session(cookie[LAUNCH_COOKIE_NAME].value,production)
            if slot==1:
                owner=session
            else:
                with pytest.raises(HTTPException) as denied:
                    call(issue_launch_invitation(3,InviteProfileRequest(displayName="Another founder"),production,st,session))
                assert denied.value.status_code==403
            with pytest.raises(HTTPException):call(resume_login(signed,Response(),production,st))
    assert st.active()["state"]=="roster_open" and not st.active().get("spend_bundle_id")


@pytest.mark.parametrize("field",["evmChainId","generationId","manifestHash"])
def test_owner_claim_checks_release_before_using_link(tmp_path,field):
    from fastapi import Response
    from solslot_api.genesis_store import GenesisStore
    from solslot_api.launch_control import OwnerClaimRequest,claim_owner_link
    s,*_=released(tmp_path)
    s.launch_control_enabled=True;s.launch_owner_claim_token="x"*32
    evidence=json.loads(s.launch_source_evidence_path.read_bytes()); m=evidence['sourceManifest']
    m[field]={"generationId":h(3),"evmChainId":11155111,"manifestHash":h(50)}[field]
    if field!="manifestHash":
        m['manifestHash']=_source_manifest_hash(m);evidence['manifestHash']=m['manifestHash']
    data=json.dumps(evidence).encode();s.launch_source_evidence_path.write_bytes(data)
    s.launch_source_evidence_sha256=hashlib.sha256(data).hexdigest()
    store=GenesisStore(str(tmp_path/"production.sqlite"),generation_id=h(2),network="mainnet",mainnet_enrollment=True)
    with pytest.raises(HTTPException) as err:
        asyncio.run(claim_owner_link(OwnerClaimRequest(token=s.launch_owner_claim_token),Response(),s,store))
    assert err.value.status_code==409 and store.active() is None
