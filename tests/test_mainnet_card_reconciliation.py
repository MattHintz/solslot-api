"""Existing service entrypoint, verified simulator genesis, real journals and synthetic Stripe records."""
import hmac
import importlib.util
import json
import os
import secrets
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest
from chia.types.mempool_inclusion_status import MempoolInclusionStatus
from chia_rs import AugSchemeMPL, Coin, G2Element
from chia_rs.sized_ints import uint64

from solslot_api import config, mainnet_card_reconciliation as service
from solslot_api import mainnet_reserve_identity as identity, vault_card_events as events
from solslot_api.generation_genesis_core import MainnetGenerationLaunchArtifact,assemble_genesis_launch,genesis_launch_funding_requests
from solslot_api.generation_storage import connect_generation_sqlite, GenerationStorageError
from solslot_api.mainnet_card_validator_reader import read_validator_records
from solslot_api.stripe_delivery_store import get_stripe_delivery_store
from solslot_api.vault_card_basket import funding_roles
from solslot_api.vault_card_provider import VaultCardProvider, metadata
from solslot_api.vault_card_store import VaultCardStore
from solslot_api.vault_stripe_protection import bound
from solslot_puzzles.payment_artifacts_v3 import STRIPE_PAYMENT_PROVIDER_ID
from .test_generation_genesis_core import core,standard_spend
from .test_generation_genesis_launch import launch_artifact
from .test_generation_preparation import manifest
from .test_mainnet_card_validator_reader import ACCOUNT,EVENT,INTENT,SESSION,WHEN,env,order
from .test_vault_card_mainnet_consensus import digest,hex_id


@pytest.mark.asyncio
@pytest.mark.parametrize("wrong", ["none","more","two","intent","missing"])
async def test_validator_retrieves_original_session_itself(env,wrong):
    e=await env.observe()
    one=env.docs["/v1/checkout/sessions/"+SESSION]
    listing={"object":"list","data":[one],"has_more":False}
    env.docs["/v1/checkout/sessions"]=listing
    if wrong=="more": listing["has_more"]=True
    if wrong=="two": listing["data"]=[one, one]
    if wrong=="missing": listing["data"]=[]
    if wrong=="intent": one["payment_intent"]="pi_other"
    env.calls.clear()
    call=read_validator_records(env.profile, replace(env.order,session_id=None,payment_intent_id=None,session_expires_at=None),
                                e,now=WHEN+12,transport=env.transport)
    if wrong=="none":
        records=await call
        assert records[0]["id"]==INTENT and records[3]["data"][0]["id"]==SESSION
        assert env.calls[:2]==["/v1/account","/v1/checkout/sessions"]
        assert env.calls.count("/v1/account")==1
    else:
        with pytest.raises(ValueError): await call


@pytest.mark.asyncio
@pytest.mark.parametrize("core",[("mainnet",(1,2,3))],indirect=True)
async def test_post_genesis_http_service_reconciles_paid_order_and_denies_every_other_route(core,env,tmp_path,monkeypatch):
    c=core
    c.provider.get_blockchain_state_primary=AsyncMock(return_value={"blockchain_state":{"sync":{"synced":True,"sync_mode":False}}})
    c.provider.start=AsyncMock(); c.provider.close=AsyncMock()
    raw=launch_artifact(c).model_dump(mode="json",by_alias=True)
    raw.update(network="mainnet",defaultVotingSeconds=259200,primaryPaymentProfile=identity.PROFILE,
        reserveSettlementAsset=identity.CHIA_CAT,dailyPublicKeys=[a.custody_owner_public_key for a in c.prep.administrators],
        deliveryProviderId=hex_id(STRIPE_PAYMENT_PROVIDER_ID))
    artifact=MainnetGenerationLaunchArtifact.model_validate(raw)
    args=dict(preparation=c.prep,evidence=c.evidence,trusted_preparation_hash=c.prep.manifest_hash,
              artifact=artifact,trusted_artifact_hash=artifact.artifact_hash)
    c.sim.pass_time(uint64(1000)); await c.sim.farm_block()
    issued=int(c.sim.timestamp)-1
    coins=dict(c.funding,pool=next(k for k in c.parents if hex_id(k.name())==c.prep.coordinates["pool"].funding_coin_id))
    requests=genesis_launch_funding_requests(**args,funding_coins=coins,consent_issued_at=issued)
    built=assemble_genesis_launch(**args,funding_spends={r.name:standard_spend(c.faucet,r.coin,r.conditions) for r in requests},
        consent_issued_at=issued,aggregated_signature=AugSchemeMPL.aggregate([G2Element.from_bytes(
            c.faucet.sign_delegated_spend(r.coin,r.conditions,purpose="genesis")) for r in requests]))
    prep=tmp_path/"prep"; prep.write_text(c.prep.model_dump_json(by_alias=True))
    anchor=tmp_path/"anchor";anchor.write_text(json.dumps(built.review()["readAnchor"]))
    webhook=tmp_path/"webhook"; webhook.write_text("whsec_"+secrets.token_hex(20));webhook.chmod(0o600)
    folder=tmp_path/"stripe-card-mainnet"
    for k in os.environ.copy():
        if k.startswith("SOLSLOT_"): monkeypatch.delenv(k)
    s=config.Settings(_env_file=None,network="mainnet",runtime_environment="test",stripe_mode="live",
        eip712_chain_id=8453,zkpassport_evm_chain_id=1,chia_primary_required=True,chia_primary_url="https://primary.invalid",
        chia_primary_ca_cert_path=str(tmp_path/"ca"),chia_primary_client_cert_path=str(tmp_path/"cert"),chia_primary_client_key_path=str(tmp_path/"key"),
        mainnet_card_reconciliation_only=True,mainnet_card_owner_receipts_enabled=True,vault_session_jwt_secret=secrets.token_hex(32),deployment_generation_id=c.prep.generation_id,
        admin_jwt_secret=secrets.token_hex(32),generation_preparation_path=str(prep),generation_preparation_hash=c.prep.manifest_hash,
        generation_chain_anchor_path=str(anchor),generation_chain_anchor_hash="0x"+sha256(anchor.read_bytes()).hexdigest(),
        stripe_restricted_key_file=str(env.key),stripe_account_id=ACCOUNT,vault_card_webhook_key_file=str(webhook),
        payment_purchase_db_path=str(folder/"orders.sqlite3"),stripe_delivery_db_path=str(folder/"delivery.sqlite3"),
        public_artifact_path=str(tmp_path/"legacy"),bootstrap_manifest_path=str(tmp_path/"old-bootstrap"),
        zkpassport_validator_urls=["https://validator1.invalid","https://validator2.invalid","https://validator3.invalid"],
        zkpassport_validator_pubkeys=list(artifact.delivery_validator_public_keys))
    # Construct the shipping app with this profile. The node/Stripe transports
    # are the only network dependencies replaced. No consensus proof is stubbed.
    monkeypatch.setattr(config,"get_settings",lambda:s)
    spec=importlib.util.spec_from_file_location("solslot_api._isolated_card_entrypoint",Path(service.__file__).with_name("app.py"))
    http=importlib.util.module_from_spec(spec);spec.loader.exec_module(http)
    http.app.dependency_overrides[events.get_settings]=lambda:s
    monkeypatch.setattr(http,"create_chia_provider",lambda _:c.provider)
    real_init=VaultCardProvider.__init__
    monkeypatch.setattr(VaultCardProvider,"__init__",lambda self,settings,*,transport=None:real_init(self,settings,transport=env.transport))
    with pytest.raises((ValueError,RuntimeError)):
        async with http.lifespan(http.app): pass
    assert not folder.exists() and not env.calls
    assert await c.client.push_tx(built.operation.bundle()) == (MempoolInclusionStatus.SUCCESS,None)
    await c.sim.farm_block()
    till=digest("reconciliation till")
    coins=[Coin(digest(f"deed {i}"),till,1) for i in range(2)]
    o=replace(env.order,generation_id=c.prep.generation_id,generation_anchor_hash=s.generation_chain_anchor_hash,
              reserved_coin_ids=tuple(hex_id(coin.name()) for coin in coins))
    for path in ("/v1/checkout/sessions/"+SESSION,"/v1/payment_intents/"+INTENT):
        env.docs[path]["metadata"]=metadata(o)
    notice=env.docs["/v1/events/"+EVENT]
    notice["data"]["object"]["metadata"]=metadata(o)
    body=json.dumps(notice,separators=(",",":")).encode()
    import types
    monkeypatch.setattr(service,"time",types.SimpleNamespace(time=lambda:WHEN+5))
    monkeypatch.setattr(events,"time",types.SimpleNamespace(time=lambda:WHEN+5))
    sig=hmac.digest(webhook.read_bytes(),str(WHEN+5).encode()+b"."+body,"sha256").hex()
    async with http.lifespan(http.app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=http.app),base_url="https://test.invalid") as api:
            assert (await api.post("/customer/purchases")).status_code==404
            assert (await api.get("/admin/launch/workspace")).status_code==404
            bad=await api.post("/stripe/vault-card/webhook")
            assert bad.status_code==401,bad.text
            with service.journals(s,http.app.state.generation_admission):
                store=VaultCardStore(s.payment_purchase_db_path)
                store.save(o);store.begin_dispatch(o,{"expires_at":str(o.session_expires_at)},now=WHEN-1)
                store.bind_session(o.purchase_id,SESSION)
                events.get_payment_purchase_store(s.payment_purchase_db_path).save(purchase_intent_id=o.purchase_id,
                    rail="stripe",offer_artifact_hash=o.batch_hash,offer_artifact={"batchHash":o.batch_hash},purchase_artifact=o.batch,created_at=WHEN)
                b=bound(o)
                fees={r:Coin(digest(f"role {r}"),till,20) for r in funding_roles(b)}
                http.app.state.mainnet_card_funding.cards.allocate(b,hex_id(till),5,fees,coins)
            url=f'/customer/purchases/{o.vault_launcher_id}/card/{o.collection_id}?purchase={o.purchase_id}'
            assert (await api.get(url)).status_code==401
            assert (await api.post(url)).status_code==404
            r=await api.post("/stripe/vault-card/webhook",content=body,headers={"Stripe-Signature":f"t={WHEN+5},v1={sig}"})
            assert r.status_code==200,r.text
            await service.poll_once(http.app,s)
            with service.journals(s,http.app.state.generation_admission):
                ledger=get_stripe_delivery_store(s.stripe_delivery_db_path)
                assert ledger.get(o.purchase_id).state=="PAYMENT_VERIFIED"
                f=http.app.state.mainnet_card_funding.cards.get(o.purchase_id)
                assert f["state"]=="PAID" and f["payment"]==INTENT
                with pytest.raises(GenerationStorageError):connect_generation_sqlite(str(tmp_path/"foreign.sqlite"))
            from solslot_api.credential_auth import VerifiedOwner, issue_vault_session
            from solslot_puzzles.generation_vault import vault_inner
            from solslot_puzzles.vault_driver import one_leaf_merkle_root
            from chia_rs.sized_bytes import bytes32
            from types import SimpleNamespace
            launcher=bytes32.from_hexstr(o.vault_launcher_id)
            key=bytes.fromhex(o.owner_key[2:])
            inner=vault_inner(network="mainnet",vault_launcher_id=launcher,owner_pubkey=key,auth_type=o.owner_auth_type,
                members_merkle_root=one_leaf_merkle_root(key),pool_launcher_id=digest('pool'),
                identity_attest_root=digest('credential'),zkpassport_bridge_policy_hash=digest('bridge'))
            # This order fixture has no on-chain vault. The real owner lineage reader
            # is covered against simulated chain spends in test_generation_customer_identity_native.
            tip=SimpleNamespace(network='mainnet',identity_verified=True,launcher=launcher,inner=inner,
                                generation=bytes32.from_hexstr(o.generation_id))
            monkeypatch.setattr(http.app.state.mainnet_receipt_custody,'current',AsyncMock(return_value=tip))
            user=VerifiedOwner(o.owner_key,'chia_bls',SimpleNamespace(launcher_id=launcher))
            def session(owner,scope='vault'):
                return {'Authorization':'Bearer '+issue_vault_session(s,owner,scope=scope)[0]}
            ok=await api.get(url,headers=session(user))
            assert ok.status_code==200,ok.text
            doc=ok.json()
            assert doc['state']=='PROCESSING' and doc['paymentReceived'] is True
            assert doc['deedLauncherIds']==list(o.deed_launcher_ids) and 'delivery' not in doc
            assert ok.headers['x-solslot-generation-id']==s.deployment_generation_id
            assert ok.headers['x-solslot-vault-destination']==o.destination_puzzle_hash
            assert 'no-store' in ok.headers['cache-control'] and {'cookie','authorization'}<=set(k.strip().lower() for k in ok.headers['vary'].split(','))
            assert (await api.get(url,headers=session(replace(user,owner_key=hex_id(digest('other')))))).status_code==403
            assert (await api.get(url,headers=session(user,'relay_recovery'))).status_code==403
            assert (await api.get(url.replace(o.collection_id,hex_id(digest('other'))),headers=session(user))).status_code==404
            assert (await api.get(url+'&purchase='+o.purchase_id,headers=session(user))).status_code==400
            with pytest.raises(GenerationStorageError):connect_generation_sqlite(s.payment_purchase_db_path)
            http.app.state.generation_admission.snapshot=None
            assert (await api.post("/stripe/vault-card/webhook",content=body)).status_code==503

    from .mainnet_card_intake_rehearsal import buyer_intake_after_genesis
    await buyer_intake_after_genesis(s,c.provider,o,tip,user,monkeypatch,tmp_path)


def test_hosted_return_is_scoped_to_network_and_original_receipt(env):
    from urllib.parse import parse_qs,urlsplit
    from solslot_api.vault_card_provider import session_params
    o=env.order
    for saved,path in [(o,'/checkout/mainnet/receipt'),(replace(o,network='testnet11',mode='test'),'/checkout/card-return')]:
        params=session_params(saved,'https://solslot.com',WHEN)
        assert params['success_url']==params['cancel_url']
        u=urlsplit(params['success_url'])
        assert (u.scheme,u.netloc,u.path)==('https','solslot.com',path)
        assert parse_qs(u.query)=={'vault':[o.vault_launcher_id],'collection':[o.collection_id],'purchase':[o.purchase_id]}
    with pytest.raises(ValueError):
        session_params(replace(o,mode='test'),'https://solslot.com',WHEN)
