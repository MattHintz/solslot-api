"""Mainnet-domain founder vaults, confirmed governance authority, login and native coin spending."""
import json
import os
from hashlib import sha256

import httpx
import pytest
from fastapi import FastAPI
from chia.types.blockchain_format.program import Program
from chia.types.mempool_inclusion_status import MempoolInclusionStatus
from chia_rs import AugSchemeMPL, CoinSpend, G2Element, SpendBundle
from chia_rs.sized_ints import uint64
from eth_account.messages import encode_typed_data
from eth_keys import keys
from solslot_api import admin_auth, mainnet_reserve_identity as identity, mainnet_confirmed_admin as desk
from solslot_api.config import Settings, get_settings
from solslot_api.generation_admission import GenerationAdmissionMiddleware
from solslot_api.generation_chain_evidence import resolve_generation_chain
from solslot_api.generation_consent_routes import router as consents
from solslot_api.generation_consents import restore_consent
from solslot_api.generation_genesis_core import MainnetGenerationLaunchArtifact,assemble_genesis_launch,genesis_launch_funding_requests
from solslot_puzzles.generation_admin_transactions import scoped_pause
from tests.test_generation_consents import request
from tests.test_generation_preparation import manifest
from tests.test_generation_genesis_core import core, standard_spend
from tests.test_generation_genesis_launch import launch_artifact


def bls_message(key,text):
    return '0x'+bytes(AugSchemeMPL.sign(key,Program.to(('Chia Signed Message',text.encode())).get_tree_hash())).hex()


@pytest.mark.asyncio
@pytest.mark.parametrize('core',[('mainnet',(1,2,3)),('mainnet',(1,3))],indirect=True)
async def test_native_mainnet_admin_profile_sessions_and_signed_operations(core,tmp_path,monkeypatch):
    c=core
    async def synced():return {'blockchain_state':{'sync':{'synced':True,'sync_mode':False}}}
    c.provider.get_blockchain_state_primary=synced
    raw=launch_artifact(c).model_dump(mode='json',by_alias=True)
    raw.update(network='mainnet',defaultVotingSeconds=259200,primaryPaymentProfile=identity.PROFILE,
        reserveSettlementAsset=identity.CHIA_CAT,dailyPublicKeys=[a.custody_owner_public_key for a in c.prep.administrators])
    art=MainnetGenerationLaunchArtifact.model_validate(raw)
    params=dict(preparation=c.prep,evidence=c.evidence,trusted_preparation_hash=c.prep.manifest_hash,
                artifact=art,trusted_artifact_hash=art.artifact_hash)
    coins=dict(c.funding,pool=next(k for k in c.parents if '0x'+k.name().hex()==c.prep.coordinates['pool'].funding_coin_id))
    c.sim.pass_time(uint64(1000));await c.sim.farm_block()
    issued=int(c.sim.timestamp)-1
    requests=genesis_launch_funding_requests(**params,funding_coins=coins,consent_issued_at=issued)
    built=assemble_genesis_launch(**params,funding_spends={r.name:standard_spend(c.faucet,r.coin,r.conditions) for r in requests},
        consent_issued_at=issued,aggregated_signature=AugSchemeMPL.aggregate([G2Element.from_bytes(
            c.faucet.sign_delegated_spend(r.coin,r.conditions,purpose='genesis')) for r in requests]))
    assert await c.client.push_tx(built.operation.bundle())==(MempoolInclusionStatus.SUCCESS,None)
    await c.sim.farm_block()
    public=built.review()
    prep=tmp_path/'preparation.json';prep.write_text(c.prep.model_dump_json(by_alias=True))
    anchor=tmp_path/'anchor.json';anchor.write_text(json.dumps(public['readAnchor']))
    for k in os.environ.copy():
        if k.startswith('SOLSLOT_'):monkeypatch.delenv(k)
    s=Settings(_env_file=None,network='mainnet',runtime_environment='test',eip712_chain_id=8453,zkpassport_evm_chain_id=1,
        mainnet_confirmed_admin_only=True,chia_primary_required=True,chia_primary_url='https://primary.invalid',
        deployment_generation_id=c.prep.generation_id,admin_jwt_secret='independent-simulator-only-secret-value',
        generation_preparation_path=str(prep),generation_preparation_hash=c.prep.manifest_hash,
        generation_chain_anchor_path=str(anchor),generation_chain_anchor_hash='0x'+sha256(anchor.read_bytes()).hexdigest(),
        generation_consents_db_path=str(tmp_path/'consents.sqlite'),challenge_store_path=str(tmp_path/'challenges.sqlite'),
        public_artifact_path=str(tmp_path/'unused-legacy.json'),bootstrap_manifest_path=str(tmp_path/'unused-bootstrap.json'))
    # The actual candidate gate is closed to every spending/submission endpoint.
    for path in ('/chia/push_tx','/customer/purchases','/admin/launch/claim','/admin/generation/consents/0x'+'42'*32+'/prepare-pause'):
        assert not desk.allowed('POST',path)
    app=FastAPI();app.include_router(admin_auth.router);app.include_router(consents)
    app.dependency_overrides[get_settings]=lambda:s
    app.state.settings=s;app.state.coinset=c.provider
    app.add_middleware(GenerationAdmissionMiddleware)
    app.add_middleware(desk.ConfirmedRoutes)
    from solslot_api.admin_auth import ChallengeStore
    st=ChallengeStore(ttl_seconds=120,max_pending=2000,per_ip_per_minute=200,namespace='mainnet_native_admin_test')
    monkeypatch.setattr(admin_auth,'get_admin_challenges',lambda:st)
    async with desk.activate(app,s,c.provider):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://example.test') as api:
            headers={};_,evm=manifest()
            for ix in range(3):
                founder=c.prep.administrators[ix];native=ix+1 in c.native_keys
                auth={'owner':founder.wallet, 'auth_type':'chia_bls' if native else 'evm'}
                r=await api.post('/admin/auth/challenge',json=auth);assert r.status_code==200,r.text
                challenge=r.json()
                if native:
                    msg=challenge['message'];data=json.loads(msg.split('\n',1)[1])
                    assert data['purpose']=='admin-sign-in' and data['slot']==ix+1 and data['commitment']==s.generation_chain_anchor_hash
                    assert data['details']['preparationManifest']==c.prep.manifest_hash
                    signature=bls_message(c.native_keys[ix+1],msg)
                else:
                    assert challenge['typed_data']['domain']['chainId']==8453
                    signature='0x'+evm[ix].sign_message(encode_typed_data(full_message=challenge['typed_data'])).signature.hex()
                login=auth|{'signature':signature,'nonce':challenge['nonce']}
                r=await api.post('/admin/auth/login',json=login);assert r.status_code==200,r.text
                assert r.json()['authority_slot']==ix
                headers[ix]={'Authorization':'Bearer '+r.json()['jwt']}
                assert (await api.post('/admin/auth/login',json=login)).status_code==404
                assert (await api.get('/admin/auth/session',headers=headers[ix])).json()['owner']==founder.wallet
            outsider=AugSchemeMPL.key_gen(bytes([99])*32)
            assert (await api.post('/admin/auth/challenge',json={'owner':'chia_bls:0x'+bytes(outsider.get_g1()).hex(),'auth_type':'chia_bls'})).status_code==403
            chain=await resolve_generation_chain(built.anchor,provider=c.provider)
            body=request(built.anchor,chain,'PAUSE_NEW_OPERATIONS').model_dump(by_alias=True,mode='json')
            r=await api.post('/admin/generation/consents/prepare',headers=headers[0],json=body);assert r.status_code==200,r.text
            review=r.json(); id=review['packageId'];sign_url='/admin/generation/consents/'+id+'/sign'
            for ch in review['challenges']:
                slot=ch['slot']
                if slot+1 in c.native_keys:
                    assert ch['typedData'] is None and ch['digest'] is None and len(ch['coinSpends'])==1
                    spend=CoinSpend.from_json_dict(ch['coinSpends'][0]);assert bytes(spend.coin.name()).hex()==ch['coinId'][2:]
                    key=c.native_keys[slot+1];value=bytes.fromhex(ch['signingMessage'][2:])
                    sig='0x'+bytes(AugSchemeMPL.sign(key,value)).hex()
                    assert (await api.post(sign_url,headers=headers[slot],json={'signature':bls_message(key,ch['signingMessage'])})).status_code==409
                else:
                    sig='0x'+keys.PrivateKey(evm[slot].key).sign_msg_hash(bytes.fromhex(ch['digest'][2:])).to_bytes().hex()
                assert (await api.post(sign_url,headers=headers[2],json={'signature':sig})).status_code==409
                r=await api.post(sign_url,headers=headers[slot],json={'signature':sig});assert r.status_code==200,r.text
            assert r.json()['stage']=='READY'
            store=app.state.generation_consents; signed={r['slot']:bytes.fromhex(r['signature'][2:]) for r in store.signatures(id)}
            paused,_,_=scoped_pause(chain.registry.state,chain.registry.verified_tip(chain.registry.state.launcher_id,chain.registry.state.inner()),
                restore_consent(store.document(id),built.authority),signed)
            assert paused.bundle().aggregated_signature!=G2Element()
            assert (await c.client.push_tx(SpendBundle(paused.spends,G2Element())))[0]!=MempoolInclusionStatus.SUCCESS
            assert await c.client.push_tx(paused.bundle())==(MempoolInclusionStatus.SUCCESS,None)
            await c.sim.farm_block()
            assert (await resolve_generation_chain(built.anchor,provider=c.provider)).registry.state.pause_mask==31
            async def not_synced():return {'blockchain_state':{'sync':{'synced':False,'sync_mode':True}}}
            c.provider.get_blockchain_state_primary=not_synced
            with pytest.raises(ValueError,match='not synced'):await app.state.generation_admission.refresh()
            assert (await api.get('/admin/auth/session',headers=headers[0])).status_code==503
            assert (await api.post(sign_url,headers=headers[0],json={'signature':sig})).status_code==503
