"""Exercise an isolated Chia simulator with synthetic founders and a synthetic collection."""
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
from solslot_puzzles.generation_admin_transactions import complete_administrator_action
from chia_rs.sized_bytes import bytes32
from solslot_puzzles.protocol_statutes_v1 import CollectionStatute
from solslot_api.generation_chain_evidence import public_bill
from tests.test_generation_consents import request
from tests.test_generation_preparation import manifest
from tests.test_generation_genesis_core import core, standard_spend
from tests.test_generation_genesis_launch import launch_artifact


def bls_message(key,text):
    return '0x'+bytes(AugSchemeMPL.sign(key,Program.to(('Chia Signed Message',text.encode())).get_tree_hash())).hex()


@pytest.mark.asyncio
@pytest.mark.parametrize('core',[('mainnet',(2,))],indirect=True)
@pytest.mark.parametrize('cast_after_open',[False, True])
async def test_mainnet_valuation_http_to_retained_holder_port(core,tmp_path,monkeypatch,cast_after_open):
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
    from solslot_api.mainnet_valuation_holder_routes import router as holder_http
    app.include_router(holder_http)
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
            h=lambda v:'0x'+v.hex()
            state=built.anchor.economic_components[0]
            # Only synthetic simulator coins and an unrelated fixture collection are used.
            base=int(__import__('time').time())+8*86400
            record=CollectionStatute(bytes32(b'f'*32),87_000_000_000,87_000_000_000,1,base,base+86400,1)
            bill,_,_=state.record_change('COLLECTION',(),record)
            intent=public_bill(bill)['statutes']|{'currentRecords':[]}
            inputs={name:h(getattr(chain,name).current.coin.name()) for name in ('registry','governance','holdings')}
            inputs['components']={h(state.component_id):h(chain.economic_components[state.component_id].current.coin.name())}
            body=request(built.anchor,chain,proposalKind='STATUTES',upgrade=None,statutes=intent,expectedInputs=inputs).model_dump(by_alias=True,mode='json')
            body['feeCapMojos']=0
            # Only this reviewed business record may be prepared. No arbitrary operations can enter this journal.
            from solslot_api.generation_consents import ConsentRequest
            endpoint='/admin/generation/consents/collection-valuation/prepare'
            assert (await api.post(endpoint,json=body,headers=headers[0])).status_code==403
            s.generation_valuation_request_digest=ConsentRequest.model_validate(body).digest
            assert (await api.post('/admin/generation/consents/prepare',json=body,headers=headers[0])).status_code==403
            assert (await api.post(endpoint,json=body)).status_code in (401,403)
            assert (await api.post(endpoint,json=body,headers=headers[2])).status_code==403
            assert (await api.post(endpoint,json=body|{'feeCapMojos':999},headers=headers[0])).status_code==403
            r=await api.post(endpoint,headers=headers[0],json=body);assert r.status_code==200,r.text
            review=r.json(); id=review['packageId'];sign_url='/admin/generation/consents/'+id+'/sign'
            assert review['proposal']==public_bill(bill)
            assert review['votingSeconds']==259200 and review['requiredVotes']==15000 and review['eligibleSupply']==30000
            assert review['network']=='mainnet'
            assert (await api.post(endpoint,headers=headers[0],json=body)).json()['packageId']==id
            saved=s.generation_valuation_request_digest
            s.generation_valuation_request_digest='0x'+'12'*32
            assert (await api.post(sign_url,headers=headers[0],json={'signature':'0x'+'12'*64})).status_code==403
            s.generation_valuation_request_digest=saved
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
            completed=complete_administrator_action(restore_consent(store.document(id),built.authority),signed)
            assert len(completed.spends)==3 and completed.aggregated_signature!=G2Element()
            assert (await resolve_generation_chain(built.anchor,provider=c.provider)).governance.state.active is None
    from dataclasses import replace
    from solslot_puzzles.generation_ballots import CurrentHoldings,open_proposal,unlock_stakes
    from solslot_puzzles.generation_sgt import ledger_inner
    from solslot_puzzles.generation_vault import signing_digest
    from solslot_api.generation_holder_evidence import preparation_custody_anchors
    from solslot_puzzles.eip712_helpers import genesis_challenge_for_network
    from solslot_puzzles.generation_transactions import anchor_vote, finalize_vote, apply_statutes
    gov=chain.governance.state; reg=chain.registry.state; tree,seq=chain.holdings.state
    gp=chain.governance.verified_tip(reg.governance_id,gov.inner()); rp=chain.registry.verified_tip(reg.launcher_id,reg.inner())
    holdings=CurrentHoldings(gov.sgt,tree,seq,chain.holdings.verified_tip(gov.sgt.ledger_launcher_id,ledger_inner(gov.sgt,tree,seq)))
    proposal=bytes32.from_hexstr(review['proposalId'])
    from tests.test_generation_holder_ballots import request as holder_request
    from solslot_api.generation_holder_ballots import GenerationBallotStore,prepare_holder_ballot,sign_holder_ballot,_saved_authorizations
    from solslot_api.generation_consents import GenerationConsentStore
    pubstore=GenerationConsentStore(s.generation_consents_db_path,c.prep.generation_id,network='mainnet')
    ballot_store=GenerationBallotStore(str(tmp_path/'holders.sqlite'),c.prep.generation_id,network='mainnet')
    now=int(review['issuedAt'])+2
    from solslot_api.mainnet_valuation_status import valuation_opening_status
    async def status_at(timestamp):
        return await valuation_opening_status(pubstore,id,ConsentRequest.model_validate(body),
            pubstore.document(id),built.anchor,c.provider,clock=lambda:timestamp)
    assert (await status_at(now))['stage']=='READY_FOR_SPONSOR'
    req=holder_request(c,chain,review['proposalId'],[1,2],consent_id=id)
    args=dict(anchor=built.anchor,custodies=preparation_custody_anchors(c.prep),provider=c.provider,store=ballot_store,consents=pubstore,clock=lambda:now)
    with pytest.raises(ValueError,match='generation'):
        await prepare_holder_ballot(req,**{**args,'custodies':[replace(v,network='testnet11') for v in args['custodies']]})
    from solslot_api.mainnet_valuation_export import build_valuation_operation
    async def exported(action,ballot=None,timestamp=None):
        return (await build_valuation_operation(id,action,ballot,anchor=built.anchor,provider=c.provider,
            holders=ballot_store,consents=pubstore,pinned_digest=s.generation_valuation_request_digest,
            clock=lambda:now if timestamp is None else timestamp))[0]
    with pytest.raises(ValueError,match='fee ceiling'):
        await prepare_holder_ballot(req,**args)
    s.mainnet_valuation_holder_reviews_enabled=True
    s.generation_ballots_db_path=str(tmp_path/'holders.sqlite')
    prefix='/admin/generation/consents/'+id+'/holder-ballots'
    async with desk.activate(app,s,c.provider), httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),base_url='http://example.test') as api:
        holdings_response=await api.get(prefix+'/holdings',headers=headers[2])
        assert holdings_response.status_code==200,holdings_response.text
        scope=holdings_response.json()
        assert scope['kind']=='OPEN_PROPOSAL' and scope['consentPackageId']==id and scope['proposalId']==review['proposalId']
        assert scope['network']=='mainnet' and scope['scope']=='FROZEN_GENESIS_ROSTER' and len(scope['holdings'])==3
        req=req.model_copy(update={'fee_cap_mojos':scope['feeCapMojos']})
        payload=req.model_dump(by_alias=True,mode='json')
        assert (await api.get(prefix+'/holdings')).status_code in (401,403)
        assert (await api.post(prefix+'/prepare',headers=headers[0],json={**payload,'feeCapMojos':scope['feeCapMojos']+1})).status_code==403
        assert (await api.post(prefix+'/prepare',headers=headers[0],json={**payload,'consentPackageId':'0x'+'00'*32})).status_code==403
        created=await api.post(prefix+'/prepare',headers=headers[0],json=payload)
        assert created.status_code==200,created.text
        hreview=created.json()
        with pytest.raises(ValueError,match='holder signatures'):
            await exported('open',hreview['packageId'])
        permalink=prefix+'/'+hreview['packageId']
        assert (await api.get(permalink,headers=headers[2])).json()['stage']=='AWAITING_HOLDER_SIGNATURES'
        assert (await api.post(permalink+'/check-inputs',headers=headers[1])).json()['unchanged'] is True
        assert hreview['network']=='mainnet' and hreview['selectedWeight']==20000 and hreview['votingSeconds']==259200
        assert hreview['stage']=='AWAITING_HOLDER_SIGNATURES'
        for i,row in enumerate(hreview['holders']):
            r=row['request'];key=row['context']['owner']['publicKey']
            assert row['context']['network']=='mainnet' and key==c.prep.administrators[i].custody_owner_public_key
            def sign(gen):
                asset=bytes32.from_hexstr(r['sgtCoinId']);vault=bytes32.from_hexstr(r['vaultCoinId'])
                if i==0:
                    return keys.PrivateKey(evm[i].key).sign_msg_hash(signing_digest(gov.sgt.generation,vault,asset,bytes32.from_hexstr(row['transitionDigest']),r['expiresAt'],network=gen)).to_bytes()
                return bytes(AugSchemeMPL.sign(c.native_keys[2],bytes32.from_hexstr(row['authorizationHash'])+vault+genesis_challenge_for_network(gen)))
            if i==0:
                assert r['typedData']['domain']['chainId']==1
            else: assert r['vaultCoinSpend']['coin']['amount']==1
            with pytest.raises(ValueError):
                await sign_holder_ballot(hreview['packageId'],r['sgtCoinId'],sign('testnet11'),provider=c.provider,store=ballot_store,clock=lambda:now)
            signature={'coinId':r['sgtCoinId'],'signature':'0x'+sign('mainnet').hex()}
            assert (await api.post(permalink+'/sign',headers=headers[2],json=signature)).status_code==403
            rejected=await api.post(permalink+'/sign',headers=headers[i],json={**signature,'signature':'0x'+sign('testnet11').hex()})
            assert rejected.status_code==409
            accepted=await api.post(permalink+'/sign',headers=headers[i],json=signature)
            assert accepted.status_code==200,accepted.text
        resumed=await api.get(permalink,headers=headers[1])
        assert resumed.json()['stage']=='READY' and len(resumed.json()['signatures'])==2
        assert resumed.headers['cache-control']=='private, no-store'
    recovered=GenerationBallotStore(str(tmp_path/'holders.sqlite'),c.prep.generation_id,network='mainnet')
    with pytest.raises(ValueError,match='different service'):
        GenerationConsentStore(str(tmp_path/'holders.sqlite'),c.prep.generation_id,network='mainnet')
    with pytest.raises(ValueError,match='deployment generation'):
        GenerationBallotStore(str(tmp_path/'holders.sqlite'),c.prep.generation_id,network='testnet11')
    reread=recovered.status(hreview['packageId'],now)
    assert reread['stage']=='READY' and len(reread['signatures'])==2
    auths,combined=_saved_authorizations(recovered.document(hreview['packageId']),recovered,hreview['packageId'])
    assert all(auth.network=='mainnet' for auth in auths)
    bls=[completed.aggregated_signature,combined]
    delegated=restore_consent(store.document(id),built.authority)
    opened=open_proposal(gov,gp,reg,rp,holdings,bill,delegated.administrator,completed.spends,review['issuedAt'],tuple(auths),voting_seconds=review['votingSeconds'])
    unsigned=opened.operation.with_aggregated_signature(completed.aggregated_signature).bundle()
    assert (await c.client.push_tx(unsigned))[0]!=MempoolInclusionStatus.SUCCESS # separate native sponsorship is required
    if int(c.sim.timestamp) <= review['issuedAt']:
        c.sim.pass_time(uint64(review['issuedAt']+1-int(c.sim.timestamp)));await c.sim.farm_block()
    tx=opened.operation.with_aggregated_signature(AugSchemeMPL.aggregate(bls)).bundle()
    from solslot_api.mainnet_valuation_export import write_private_bundle
    saved=await exported('open',hreview['packageId'])
    assert saved==tx
    path=tmp_path/'reviewed-open.json'
    write_private_bundle(path,saved)
    assert (path.stat().st_mode & 0o777)==0o600 and SpendBundle.from_json_dict(json.loads(path.read_text()))==tx
    with pytest.raises(FileExistsError):
        write_private_bundle(path,saved)
    assert sum(c.amount for c in tx.removals())==sum(c.amount for c in tx.additions())
    assert await c.client.push_tx(tx)==(MempoolInclusionStatus.SUCCESS,None)
    await c.sim.farm_block()
    assert (await status_at(int(c.sim.timestamp)))['stage']=='CONFIRMING_OPENING'
    def ids(op): return {tip.launcher_id:tip for tip in op.successors}
    tips=ids(opened.operation)
    assert opened.governance.active.yes_weight==20000 and opened.governance.active.required_votes==15000
    assert sorted(x.coin.amount for x in opened.outputs)==[10000,10000]
    clock=opened.operation.auxiliary_outputs[0]; birth=int((await c.client.get_coin_record_by_name(clock.name())).timestamp)
    async def confirm(op):
        assert await c.client.push_tx(op.bundle())==(MempoolInclusionStatus.SUCCESS,None)
        await c.sim.farm_block();tips.update(ids(op))
    anchor,anchored=anchor_vote(opened.governance,tips[reg.governance_id],clock,birth)
    assert (await exported('anchor'))==anchor.bundle()
    with pytest.raises(ValueError,match='reached'):
        await exported('open',hreview['packageId'])
    await confirm(anchor)
    active=await status_at(int(c.sim.timestamp))
    assert (active['stage'],active['openedAt'],active['votingClosesAt'])==('VOTING',birth,birth+259200)
    assert (active['yesWeight'],active['requiredVotes'],active['eligibleSupply'])==(20000,15000,30000)
    async with desk.activate(app,s,c.provider), httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),base_url='http://example.test') as api:
        cast_selection=await api.get(prefix+'/holdings',headers=headers[2])
        assert cast_selection.status_code==200,cast_selection.text
        eligible=cast_selection.json()
        assert eligible['kind']=='CAST_VOTE' and eligible['consentPackageId'] is None
        assert eligible['votingClosesAt']==birth+259200 and len(eligible['holdings'])==1
        selected=eligible['holdings'][0]
        cast_request={**payload,'kind':'CAST_VOTE','requestKey':'third-holder-after-opening','consentPackageId':None,
            'expectedInputs':eligible['expectedInputs'],'selected':[{k:selected[k] for k in ('coinId','vaultLauncherId')}]}
        cast=await api.post(prefix+'/prepare',headers=headers[2],json=cast_request)
        assert cast.status_code==200,cast.text
        assert cast.json()['selectedWeight']==10000 and cast.json()['kind']=='CAST_VOTE'
        assert (await api.post(permalink+'/check-inputs',headers=headers[0])).status_code==409
        if cast_after_open:
            third=cast.json()
            row,=third['holders'];challenge=row['request']
            signature=keys.PrivateKey(evm[2].key).sign_msg_hash(signing_digest(gov.sgt.generation,
                bytes32.from_hexstr(challenge['vaultCoinId']),bytes32.from_hexstr(challenge['sgtCoinId']),
                bytes32.from_hexstr(row['transitionDigest']),challenge['expiresAt'],network='mainnet')).to_bytes()
            accepted=await api.post(prefix+'/'+third['packageId']+'/sign',headers=headers[2],
                json={'coinId':challenge['sgtCoinId'],'signature':'0x'+signature.hex()})
            assert accepted.status_code==200 and accepted.json()['stage']=='READY'
            vote=await exported('cast',third['packageId'],int(c.sim.timestamp))
            assert await c.client.push_tx(vote)==(MempoolInclusionStatus.SUCCESS,None)
            await c.sim.farm_block()
            assert (await status_at(int(c.sim.timestamp)))['yesWeight']==30000
            return
    close,closed=finalize_vote(anchored,tips[reg.governance_id])
    with pytest.raises(ValueError,match='reached'):
        await exported('finalize',timestamp=int(c.sim.timestamp))
    assert (await c.client.push_tx(close.bundle()))[0]!=MempoolInclusionStatus.SUCCESS
    c.sim.pass_time(uint64(birth+259201-int(c.sim.timestamp)));await c.sim.farm_block()
    assert (await status_at(int(c.sim.timestamp)))['stage']=='AWAITING_FINALIZATION'
    assert (await exported('finalize',timestamp=int(c.sim.timestamp)))==close.bundle()
    await confirm(close)
    tip=chain.economic_components[state.component_id].verified_tip(state.launcher_id,state.inner())
    apply,after,statutes,entries=apply_statutes(closed,tips[reg.governance_id],reg,rp,state,tip,proposal,'COLLECTION',(),record)
    await confirm(apply)
    final=await status_at(int(c.sim.timestamp))
    assert final['stage']=='CLOSED' and final['approved'] is True
    assert len(entries)==1 and entries[0]==record and statutes.collections_root!=state.collections_root
    assert (await c.client.push_tx(apply.bundle()))[0]!=MempoolInclusionStatus.SUCCESS
    release=unlock_stakes(after,tips[reg.governance_id],opened.holdings,opened.outputs)
    await confirm(release.operation)
    assert [v.descriptor for v in release.outputs]==[a.holding.descriptor for a in auths]
    for v in release.outputs:
        r=await c.client.get_coin_record_by_name(v.coin.name())
        assert r and not r.spent and r.coin.amount==10_000
    assert record.nav_micro_usd==87_000_000_000 and record.allocation_ceiling_micro_usd==87_000_000_000
