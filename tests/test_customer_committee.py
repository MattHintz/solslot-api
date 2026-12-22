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

@pytest.mark.parametrize('scheme',['chia_bls','evm','chia_bls_durable','evm_durable','chia_bls_auto','evm_auto'])
async def test_non_admin_one_sgt_vote(core,tmp_path,monkeypatch,scheme):
    automatic=scheme.endswith('_auto')
    scheme=scheme.removesuffix('_auto')
    durable = scheme.endswith('_durable')
    scheme = scheme.removesuffix('_durable')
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
        deployment_generation_id=c.prep.generation_id,admin_jwt_secret=os.urandom(32).hex(),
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

            # Move one unit from the third founder to an independently controlled vault BEFORE the vote.
            from chia.types.coin_spend import make_spend
            from chia.wallet.cat_wallet.cat_utils import CAT_MOD, SpendableCAT, unsigned_spend_bundle_for_spendable_cats
            from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_LAUNCHER_HASH,launch_conditions_and_coinsol
            from chia_rs import Coin
            from dataclasses import replace
            from solslot_api.generation_holder_evidence import HolderCustodyAnchor,preparation_custody_anchors,resolve_holder_custody
            from solslot_puzzles.generation_ballots import SGTInput
            from solslot_puzzles.generation_vault import signing_digest,vault_inner,sgt_owner,authorization_solution,owner_solution
            from solslot_puzzles.generation_sgt import transition_witness,transition_digest,ledger_inner
            acs=Program.to(1)
            origin=next(r.coin for r in await c.client.get_coin_records_by_puzzle_hash(acs.get_tree_hash()) if not r.spent and r.coin.amount>1)
            launcher=Coin(origin.name(),SINGLETON_LAUNCHER_HASH,uint64(1)).name()
            from eth_keys import keys as eth
            evm_holder=eth.PrivateKey(os.urandom(32))
            bls=scheme=='chia_bls'
            mode=1 if bls else 3
            pub=bytes(outsider.get_g1()) if bls else evm_holder.public_key.to_compressed_bytes()
            addr=h(pub) if bls else evm_holder.public_key.to_address()
            pool=bytes32.from_hexstr(c.prep.coordinates['pool'].launcher_id)
            bridge=bytes32.from_hexstr(c.prep.bridge_policy_hash)
            inner=vault_inner(network='mainnet',vault_launcher_id=launcher,owner_pubkey=pub,auth_type=mode,
                members_merkle_root=Program.to(pub).get_tree_hash(),pool_launcher_id=pool,zkpassport_bridge_policy_hash=bridge)
            conditions,launch=launch_conditions_and_coinsol(origin,inner,[],uint64(1))
            conditions.append(Program.to([51,acs.get_tree_hash(),int(origin.amount)-1]))
            assert await c.client.push_tx(SpendBundle([make_spend(origin,acs,Program.to(conditions)),launch],G2Element()))==(MempoolInclusionStatus.SUCCESS,None)
            await c.sim.farm_block()
            anchors=preparation_custody_anchors(c.prep)
            extra=HolderCustodyAnchor(built.anchor.issuance.generation,launcher,inner,pool,bridge,'mainnet')
            assert extra.owner not in {a.owner for a in anchors}
            custody=await resolve_holder_custody(anchors[2],provider=c.provider)
            tip=custody.verified_tip(anchors[2].launcher_id,anchors[2].inner)
            b=chain.governance.state.sgt
            tree,seq=chain.holdings.state
            item=SGTInput(built.issuance.coins[2],built.issuance.outputs[2],built.issuance.eve_spend)
            outputs=(replace(item.descriptor,owner=extra.owner,amount=1),replace(item.descriptor,amount=9999))
            expiry=int(c.sim.timestamp)+86400
            digest=transition_digest(b,item.coin,'TRANSFER',outputs)
            sig=keys.PrivateKey(evm[2].key).sign_msg_hash(signing_digest(b.generation,tip.coin.name(),item.coin.name(),digest,expiry,network='mainnet')).to_bytes()[:64]
            ledger=chain.holdings.verified_tip(b.ledger_launcher_id,ledger_inner(b,tree,seq))
            witness,next_tree=transition_witness(b,tree,item.coin,item.descriptor,'TRANSFER',outputs)
            cat=SpendableCAT(coin=item.coin,limitations_program_hash=b.tail_hash,inner_puzzle=item.descriptor.inner(b),
                lineage_proof=item.validate(b),inner_solution=Program.to([b'TRANSFER',item.coin.name(),item.coin.amount,ledger.inner.get_tree_hash(),
                sgt_owner(b.generation,tip.launcher_id),owner_solution(tip.coin,tip.inner,item.coin.name(),'TRANSFER',outputs,expiry),[],[x.descriptor() for x in outputs]]))
            cats=unsigned_spend_bundle_for_spendable_cats(CAT_MOD,[cat])
            transfer=SpendBundle([*cats.coin_spends,ledger.spend(Program.to([b'UPDATE',[witness]])),
                tip.spend(authorization_solution(b.generation,tip.coin,tip.inner,item.coin.name(),digest,expiry,sig))],G2Element())
            assert await c.client.push_tx(transfer)==(MempoolInclusionStatus.SUCCESS,None)
            await c.sim.farm_block()
            chain=await resolve_generation_chain(built.anchor,provider=c.provider)
            extra_coin=outputs[0].coin(b,item.coin.name()).name()
            assert chain.holdings.state[0].holdings[extra_coin].owner_hash == extra.owner
            assert chain.holdings.state[0].root.eligible==30000
            print('Four vaults, including a non-admin with 1 SGT. Eligible supply 30000.')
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
    opening_signatures=[completed.aggregated_signature,combined]
    delegated=restore_consent(store.document(id),built.authority)
    opened=open_proposal(gov,gp,reg,rp,holdings,bill,delegated.administrator,completed.spends,review['issuedAt'],tuple(auths),voting_seconds=review['votingSeconds'])
    unsigned=opened.operation.with_aggregated_signature(completed.aggregated_signature).bundle()
    assert (await c.client.push_tx(unsigned))[0]!=MempoolInclusionStatus.SUCCESS # separate native sponsorship is required
    if int(c.sim.timestamp) <= review['issuedAt']:
        c.sim.pass_time(uint64(review['issuedAt']+1-int(c.sim.timestamp)));await c.sim.farm_block()
    tx=opened.operation.with_aggregated_signature(AugSchemeMPL.aggregate(opening_signatures)).bundle()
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

        assert eligible['eligibleSupply']==30000 and eligible['holdings'][0]['amount']==9999
        mine=await api.get(prefix+'/holdings',headers=headers[0])
        assert mine.status_code==200 and mine.json()['holdings']==[] and mine.json()['eligibleSupply']==30000
        third={k:eligible['holdings'][0][k] for k in ('coinId','vaultLauncherId')}
        other={**payload,'kind':'CAST_VOTE','requestKey':'other-owner','consentPackageId':None,
               'expectedInputs':eligible['expectedInputs'],'selected':[third]}
        assert (await api.post(prefix+'/prepare',headers=headers[0],json=other)).status_code==409
        assert all(r['vaultLauncherId']!=h(launcher) for r in eligible['holdings'])
        who={'owner':'chia_bls:'+h(pub) if bls else addr,'auth_type':scheme}
        response=await api.post('/admin/auth/challenge',json=who)
        if not bls:
            from eth_account import Account
            assert response.status_code==200
            challenge=response.json()
            sig=Account.from_key(evm_holder.to_bytes()).sign_message(encode_typed_data(full_message=challenge['typed_data']))
            response=await api.post('/admin/auth/login',json=who|dict(nonce=challenge['nonce'],signature=h(bytes(sig.signature))))
        assert response.status_code==403
        payload={**payload,'kind':'CAST_VOTE','requestKey':'non-admin-1','consentPackageId':None,
            'expectedInputs':eligible['expectedInputs'],'selected':[{'coinId':h(extra_coin),'vaultLauncherId':h(launcher)}]}
        denied=await api.post(prefix+'/prepare',headers=headers[2],json=payload)
        assert denied.status_code==409
        print('Admin fallback limited to own holding. Fourth holder excluded from admin access as expected.')
    from types import SimpleNamespace as NS
    from solslot_api import customer_committee as cc, credential_auth as auth
    from solslot_api.mainnet_registration_csrf import MainnetRegistrationCsrf, READABLE, HTTP_ONLY
    from solslot_api.generation_customer_runtime import GenerationCustomerRuntime
    from solslot_api.generation_customer_launch import CustomerLaunchBindings
    from solslot_api.generation_customer_vault import trace_current_customer_vault
    from solslot_puzzles.generation_vault import vault_module
    import secrets
    now = lambda: int(c.sim.timestamp)
    s.vault_session_jwt_secret = secrets.token_hex(32)
    s.vault_session_cookie_path = '/protocol-api/mainnet/customer'
    s.generation_customer_public_origin = 'https://solslot.com'
    generation = c.prep.generation_id
    bindings = CustomerLaunchBindings(built.anchor.issuance.generation, built.anchor.issuance.preparation_manifest_hash,
                                    pool, bridge, vault_module('mainnet').get_tree_hash(), 'mainnet')
    history = await resolve_holder_custody(extra,provider=c.provider)
    first = history.records[1].coin
    async def refresh():
        vault = await trace_current_customer_vault(bindings=bindings, launcher=launcher, owner_pubkey=pub, auth_type=mode,
                                                  initial_coin=first, provider=c.provider)
        return dict(owner=addr, authType=scheme, ownerPublicKey=h(pub), network='mainnet',
                    generationId=generation, vault=vault.public())
    snap = await refresh()
    assert snap['vault']['identityVerified'] is False
    role = NS(generation_id=generation, network='mainnet')
    runtime = GenerationCustomerRuntime(settings=s,index=NS(anchor=built.anchor),provider=c.provider,store=role,
                                        journal=role,registry=None,clock=now)
    # Replace only the registration cache and its registry. Use a real owner cookie, XSRF and native lineage.
    runtime.current_vault_snapshot = lambda v: snap
    record_owner = NS(launcher_id=launcher,owner_evm_address=None if bls else addr,owner_pubkey=pub,auth_type=mode)
    monkeypatch.setattr(auth,'require_vault_record',lambda v: record_owner)
    who = NS(owner_key=addr,auth_type=scheme,vault_record=record_owner)
    jwt,_ = auth.issue_vault_session(s,who)
    binding = secrets.token_hex(32)
    token = MainnetRegistrationCsrf(None,secret=s.vault_session_jwt_secret).boundary.issue(binding)
    path = str(tmp_path/'private-committee.sqlite')
    server=cc.application(s)
    server.state.generation_customers=runtime
    board=server.state.committee=cc.Committee(c.prep,cc.HolderJournal(path,generation))
    base='/customer/vaults/'+h(launcher)+'/committee'
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=server),base_url='https://solslot.com') as browser:
        assert (await browser.get(base)).status_code == 401
        browser.cookies.update({auth.VAULT_SESSION_COOKIE:jwt,READABLE:token,HTTP_ONLY:binding})
        assert (await browser.get(base.replace(h(launcher),h(anchors[1].launcher_id)))).status_code==403
        assert (await browser.get('/admin/auth/session')).status_code==404
        choice=dict(proposalId=h(proposal), coinId=h(extra_coin),requestId='synthetic-owner-request-01')
        assert (await browser.post(base+'/review',json=choice)).status_code==403
        browser.headers.update({'origin':'https://solslot.com','x-xsrf-token':token})
        assert (await browser.post(base+'/review',json=choice)).status_code==503
        board.accepting=True
        assert (await browser.post(base+'/review',json=choice|{'feeCapMojos':1})).status_code==422
        async def read(uri=base):
            response=await browser.get(uri)
            assert response.status_code==200,response.text
            assert 'no-store' in response.headers['cache-control']
            return response.json()
        data=await read()
        assert data['active']['holdings']==[dict(coinId=h(extra_coin),amount=1,priorLock=None)]
        assert data['active']['yesWeight']==20000 and data['active']['counted']==0
        assert not data['receipts'] and not data['history']
        wrong=choice|{'coinId':eligible['holdings'][0]['coinId']}
        assert (await browser.post(base+'/review',json=wrong)).status_code==409
        response=await browser.post(base+'/review',json=choice)
        assert response.status_code==200,response.text
        one=response.json()
        assert one==(await browser.post(base+'/review',json=choice)).json()
        assert one['selectedWeight']==1 and one['eligibleSupply']==30000 and one['requiredVotes']==15000
        assert one['votingClosesAt']==birth+259200
        row,=one['holders']
        assert row['context']['owner']['publicKey']==h(pub)
        challenge=row['request']
        msg=bytes32.from_hexstr(row['authorizationHash'])+bytes32.from_hexstr(challenge['vaultCoinId'])+genesis_challenge_for_network('mainnet')
        def authorize(key):
            if bls:
                sig=bytes(AugSchemeMPL.sign(key,msg))
            else:
                signer=evm_holder if key==outsider else eth.PrivateKey(evm[2].key)
                sig=signer.sign_msg_hash(signing_digest(b.generation,bytes32.from_hexstr(challenge['vaultCoinId']),
                    extra_coin,bytes32.from_hexstr(row['transitionDigest']),challenge['expiresAt'],network='mainnet')).to_bytes()
            return dict(packageId=one['packageId'],signature=h(sig))
        assert one==await read(base+'/reviews/'+one['packageId'])
        if os.environ.get('COMMITTEE_TEST_VECTOR'):
            from pathlib import Path
            # Simulator-only public responses for the offline browser adapter check. Never export a key.
            with Path(os.environ['COMMITTEE_TEST_VECTOR']+'.'+scheme).open('x') as out:
                os.fchmod(out.fileno(), 0o600)
                json.dump(dict(data=data, review=one, response=authorize(outsider),
                               rejected=authorize(c.native_keys[2])), out)
        assert (await browser.post(base+'/support',json=authorize(c.native_keys[2]))).status_code==409
        print('Customer session, origin, owner verification, snapshot eligibility, disabled state, replay and wrong signer passed.')
        url=base+'/receipts/'+one['packageId']
        resume=dict(packageId=one['packageId'],action='RESUME_SIGNED_VOTE')
        assert (await browser.post(base+'/support',json=resume)).status_code==409
        for bad in (dict(resume,fee=1),dict(resume,action=True),dict(resume,action='SEND'),dict(resume,signature=authorize(outsider)['signature'])):
            assert (await browser.post(base+'/support',json=bad)).status_code==422
        assert (await read())['active']['signedReviews']==[]
        pushes=[]
        async def preflight(bundle,provider,target):
            assert sum(v.amount for v in bundle.removals())==sum(v.amount for v in bundle.additions())
            return {'feeMojos':0,'spendBundleId':h(bundle.name()),'quotePeakTimestamp':now()}
        async def refuse(*args):
            raise ValueError('A positive fee is needed')
        async def push(saved,**options):
            vote=SpendBundle.from_json_dict(saved)
            assert board.journal.saved(one['packageId'])==vote
            assert options['required_coin_id']==h(extra_coin) and options['required_spend_bundle_id']==h(vote.name())
            assert await c.client.push_tx(vote)==(MempoolInclusionStatus.SUCCESS,None)
            pushes.append(vote)
            raise TimeoutError('Simulate a lost response after a successful push')
        async def observe(saved):
            vote,=pushes
            assert SpendBundle.from_json_dict(saved)==vote
            r=await c.client.get_coin_record_by_name(extra_coin)
            if not r.spent:
                return {'status':'MEMPOOL'}
            for spend in vote.coin_spends:
                actual=await c.client.get_puzzle_and_solution(spend.coin.name(),r.spent_block_index)
                assert actual==spend
            return {'status':'CONFIRMED','confirmed_height':int(r.spent_block_index)}
        monkeypatch.setattr(c.provider,'push_tx_confirmed_in_primary_mempool',push,raising=False)
        monkeypatch.setattr(c.provider,'observe_exact_protocol_bundle',observe,raising=False)
        monkeypatch.setattr(cc,'check_zero_fee',refuse)
        if automatic:
            from solslot_api.committee_delivery import Delivery
            board.delivery=Delivery(board.journal)
            intent=dict(authorize(outsider),action='SUBMIT_WHEN_READY',maximumExternalFeeMojos=7_000_000_000)
            assert (await read())['active']['automaticDelivery']
            for change in [dict(maximumExternalFeeMojos=1),dict(offerId=h(proposal)),dict(action='SAVE_SIGNED_VOTE')]:
                assert (await browser.post(base+'/support',json=intent | change)).status_code==422
            assert (await browser.post(base+'/support',json=intent | authorize(c.native_keys[2]))).status_code==409
            assert not await board.delivery.tick(board,runtime)
            for _ in range(2):
                accepted=await browser.post(base+'/support',json=intent)
                assert accepted.status_code==200 and accepted.json()['delivery']=='QUEUED',accepted.text
            assert not pushes and not board.journal.signatures(one['packageId'])
            assert (await read())['active']['deliveryPending']['packageId']==one['packageId']
            await board.delivery.tick(board,runtime)
            assert not pushes and len(board.journal.signatures(one['packageId']))==1
            assert (await read(url))['stage']=='UNCERTAIN'
            assert (await browser.post(base+'/support',json=resume)).status_code==409
            board.journal=cc.HolderJournal(path,generation)
            board.delivery=Delivery(board.journal)
            c.sim.pass_time(uint64(6))
            monkeypatch.setattr(cc,'check_zero_fee',preflight)
            assert await board.delivery.tick(board,runtime)
            assert len(pushes)==1 and (await read(url))['stage']=='SUBMITTED'
            await c.sim.farm_block()
            snap=await refresh()
            c.sim.pass_time(uint64(8))
            assert await board.delivery.tick(board,runtime)
            assert board.delivery.get(one['packageId'])['state']=='counted'
            assert (await read(url))['stage']=='COUNTED' and len(pushes)==1
            return
        # Busy relay: the holder can save a signature without ever entering delivery.
        save = dict(authorize(outsider), action='SAVE_SIGNED_VOTE')
        assert (await read())['active']['canSaveSignature'] is True
        with monkeypatch.context() as m:
            async def congested_now():
                return {'blockchain_state': {'mempool_max_total_cost': 110_000_000_000,
                    'mempool_cost': 109_000_000_000, 'sync': {'synced': True, 'sync_mode': False}}}
            async def forbidden(*args, **kwargs):
                raise AssertionError('save-only entered delivery')
            m.setattr(c.provider, 'get_blockchain_state_primary', congested_now)
            m.setattr(cc, '_deliver', forbidden)
            assert (await read())['active']['zeroFeeHold'] is True
            for invalid in (dict(save, feeMojos=0), dict(save, offerId=h(proposal)),
                            dict(save, action='RESUME_SIGNED_VOTE'), dict(save, action=False)):
                assert (await browser.post(base+'/support', json=invalid)).status_code == 422
            assert (await browser.post(base+'/support', json=dict(authorize(c.native_keys[2]),
                                  action='SAVE_SIGNED_VOTE'))).status_code == 409
            assert (await read(url))['stage'] == 'AWAITING_HOLDER_SIGNATURES'
            board.accepting = False
            assert (await browser.post(base+'/support', json=save)).status_code == 503
            board.accepting = True
            for _ in range(2):
                saved = await browser.post(base+'/support', json=save)
                assert saved.status_code == 200, saved.text
                assert saved.json()['stage'] == 'SIGNED' and 'signature' not in saved.json()
                assert not pushes and not board.journal.saved(one['packageId'])
            assert (await browser.post(base+'/support',json=authorize(outsider))).status_code == 409
        blocked=await browser.post(base+'/support',json=resume)
        assert blocked.status_code==409 and blocked.json()['detail']=='ZERO_FEE_PREFLIGHT_UNAVAILABLE',blocked.text
        assert (await read(url))['stage']=='SIGNED' and not pushes
        original=board.journal.signatures(one['packageId'])
        assert len(original)==1
        board.journal=cc.HolderJournal(path,generation)
        summary=(await read())['active']['signedReviews']
        assert summary==[dict(packageId=one['packageId'],coinId=h(extra_coin),amount=1,
                              proposalId=h(proposal),expiresAt=one['expiresAt'])]
        # A compatible, signed intent can be rediscovered on a different tab, never for a changed vault.
        stored=board.journal.document(one['packageId'])
        stored_snapshot=runtime.current_vault_snapshot(h(launcher))
        expected=stored['request']['expectedInputs']
        current={k:expected[k] for k in ('registry','governance','holdings')}
        eligible=(await read())['active']
        holding=eligible['holdings'][0]
        assert cc.compatible(stored,eligible,current,stored_snapshot,holding,now())
        wrong_vault={**stored_snapshot,'vault':{**stored_snapshot['vault'],'currentCoinId':h(bytes(32))}}
        assert not cc.compatible(stored,eligible,current,wrong_vault,holding,now())
        assert not cc.compatible(stored,eligible,dict(current,governance=h(bytes(32))),stored_snapshot,holding,now())
        assert not cc.compatible(stored,dict(eligible,proposalNonce=5000),current,stored_snapshot,holding,now())
        assert not cc.compatible(stored,eligible,current,dict(stored_snapshot,ownerPublicKey='0x00'),holding,now())
        with monkeypatch.context() as m:
            async def congested():
                return {'blockchain_state':{'mempool_cost':100_000_000_000,'mempool_max_total_cost':110_000_000_000,
                                             'sync':{'synced':True,'sync_mode':False}}}
            m.setattr(c.provider,'get_blockchain_state_primary',congested)
            held_vote=(await read())['active']
            assert held_vote['zeroFeeHold'] and held_vote['signedReviews']==summary
        signed=await read(base+'/reviews/'+one['packageId'])
        assert signed['stage']=='SIGNED' and 'signature' not in signed['signatures'][0]
        assert not pushes and board.journal.signatures(one['packageId'])==original
        board.accepting=False
        assert (await browser.post(base+'/support',json=resume)).status_code==503
        board.accepting=True
        with monkeypatch.context() as m:
            m.setattr(runtime,'clock',lambda: one['expiresAt'])
            assert (await browser.post(base+'/support',json=resume)).status_code==409
        async def quote_down(*args):raise cc.ChiaProviderError('test relay unavailable')
        monkeypatch.setattr(cc,'check_zero_fee',quote_down)
        held=await browser.post(base+'/support',json=resume)
        assert held.status_code==503 and held.json()['detail']=='VOTE_ADMISSION_UNAVAILABLE',held.text
        assert (await read(url))['stage']=='SIGNED' and not pushes
        async def no_sign(*args,**kwargs):raise AssertionError('Must use the original signature')
        monkeypatch.setattr(cc,'sign_holder_ballot',no_sign)
        import asyncio
        entered=asyncio.Event()
        release=asyncio.Event()
        # Use verified Mainnet process evidence, retaining native reads. An unrelated,
        # invalidated, stale or replaced proof must never become assembly authority.
        import time as wall
        from solslot_api import generation_holder_ballots as gb
        from solslot_api.generation_index import GenerationIndexReconciler, GenerationIndexStore
        proof = await resolve_generation_chain(built.anchor, provider=c.provider)
        index_store = GenerationIndexStore(str(tmp_path/'vote-index.db'), generation,
                                           '0x'+'17'*32, network='mainnet')
        idx = GenerationIndexReconciler(built.anchor, index_store, c.provider)
        idx.evidence = proof
        async def cached(index=idx, provider=c.provider):
            return await gb._checked_mainnet_vote_chain(built.anchor, provider, index)
        def mark(offset):
            checked_at = int(wall.time())+offset
            index_store.save(proof.public_status(checked_at),checked_at)
        mark(-60)
        assert await cached() is None
        idx.verified = True
        assert await cached() is None
        mark(0)
        assert await cached(index=runtime.index) is None
        assert await cached(provider=object()) is None
        assert await cached() is proof
        with monkeypatch.context() as drift:
            async def changed(*args,**kwargs):
                return False
            drift.setattr(gb,'current_evidence_unchanged',changed)
            assert await cached() is None
            async def replaced(*args,**kwargs):
                idx.evidence = None
                return True
            drift.setattr(gb,'current_evidence_unchanged',replaced)
            assert await cached() is None
        idx.evidence = proof
        runtime.index = idx
        original_build=cc.build_holder_operation
        calls=0
        async def transient(*args,**kwargs):
            nonlocal calls
            calls+=1
            if calls==1:
                entered.set()
                await release.wait()
                raise TimeoutError('Interrupted before reserve')
            assert kwargs['index'] is idx
            mark(0)
            with monkeypatch.context() as guard:
                async def unnecessary(*args,**kwargs):
                    raise AssertionError('A current, verified chain should avoid historical replay')
                guard.setattr(gb,'resolve_generation_chain',unnecessary)
                return await original_build(*args,**kwargs)
        monkeypatch.setattr(cc,'build_holder_operation',transient)
        monkeypatch.setattr(cc,'check_zero_fee',preflight)
        if durable:
            from solslot_api.committee_delivery import Delivery
            board.delivery = Delivery(board.journal)
            assert not await board.delivery.tick(board, runtime)  # prior save alone
            voted = await browser.post(base+'/support',json=resume)
            assert voted.status_code == 200 and voted.json()['delivery'] == 'QUEUED', voted.text
            assert (await read(url))['stage'] == 'UNCERTAIN' and not pushes
            board.journal=cc.HolderJournal(path,generation)
            board.delivery = Delivery(board.journal)
            recovering = asyncio.create_task(board.delivery.tick(board, runtime))
            await asyncio.wait_for(entered.wait(), 90)
            other = await browser.post(base+'/support',json=resume)
            assert other.json()['delivery']=='QUEUED' and not pushes, other.text
            assert not await Delivery(board.journal).tick(board, runtime)
            release.set()
            assert await recovering
            assert board.delivery.get(one['packageId'])['state']=='observing'
        else:
            recovering=asyncio.create_task(browser.post(base+'/support',json=resume))
            await asyncio.wait_for(entered.wait(),30)
            other=await browser.post(base+'/support',json=resume)
            assert other.status_code==409 and other.json()['detail']=='VOTE_IN_PROGRESS'
            release.set()
            voted=await recovering
        assert calls==2 and board.journal.signatures(one['packageId'])==original and not board.preparing
        assert (await browser.post(base+'/support',json=resume)).json()['stage']=='SUBMITTED'
        assert (await read())['active']['signedReviews']==[]
        assert len(pushes)==1
        assert voted.status_code==200 and voted.json()['stage']=='UNCERTAIN',voted.text
        assert (await read())['active']['yesWeight']==20000
        board.journal=cc.HolderJournal(path,generation)
        board.accepting=False
        assert (await read(url))['stage']=='SUBMITTED'
        assert (await browser.post(base+'/support',json=authorize(outsider))).json()['stage']=='SUBMITTED'
        assert len(pushes)==1
        await c.sim.farm_block()
        snap=await refresh()
        after=await read()
        assert after['active']['counted']==1 and after['active']['yesWeight']==20001
        assert after['active']['holdings']==[] and after['active']['votingClosesAt']==birth+259200
        counted=await read(url)
        assert (await browser.post(base+'/support',json=resume)).json()['stage']=='COUNTED'
        assert len(pushes)==1
        if durable:
            board.delivery = Delivery(board.journal)
            c.sim.pass_time(uint64(4))  # pass the persisted observation delay
            assert await board.delivery.tick(board, runtime)
            assert board.delivery.get(one['packageId'])['state'] == 'counted'
        assert counted['stage']=='COUNTED' and counted['receipt']==after['receipts'][0]
        assert (await c.client.push_tx(pushes[0]))[0]!=MempoolInclusionStatus.SUCCESS
        print('Signed, held for fee, lost response, restart, exact spend, replay refusal and 20000 -> 20001 confirmed.')
        result=await resolve_generation_chain(built.anchor,provider=c.provider)
        live=result.governance.state
        close,closed=finalize_vote(live,result.governance.verified_tip(reg.governance_id,live.inner()))
        c.sim.pass_time(uint64(birth+259201-now()))
        await c.sim.farm_block()
        assert (await read())['active']['stage']=='ENDED'
        await confirm(close)
        assert (await read())['history'][0]['stage']=='APPROVED'
        tip=chain.economic_components[state.component_id].verified_tip(state.launcher_id,state.inner())
        apply,aftergov,statutes,entries=apply_statutes(closed,tips[reg.governance_id],reg,rp,state,tip,proposal,'COLLECTION',(),record)
        await confirm(apply)
        assert (await read())['history'][0]['stage']=='APPLIED'
        from solslot_api.generation_holding_evidence import verified_sgt_inputs
        tree,seq=result.holdings.state
        item,=await verified_sgt_inputs((bytes32.from_hexstr(counted['receipt']['lockCoinId']),),bindings=b,tree=tree,provider=c.provider)
        current=CurrentHoldings(b,tree,seq,result.holdings.verified_tip(b.ledger_launcher_id,ledger_inner(b,tree,seq)))
        release=unlock_stakes(aftergov,tips[reg.governance_id],current,(item,))
        await confirm(release.operation)
        final=await read()
        assert not final['active'] and not final['receipts'][0]['stillLocked']
        assert (await read(url))['stage']=='COUNTED' and len(pushes)==1
        print('Deadline, finalization, application and separate unlock observed without losing vote history.')
