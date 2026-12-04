"""Whole local SpendSim assembly uses synthetic funds, reviewed Mainnet domains, and no network I/O."""
from dataclasses import replace
from hashlib import sha256
from types import SimpleNamespace

from chia.types.blockchain_format.program import Program
from chia.types.mempool_inclusion_status import MempoolInclusionStatus
from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_LAUNCHER_HASH
from chia_rs import AugSchemeMPL, G2Element
from chia_rs.sized_ints import uint64
from eth_account import Account
from eth_account.messages import encode_typed_data
from eth_keys import keys
import pytest

from solslot_api.generation_genesis_core import MainnetGenerationLaunchArtifact, assemble_genesis_launch, genesis_launch_funding_requests
from solslot_api.generation_launch import (MainnetConfigurationReceipt, GenerationLaunchStore, launch_consent_typed_data,
                                            launch_review_payload)
from solslot_api.generation_preparation import GenerationPreparation, commitment
from solslot_api.generation_recipient_evidence import verify_recipient_custody
from solslot_puzzles.eip712_helpers import MAINNET_GENESIS_CHALLENGE, TESTNET11_GENESIS_CHALLENGE
from solslot_puzzles.generation_admin_transactions import AdministratorIdentityTip, PreparedAdministratorAction, complete_administrator_action
from solslot_puzzles.generation_ballots import CurrentHoldings, CustodyAuthorization, SGTInput, open_proposal
from solslot_puzzles.generation_sgt import transition_digest
from solslot_puzzles.generation_transactions import SingletonTip, anchor_vote, finalize_vote
from solslot_puzzles.generation_vault import signing_digest, vault_module
from solslot_puzzles.holdings import HoldingKind
from tests.test_generation_genesis_core import core, standard_spend
from tests.test_generation_genesis_launch import launch_artifact
from tests.test_generation_preparation import manifest, signatures, b32


@pytest.mark.asyncio
@pytest.mark.parametrize('core',['mainnet'],indirect=True)
@pytest.mark.parametrize('selected_asset',[False,True])
async def test_local_mainnet_candidate_and_vote_use_the_reviewed_domain(core,tmp_path,selected_asset):
    c=core
    old, accounts = manifest()
    prep=c.prep
    confirmations=signatures(prep,accounts)
    prep.verify_acknowledgements(confirmations)
    assert prep.acknowledgement(1)['message']['network']=='mainnet'
    with pytest.raises(ValueError):
        prep.verify_acknowledgements(signatures(old,accounts))
    with pytest.raises(ValueError):
        GenerationPreparation.model_validate(prep.model_dump(by_alias=True))
    for change in ({'network_name':'testnet11'}, {'genesis_challenge':TESTNET11_GENESIS_CHALLENGE.hex()}):
        class OtherNode:
            async def get_network_info_primary(self):
                return (await c.provider.get_network_info_primary()) | change
        with pytest.raises(ValueError):
            await verify_recipient_custody(prep,confirmations,trusted_preparation_hash=prep.manifest_hash,provider=OtherNode())
    raw=launch_artifact(c).model_dump(mode='json',by_alias=True)
    typed={**raw,'network':'mainnet','defaultVotingSeconds':259200}
    from solslot_api import mainnet_reserve_identity as identity
    if selected_asset:
        typed.update(primaryPaymentProfile=identity.PROFILE,reserveSettlementAsset=identity.CHIA_CAT)
    for bad in ({'defaultVotingSeconds':3600}, {'network':'testnet11'},{'primaryPaymentProfile':'SEPOLIA_CIRCLE_USDC_V1'}):
        with pytest.raises(ValueError):
            MainnetGenerationLaunchArtifact.model_validate(typed|bad)
    artifact=MainnetGenerationLaunchArtifact.model_validate(typed)
    params=dict(preparation=prep,evidence=c.evidence,trusted_preparation_hash=prep.manifest_hash,
                artifact=artifact,trusted_artifact_hash=artifact.artifact_hash)
    coins=dict(c.funding,pool=next(coin for coin in c.parents if '0x'+coin.name().hex()==prep.coordinates['pool'].funding_coin_id))
    with pytest.raises(ValueError,match='explicit Mainnet launch artifact'):
        genesis_launch_funding_requests(**(params|dict(artifact=launch_artifact(c))),funding_coins=coins)
    c.sim.pass_time(uint64(1000));await c.sim.farm_block()
    issued=int(c.sim.timestamp)-1
    requests=genesis_launch_funding_requests(**params,funding_coins=coins,consent_issued_at=issued)
    spends={r.name:standard_spend(c.faucet,r.coin,r.conditions) for r in requests}
    unsigned=assemble_genesis_launch(**params,funding_spends=spends,consent_issued_at=issued)
    public=unsigned.review()
    custody=public['custodyModuleHash']
    assert public['network']=='mainnet' and public['reviewOnly'] and not public['supportedRelease']
    assert custody=='0x'+vault_module('mainnet').get_tree_hash().hex()
    assert custody!='0x'+vault_module('testnet11').get_tree_hash().hex()
    for administrator in prep.administrators:
        assert prep.custody_inner(administrator).uncurry()[0]==vault_module('mainnet')
    assert public['defaultVotingSeconds']==259200 and len(public['sgtOutputs'])==4
    certificate=MainnetConfigurationReceipt.model_validate(dict(purpose='MAINNET_CONFIGURATION_REVIEW_ONLY',
        generationId=prep.generation_id,preparationManifest=prep.manifest_hash,artifactHash=artifact.artifact_hash,
        sourceCommits=prep.source_commits,runtimeSourceHash=b32(95),releaseManifestHash=b32(94),
        actionEnvelope='AE-SOLSLOT-SYNTHETIC-OFFLINE',securityReviewHash=b32(93),backupReceiptHash=b32(92),
        restoreReceiptHash=b32(91),verifiedAt=issued,expiresAt=issued+86400,maximumFeeMojos=0,minimumFreeBytes=5*1024**3))
    payload=launch_review_payload(prep,artifact,certificate,unsigned,issued)
    payload['reviewId']=commitment(payload)
    for slot in (1,2):
        request=launch_consent_typed_data(payload,slot)
        assert request['primaryType']=='SolslotConfigurationReview' and request['message']['network']=='mainnet'
        signature=accounts[slot-1].sign_message(encode_typed_data(full_message=request)).signature
        assert Account.recover_message(encode_typed_data(full_message=request),signature=signature)==accounts[slot-1].address
        if selected_asset:
            assert request['message']['reserveSettlementAsset']==identity.CHIA_CAT
            assert request['message']['reserveOriginChainId']==8453 and request['message']['reserveOriginToken']==identity.ORIGIN_ERC20
            for bad in ({'reserveSettlementAsset':b32(99)}, {'reserveOriginChainId':1},{'reserveOriginToken':'0x'+'00'*20}):
                with pytest.raises(ValueError,match='reserve identity'):launch_consent_typed_data(payload|bad,slot)
            stripped={k:v for k,v in payload.items() if k not in ('reserveSettlementAsset','reserveOriginChainId','reserveOriginToken')}
            other_sig=encode_typed_data(full_message=launch_consent_typed_data(stripped,slot))
            assert Account.recover_message(other_sig,signature=signature)!=accounts[slot-1].address
        else:
            assert 'reserveSettlementAsset' not in request['message']
        other=launch_consent_typed_data(payload|{'network':'testnet11'},slot)
        assert Account.recover_message(encode_typed_data(full_message=other),signature=signature)!=accounts[slot-1].address
    with pytest.raises(ValueError):
        GenerationLaunchStore(tmp_path/'unused.sqlite',SimpleNamespace(preparation=prep),artifact,certificate,trusted_certificate_hash=certificate.digest)
    assert not (tmp_path/'unused.sqlite').exists()
    signature=AugSchemeMPL.aggregate([G2Element.from_bytes(c.faucet.sign_delegated_spend(r.coin,r.conditions,purpose='genesis')) for r in requests])
    built=assemble_genesis_launch(**params,funding_spends=spends,consent_issued_at=issued,aggregated_signature=signature)
    assert await c.client.push_tx(built.operation.bundle())==(MempoolInclusionStatus.SUCCESS,None)
    await c.sim.farm_block()
    launch_height=int(c.sim.block_height)
    native=built.authority
    launcher_spends={s.coin.name():s for s in built.operation.spends if s.coin.puzzle_hash==SINGLETON_LAUNCHER_HASH}
    def launched(launcher):
        return next(o for o in built.operation.auxiliary_outputs if o.parent_coin_info==launcher)
    admin=SingletonTip(native.authority_launcher_id,native.inner_puzzle,launched(native.authority_launcher_id),
                       launcher_spends[native.authority_launcher_id])
    identities=tuple(AdministratorIdentityTip(i,launched(i.launcher_id),launcher_spends[i.launcher_id]) for i in native.identity_vaults)
    tips={t.launcher_id:t for t in built.operation.successors}
    gov,registry=built.anchor.governance,built.anchor.registry
    holdings=CurrentHoldings(gov.sgt,built.issuance.holdings,0,tips[gov.sgt.ledger_launcher_id])
    bill=Program.to([b'REOPEN',0,2])
    proposal=gov.proposal_id(bill,holdings.tree)
    prepared=PreparedAdministratorAction(gov.sgt.generation,native,admin,identities,tips[gov.sgt.governance_launcher_id].coin.puzzle_hash,
                                        'PUBLICATION_APPROVAL',proposal,issued,1)
    challenges=prepared.challenges()
    daily=[keys.PrivateKey(bytes([n])*32) for n in (1,2,3)]
    assert all(ch.typed_data()['domain']['salt']=='0x'+MAINNET_GENESIS_CHALLENGE.hex() for ch in challenges)
    wrong={}
    for ch in challenges:
        other=replace(ch,network='testnet11').typed_data()
        wrong[ch.slot]=accounts[ch.slot].sign_message(encode_typed_data(full_message=other)).signature
    with pytest.raises(ValueError):complete_administrator_action(prepared,wrong)
    consent=complete_administrator_action(prepared,{ch.slot:daily[ch.slot].sign_msg_hash(ch.digest).to_bytes() for ch in challenges})
    sponsors=[];other_sponsors=[]
    for slot,record in enumerate(c.evidence.recipients[:2]):
        coin=(await c.client.get_coin_record_by_name(record.coin_id)).coin
        block=int((await c.client.get_coin_record_by_name(record.launcher_id)).spent_block_index)
        vault=SingletonTip(record.launcher_id,prep.custody_inner(prep.administrators[slot]),coin,
                           await c.client.get_puzzle_and_solution(record.launcher_id,block))
        item=SGTInput(built.issuance.coins[slot],built.issuance.outputs[slot],built.issuance.eve_spend)
        lock=replace(item.descriptor,kind=HoldingKind.LOCKED_HOLDER,lock_id=proposal)
        digest=transition_digest(gov.sgt,item.coin,'LOCK',(lock,))
        values=gov.sgt.generation,coin.name(),item.coin.name(),digest,issued+600
        def sponsor(network):
            return CustodyAuthorization(item,vault,issued+600,daily[slot].sign_msg_hash(signing_digest(*values,network=network)).to_bytes()[:64],network='mainnet')
        sponsors.append(sponsor('mainnet'));other_sponsors.append(sponsor('testnet11'))
    args=gov,tips[gov.sgt.governance_launcher_id],registry,tips[registry.launcher_id],holdings,bill,admin,consent.spends,issued
    try:wrong_op=open_proposal(*args,tuple(other_sponsors))
    except ValueError:pass
    else:assert (await c.client.push_tx(wrong_op.operation.bundle()))[0]!=MempoolInclusionStatus.SUCCESS
    opened=open_proposal(*args,tuple(sponsors))
    assert await c.client.push_tx(opened.operation.bundle())==(MempoolInclusionStatus.SUCCESS,None)
    await c.sim.farm_block()
    assert opened.governance.active.voting_seconds==259200
    assert opened.governance.active.yes_weight==20000 and opened.governance.active.required_votes==15000
    clock=opened.operation.auxiliary_outputs[0]
    birth=int((await c.client.get_coin_record_by_name(clock.name())).timestamp)
    governance_id=gov.sgt.governance_launcher_id
    opening_tip=next(t for t in opened.operation.successors if t.launcher_id==governance_id)
    anchor, anchored=anchor_vote(opened.governance,opening_tip,clock,birth)
    assert await c.client.push_tx(anchor.bundle())==(MempoolInclusionStatus.SUCCESS,None)
    await c.sim.farm_block()
    close,_=finalize_vote(anchored,anchor.successors[0])
    deadline=birth+259200
    c.sim.pass_time(uint64(deadline-1-int(c.sim.timestamp)));await c.sim.farm_block()
    early=await c.client.push_tx(close.bundle())
    assert early[0]!=MempoolInclusionStatus.SUCCESS and 'SECONDS' in early[1].name
    c.sim.pass_time(uint64(1));await c.sim.farm_block()
    assert await c.client.push_tx(close.bundle())==(MempoolInclusionStatus.SUCCESS,None)
    await c.sim.farm_block()
    print('Mainnet-domain local simulator',{'fixtureGeneration':prep.generation_id,'plan':prep.manifest_hash,
        'poolAndRecipients':custody,'origin':launch_height,'reviewHash':payload['reviewId'],
        'nativeGenesisBundleSha256':sha256(bytes(built.operation.bundle())).hexdigest(),
        'clock':birth,'deadline':deadline,'earlyResult':early[1].name,'closedAtHeight':int(c.sim.block_height)})
