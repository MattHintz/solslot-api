"""Exercise a new opt-in issuer using synthetic coins on a local Mainnet-domain SpendSim."""
from dataclasses import replace
from hashlib import sha256

from chia.types.blockchain_format.program import Program
from chia.types.mempool_inclusion_status import MempoolInclusionStatus
from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_LAUNCHER_HASH, SINGLETON_MOD, SINGLETON_MOD_HASH
from chia.types.coin_spend import make_spend
from chia.wallet.lineage_proof import LineageProof
from solslot_puzzles.mainnet_primary_payment import MAINNET_STABLECOINS
from solslot_puzzles.payment_artifacts_v3 import (
    build_evm_test_usd_purchase_artifact_v3, build_purchase_batch_settlement_receipt_v1,
    build_purchase_batch_v1, build_stripe_purchase_artifact_v3)
from solslot_puzzles.stripe_settlement_v1_driver import (
    InventoryReservationV1, PurchaseBatchSettlementTermsV1, build_external_primary_batch_offer_v5,
    build_inventory_reservation_spend, build_purchase_batch_receipt_spend,
    curry_purchase_batch_settlement_receipt, prepare_purchase_batch_receipt_offer)
from solslot_puzzles.vault_driver import puzzle_for_p2_vault, puzzle_hash_for_p2_vault
from tests.test_vault_card_mainnet_consensus import signed_spends
from chia_rs import AugSchemeMPL, G2Element, Coin, SpendBundle
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64
from eth_keys import keys
import pytest

from solslot_api.generation_chain_evidence import public_bill
from solslot_api.generation_genesis_core import MainnetGenerationLaunchArtifact, assemble_genesis_launch, genesis_launch_funding_requests
from solslot_puzzles.generation_admin_transactions import AdministratorIdentityTip, PreparedAdministratorAction, complete_administrator_action
from solslot_puzzles.generation_ballots import CurrentHoldings, CustodyAuthorization, SGTInput, open_proposal, unlock_stakes
from solslot_puzzles.generation_economic_reader import decode_initial_economic_inner, reconstruct_economic_successor
from solslot_puzzles.generation_mint import MainnetMintEdition, MintRow, MintValuationWitness, TestMintEdition
from solslot_puzzles.generation_sgt import transition_digest
from solslot_puzzles.generation_transactions import SingletonTip, anchor_vote, apply_statutes, finalize_vote, mint_collection
from solslot_puzzles.generation_vault import signing_digest
from solslot_puzzles.holdings import HoldingKind
from solslot_puzzles.protocol_statutes_v1 import CollectionStatute
from tests.test_generation_genesis_core import core, standard_spend
from tests.test_generation_genesis_launch import launch_artifact


async def confirm_purchase(c, mint, issued_items, chain_and_asset):
    """Make a native reservation, attest the simulated source payment and confirm both vault outputs."""
    now = int(c.sim.timestamp)
    receiver = c.evidence.recipients[0].launcher_id
    validators = [AugSchemeMPL.key_gen(bytes([n])*32) for n in (31,32,33)]
    assert tuple(bytes(k.get_g1()) for k in validators) == mint.validator_pubkeys
    reservations, spends = {}, []
    total = 100 if chain_and_asset is None else 1_000_000
    for item in issued_items:
        terms = item.terms
        common = dict(network='mainnet', collection_id=terms.collection_id, deed_launcher_id=terms.deed_launcher_id,
                      metadata_root=terms.metadata_root, metadata_anchor_id=terms.metadata_anchor_id, share_ppm=terms.share_ppm,
                      base_usd_amount_minor=terms.base_amount_minor, technology_fee_bps=terms.technology_fee_bps,
                      protocol_treasury_puzzle_hash=terms.protocol_treasury_puzzle_hash, vault_launcher_id=receiver,
                      vault_p2_puzzle_hash=puzzle_hash_for_p2_vault(receiver), zkpassport_root=bytes32([41]*32),
                      authorization_nonce=bytes32([42]*32), authorization_expires_at=now+900, quote_expires_at=now+600)
        if chain_and_asset:
            chain, token = chain_and_asset
            quote = build_evm_test_usd_purchase_artifact_v3(**common,chain_id=chain,token_asset_id=token)
        else:
            quote = build_stripe_purchase_artifact_v3(**common)
        reservation=InventoryReservationV1(quote, now+600)
        launcher=item.launcher_spend.coin
        struct=Program.to((SINGLETON_MOD_HASH,(terms.deed_launcher_id,launcher.puzzle_hash)))
        candidate=build_inventory_reservation_spend(available_coin=item.coin,terms=terms,deed_singleton_struct=struct,
                    lineage_proof=LineageProof(launcher.parent_coin_info,amount=1),reservation=reservation,signer_indices=(0,1))
        spends.append(candidate.spend)
        lineage=LineageProof(item.coin.parent_coin_info,item.inner.get_tree_hash(),item.coin.amount)
        reservations[quote.deed_launcher_id] = (candidate.reserved_coin,struct,lineage,terms,reservation)
    signed,count=signed_spends(spends,validators,'mainnet')
    assert count==4 and await c.client.push_tx(signed)==(MempoolInclusionStatus.SUCCESS,None)
    await c.sim.farm_block()
    batch=build_purchase_batch_v1(artifacts=[row[-1].artifact for row in reservations.values()],batch_nonce=bytes32([43]*32))
    assert batch.total_rail_amount==total
    receipt=build_purchase_batch_settlement_receipt_v1(batch=batch,provider_id=mint.provider_id,external_reference_hash=bytes32([44]*32),
        evidence_hash=bytes32([45]*32),observed_at=now,validator_pubkeys=mint.validator_pubkeys,collected_amount_minor=total,
        result_authorization_puzzle_hash=bytes32([46]*32) if chain_and_asset else bytes32.zeros)
    recipe=PurchaseBatchSettlementTermsV1(receipt,mint.validator_pubkeys)
    acs=Program.to(1)
    origin=next(r.coin for r in await c.client.get_coin_records_by_puzzle_hash(acs.get_tree_hash()) if not r.spent)
    receipt_coin=Coin(origin.name(),curry_purchase_batch_settlement_receipt(recipe).get_tree_hash(),2)
    fund=make_spend(origin,acs,Program.to([[51,receipt_coin.puzzle_hash,2],[51,acs.get_tree_hash(),origin.amount-2]]))
    assert await c.client.push_tx(SpendBundle([fund],G2Element()))==(MempoolInclusionStatus.SUCCESS,None)
    await c.sim.farm_block()
    spend=build_purchase_batch_receipt_spend(receipt_coin=receipt_coin,terms=recipe,signer_indices=(0,1))
    coins,structs,lineages,terms,reserved=map(list,zip(*(reservations[q.deed_launcher_id] for q in batch.artifacts)))
    offered=prepare_purchase_batch_receipt_offer(receipt_spend=spend,receipt=receipt,terms=terms,deed_singleton_structs=structs)
    bound=build_external_primary_batch_offer_v5(receipt_offer=offered,receipt_coin=receipt_coin,receipt=receipt,deed_coins=coins,
        deed_singleton_structs=structs,lineage_proofs=lineages,terms=terms,reservations=reserved)
    assert bound.aggregate_offer.is_valid()
    final,count=signed_spends(bound.to_valid_spend().coin_spends,validators,'mainnet')
    assert count==2 and await c.client.push_tx(final)==(MempoolInclusionStatus.SUCCESS,None)
    await c.sim.farm_block()
    for struct in structs:
        destination=SINGLETON_MOD.curry(struct,puzzle_for_p2_vault(receiver)).get_tree_hash()
        children=await c.client.get_coin_records_by_puzzle_hash(destination,include_spent_coins=False)
        assert len(children)==1 and children[0].coin.amount==1 and children[0].confirmed_block_index==c.sim.block_height
    status,error=await c.client.push_tx(final)
    assert status!=MempoolInclusionStatus.SUCCESS and error.name=='DOUBLE_SPEND'
    print('Local two-deed delivery',chain_and_asset or 'card',total,receiver.hex(),final.name().hex())



@pytest.mark.asyncio
@pytest.mark.parametrize('core',['mainnet'],indirect=True)
async def test_mainnet_issuer_confirms_two_editions_after_two_ratified_bills(core):
    c = core
    c.sim.pass_time(uint64(1000))
    await c.sim.farm_block()
    prep = c.prep
    raw = launch_artifact(c).model_dump(mode='json', by_alias=True)
    artifact = MainnetGenerationLaunchArtifact.model_validate({
        **raw, 'network':'mainnet', 'defaultVotingSeconds':259200,
        'reserveSettlementAsset':'0xfa4a180ac326e67ea289b869e3448256f6af05721f7cf934cb9901baa6b7a99d','primaryPaymentProfile':'mainnet-cash-base-usdc-v1'})
    params = dict(preparation=prep, evidence=c.evidence, trusted_preparation_hash=prep.manifest_hash,
                  artifact=artifact, trusted_artifact_hash=artifact.artifact_hash)
    coins = dict(c.funding, pool=next(x for x in c.parents if '0x'+x.name().hex()==prep.coordinates['pool'].funding_coin_id))
    issued = int(c.sim.timestamp)-1
    requests = genesis_launch_funding_requests(**params, funding_coins=coins, consent_issued_at=issued)
    spends = {r.name:standard_spend(c.faucet,r.coin,r.conditions) for r in requests}
    sig = AugSchemeMPL.aggregate([G2Element.from_bytes(c.faucet.sign_delegated_spend(r.coin,r.conditions,purpose='genesis')) for r in requests])
    built = assemble_genesis_launch(**params, funding_spends=spends, consent_issued_at=issued, aggregated_signature=sig)
    gov,registry = built.anchor.governance,built.anchor.registry
    statutes,mint,pool = built.anchor.economic_components
    assert mint.inventory_version==6 and gov.kernel_revision==4 and gov.reserve_status and gov.proposal_duration()==259200
    # Independently pin the agreed Chia CAT in the consensus test. The Ethereum token address is distinct.
    expected_reserve_asset = bytes32.from_hexstr("fa4a180ac326e67ea289b869e3448256f6af05721f7cf934cb9901baa6b7a99d")
    from solslot_puzzles.generation_pool import verify_cash_generation_authorities
    assert pool.config().pool_puzzle_version==10
    verify_cash_generation_authorities(pool,registry=registry,statutes=statutes,sgt=gov.sgt,admitted_asset=expected_reserve_asset)
    review = built.review()
    assert review['primaryPaymentProfile']['name']=='mainnet-cash-base-usdc-v1' and review['reviewOnly']
    tips = {tip.launcher_id:tip for tip in built.operation.successors}
    async def confirm(op):
        assert await c.client.push_tx(op.bundle()) == (MempoolInclusionStatus.SUCCESS,None)
        await c.sim.farm_block()
        tips.update({t.launcher_id:t for t in op.successors})
    await confirm(built.operation)
    assert set((a['chainId'],a['token']) for a in review['primaryPaymentProfile']['sourceAssets'])=={(cid,'0x'+tok.hex()[-40:]) for cid,tok in MAINNET_STABLECOINS}
    mint_from_chain=decode_initial_economic_inner(mint.inner(),generation=mint.generation,registry_id=mint.registry_id,
                                                 governance_id=mint.governance_id,launcher_id=mint.launcher_id)
    assert mint_from_chain.inner()==mint.inner()
    native=built.authority
    parents={s.coin.name():s for s in built.operation.spends if s.coin.puzzle_hash==SINGLETON_LAUNCHER_HASH}
    def launched(launcher):
        return next(o for o in built.operation.auxiliary_outputs if o.parent_coin_info==launcher)
    admin=SingletonTip(native.authority_launcher_id,native.inner_puzzle,launched(native.authority_launcher_id),parents[native.authority_launcher_id])
    identities=tuple(AdministratorIdentityTip(i,launched(i.launcher_id),parents[i.launcher_id]) for i in native.identity_vaults)
    holdings=CurrentHoldings(gov.sgt,built.issuance.holdings,0,tips[gov.sgt.ledger_launcher_id])
    stakes=tuple(SGTInput(built.issuance.coins[i],built.issuance.outputs[i],built.issuance.eve_spend) for i in (0,1))
    daily=[keys.PrivateKey(bytes([n])*32) for n in (1,2,3)]
    for slot,rec in enumerate(c.evidence.recipients[:2]):
        coin=(await c.client.get_coin_record_by_name(rec.coin_id)).coin
        block=int((await c.client.get_coin_record_by_name(rec.launcher_id)).spent_block_index)
        tips[rec.launcher_id]=SingletonTip(rec.launcher_id,prep.custody_inner(prep.administrators[slot]),coin,await c.client.get_puzzle_and_solution(rec.launcher_id,block))
    gid=gov.sgt.governance_launcher_id
    rid=registry.launcher_id
    async def ratify(bill):
        nonlocal gov,holdings,stakes,admin,identities
        now=int(c.sim.timestamp)-1
        proposal=gov.proposal_id(bill,holdings.tree)
        request=PreparedAdministratorAction(gov.sgt.generation,native,admin,identities,tips[gid].coin.puzzle_hash,
                                           'PUBLICATION_APPROVAL',proposal,now,1)
        signed=complete_administrator_action(request,{ch.slot:daily[ch.slot].sign_msg_hash(ch.digest).to_bytes() for ch in request.challenges()})
        voters=[]
        for slot,(rec,item) in enumerate(zip(c.evidence.recipients[:2],stakes)):
            vault=tips[rec.launcher_id]
            locked=replace(item.descriptor,kind=HoldingKind.LOCKED_HOLDER,lock_id=proposal)
            digest=transition_digest(gov.sgt,item.coin,'LOCK',(locked,))
            message=signing_digest(gov.sgt.generation,vault.coin.name(),item.coin.name(),digest,now+600,network='mainnet')
            voters.append(CustodyAuthorization(item,vault,now+600,daily[slot].sign_msg_hash(message).to_bytes()[:64],network='mainnet'))
        opened=open_proposal(gov,tips[gid],registry,tips[rid],holdings,bill,admin,signed.spends,now,tuple(voters))
        await confirm(opened.operation)
        admin,identities=signed.administrator,signed.identities
        clock=opened.operation.auxiliary_outputs[0]
        birth=int((await c.client.get_coin_record_by_name(clock.name())).timestamp)
        anchor,anchored=anchor_vote(opened.governance,tips[gid],clock,birth)
        await confirm(anchor)
        close,closed=finalize_vote(anchored,tips[gid])
        c.sim.pass_time(uint64(birth+259200-int(c.sim.timestamp)))
        await c.sim.farm_block()
        await confirm(close)
        release=unlock_stakes(closed,tips[gid],opened.holdings,opened.outputs)
        await confirm(release.operation)
        gov,holdings,stakes=release.governance,release.holdings,release.outputs
        return proposal,birth
    collection=bytes32([17]*32)
    effective=int(c.sim.timestamp)+7*86400
    nav=CollectionStatute(collection,75_000_000_000,75_000_000_000,1,effective,effective+86400,1)
    nav_bill,_,_=statutes.record_change('COLLECTION',(),nav)
    nav_proposal,first=await ratify(nav_bill)
    action,gov,statutes,records=apply_statutes(gov,tips[gid],registry,tips[rid],statutes,tips[statutes.launcher_id],nav_proposal,'COLLECTION',(),nav)
    await confirm(action)
    funding=[r.coin for r in await c.client.get_coin_records_by_puzzle_hash(c.faucet.address_puzzle_hash,include_spent_coins=False)]
    assert len(funding)>=2
    rows=tuple(MintRow(coin.name(),500_000,49,500) for coin in funding[:2])
    ed=MainnetMintEdition(gov.sgt.generation,collection,*[bytes32([n]*32) for n in (20,21,22,23)],100,0,b'US-TN',rows,nav)
    as_test=TestMintEdition(*[getattr(ed,k) for k,v in TestMintEdition.__dataclass_fields__.items() if k not in ('purpose','edition_domain','bill_tag')])
    assert public_bill(ed.bill())['mainnetMint'] == {
        'purpose':'MAINNET', 'collectionId':'0x'+ed.collection.hex(),
        'editionHash':'0x'+ed.commitment.hex(), 'deedCount':2}
    assert public_bill(as_test.bill())['testMint']['purpose']=='TEST_ONLY'
    assert ed.bill()!=as_test.bill() and ed.commitment!=as_test.commitment
    with pytest.raises(ValueError,match='domain'):mint.inventories(as_test)
    edition_proposal,second=await ratify(ed.bill())
    outputs=mint.inventories(ed)
    pay=[];signatures=[]
    for coin,inventory in zip(funding,outputs):
        conditions=Program.to([[51,inventory.launcher_spend.coin.puzzle_hash,1],[51,coin.puzzle_hash,int(coin.amount)-1]])
        pay.append(standard_spend(c.faucet,coin,conditions))
        signatures.append(G2Element.from_bytes(c.faucet.sign_delegated_spend(coin,conditions,purpose='genesis')))
    args=gov,tips[gid],registry,tips[rid],mint,tips[mint.launcher_id],edition_proposal,ed,tuple(pay)
    with pytest.raises(ValueError,match='valuation'):mint_collection(*args)
    witness=MintValuationWitness(statutes,records)
    with pytest.raises(ValueError,match='valuation'):replace(witness,collections=()).program(mint,ed)
    with pytest.raises(ValueError,match='valuation'):witness.program(mint,replace(ed,valuation=replace(nav,valid_until=nav.valid_until-1)))
    op,next_gov,next_mint,items=mint_collection(*args,valuation=witness,statutes_tip=tips[statutes.launcher_id])
    signed=replace(op,aggregated_signature=AugSchemeMPL.aggregate(signatures))
    assert int(c.sim.timestamp)<effective
    # The actual mint authority must see the current statutes spend, even when supplied valid funding.
    incomplete=replace(signed,spends=tuple(s for s in signed.spends if s.coin!=tips[statutes.launcher_id].coin))
    status,error=await c.client.push_tx(incomplete.bundle())
    assert status!=MempoolInclusionStatus.SUCCESS and 'CONCURRENT' in error.name
    # Direct native evaluation also checks the exact signed record against the proven collection map.
    raw_solution = mint.mint_solution(ed, tips[gid].inner.get_tree_hash(), valuation=witness)
    action,fields = raw_solution.as_iter()
    values=list(fields.as_iter())
    wrong_record=replace(nav,valid_until=nav.valid_until-1)
    values[1]=Program.to(replace(ed,valuation=wrong_record).program())
    with pytest.raises(ValueError):
        mint.inner().run(Program.to([action,values]))
    from solslot_puzzles.generation_stable_reserve_sale import guarded_swap_witness
    from solslot_puzzles.generation_governance_reader import reconstruct_governance_successor
    from solslot_puzzles.sols_swap_v4_driver import _assert_driver_config, _swap_vault_network
    from chia.wallet.util.compute_additions import compute_additions
    _assert_driver_config(pool.config())
    assert _swap_vault_network(pool.config())=='mainnet' and pool.config().kernel_version==10
    opid=bytes32([91]*32)
    proof, guarded=guarded_swap_witness(pool=pool,pool_tip=tips[pool.launcher_id],collection_id=collection,operation=opid,governance=gov,governance_tip=tips[gid])
    checked=reconstruct_governance_successor(guarded,gov)
    assert checked.after==gov and checked.action=='UNFUNDED_FOR_RESERVE_SALE'
    assert checked.successor in compute_additions(guarded)
    status,missing_pool=await c.client.push_tx(SpendBundle([guarded],G2Element()))
    assert status!=MempoolInclusionStatus.SUCCESS and missing_pool.name=='ASSERT_ANNOUNCE_CONSUMED_FAILED'
    previous_height=c.sim.block_height
    await confirm(signed)
    mint_height=c.sim.block_height
    assert [r.coin for r in [await c.client.get_coin_record_by_name(it.coin.name()) for it in items] if not r.spent]==[it.coin for it in items]
    assert all(it.terms.network=='mainnet' and it.terms.inventory_version==6 for it in items)
    assert reconstruct_economic_successor(op.spends[2],mint).edition==ed
    replay=await c.client.push_tx(signed.bundle())
    assert replay[0]!=MempoolInclusionStatus.SUCCESS
    for source in [*sorted(MAINNET_STABLECOINS),None]:
        await confirm_purchase(c, mint, items, source)
        await c.sim.rewind(mint_height)
    await c.sim.rewind(previous_height)
    c.sim.pass_time(uint64(nav.valid_until-int(c.sim.timestamp)))
    await c.sim.farm_block()
    status,late=await c.client.push_tx(signed.bundle())
    assert status!=MempoolInclusionStatus.SUCCESS and 'BEFORE_SECONDS' in late.name
    print('Confirmed native issuance',dict(genesis=artifact.artifact_hash,proposalTimes=[first,second],issuanceHeight=int(mint_height),
        collection=collection.hex(),valuationEffective=nav.valid_after,valuationExpires=nav.valid_until,
        review=ed.commitment.hex(),issued=[x.coin.name().hex() for x in items],replay=replay[1].name,late=late.name,
        missingStatutes=error.name,bundleSha256=sha256(bytes(signed.bundle())).hexdigest()))
