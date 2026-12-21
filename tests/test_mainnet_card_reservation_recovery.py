"""Local mainnet-domain Chia spends, synthetic validator keys, isolated journals and a model primary."""
import hashlib
from dataclasses import replace
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

import pytest
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.wallet.lineage_proof import LineageProof
from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_MOD, lineage_proof_for_coinsol
from chia_rs import AugSchemeMPL, Coin, G2Element, SpendBundle
from solslot_puzzles.eip712_helpers import MAINNET_GENESIS_CHALLENGE
from solslot_puzzles.generation_mint import GenerationMint
from solslot_puzzles.generation_primary_inventory import batch_bindings
from solslot_puzzles.payment_artifacts_v3 import STRIPE_PAYMENT_PROVIDER_ID
from solslot_puzzles.stripe_settlement_v1_driver import make_inventory_available_inner, build_inventory_reservation_spend, build_inventory_release_spend

from solslot_api import mainnet_card_reservation as guard
from solslot_api.generation_admission import GenerationAdmission, RosterSnapshot
from solslot_api.inventory_recovery import hx, timeout_items
from solslot_api.inventory_timeout_submission import advance_inventory_timeout
from solslot_api.mainnet_card_reconciliation import journal_roles
from solslot_api.payment_purchase_store import PaymentPurchaseStore, PaymentPurchaseConflict
from solslot_api.protocol_funding_store import ProtocolFundingStore
from solslot_api.vault_card_basket import funding_roles
from solslot_api.vault_card_native import VaultCardNative, VaultCardRelease
from solslot_api.vault_card_settlement import current_card_artifact, card_return_binding
from solslot_api.vault_card_store import VaultCardStore
from solslot_api.vault_stripe_protection import ReturnSubmitter, reservations, bound
from .test_inventory_timeout_recovery import Node, record
from .test_mainnet_card_validator_reader import make_order
from .test_vault_card_mainnet_consensus import WHEN, digest, originals, signed_spends


@pytest.fixture
def run(tmp_path,monkeypatch):
    order = make_order()
    keys = [AugSchemeMPL.key_gen(digest("private-" + str(i))) for i in range(3)]
    pubs = tuple(bytes(k.get_g1()) for k in keys)
    generation = bytes.fromhex(order.generation_id[2:])
    params = batch_bindings(generation=generation,pool_id=digest('pool'),statutes_id=digest('statutes'),
        sgt=NS(generation=generation,program=lambda:Program.to([digest('sgt')])),treasury=digest('technology'),pool_kernel_version=10)
    source = originals(keys, 2)
    returns, reserves, descriptors = [], [], []
    node = Node()
    node.network = 'mainnet'
    node.height = 10_000_000
    node.time = WHEN
    async def block(digest_):
        return dict(success=True, block_record=dict(height=node.height,header_hash=digest_,timestamp=node.time))
    node.get_block_record = block
    node.get_mempool_items_by_coin_name=AsyncMock(return_value=[])
    for d in source:
        terms = replace(d.terms, inventory_version=6,generation_batch_bindings=bytes(params),provider_id=STRIPE_PAYMENT_PROVIDER_ID)
        original = Coin(terms.deed_launcher_id,SINGLETON_MOD.curry(d.struct,make_inventory_available_inner(terms)).get_tree_hash(),1)
        lin = list(Program.from_bytes(bytes(d.transition.spend.solution)).at('f').as_iter())
        tr = build_inventory_reservation_spend(available_coin=original,deed_singleton_struct=d.struct,terms=terms,
            reservation=d.transition.reservation,lineage_proof=LineageProof(parent_name=lin[0].as_atom(),amount=1),signer_indices=(0,1))
        release = build_inventory_release_spend(reserved_coin=tr.reserved_coin,deed_singleton_struct=d.struct,terms=terms,
            reservation=d.transition.reservation,lineage_proof=lineage_proof_for_coinsol(tr.spend),timed_out=True)
        reserves.append(tr)
        returns.append(release)
        descriptors.append(dict(deed_launcher_id=hx(terms.deed_launcher_id),available_coin_id=hx(original.name()),
            reserved_coin_id=hx(tr.reserved_coin.name()),reserved_puzzle_hash=hx(tr.reserved_coin.puzzle_hash),
            expires_at=d.purchase.quote_expires_at, signer_indices=(0,1),signature=hx(signed_spends([tr.spend],keys,'mainnet')[0].aggregated_signature)))
        node.records[hx(original.name())]=record(original,100,101)
        node.records[hx(tr.reserved_coin.name())]=record(tr.reserved_coin,101)
        node.spends[(hx(original.name()),101)]=tr.spend.to_json_dict()
    order=replace(order, original_coin_ids=tuple(d['available_coin_id'] for d in descriptors),
                  reserved_coin_ids=tuple(d['reserved_coin_id'] for d in descriptors), primary_proceeds_puzzle_hash=hx(digest('primary proceeds')),
                  session_id=None,payment_intent_id=None,session_expires_at=None)
    scope=VaultCardRelease(schemaVersion='solslot.vault-card-release.v2',network='mainnet',mode='live',accountId=order.account_id,
        generationId=order.generation_id,generationAnchorHash=order.generation_anchor_hash,technologyFeePuzzleHash=order.technology_fee_puzzle_hash,
        primaryProceedsPuzzleHash=order.primary_proceeds_puzzle_hash,collectionId=order.collection_id,editionId=hx(digest('edition')),
        metadataRoot=hx(digest('metadata')),vaultLauncherId=order.vault_launcher_id,deedLauncherIds=order.deed_launcher_ids,
        originalCoinIds=order.original_coin_ids,authorizationNonce=hx(digest('authorization')),batchNonce=hx(digest('reader nonce')),
        signerIndices=(0,1),validFrom=WHEN,expiresAt=order.expires_at,credentialPolicyVersion=2,
        maximumFeePerStageMojos=order.maximum_fee_per_stage_mojos,maximumTotalFeeMojos=order.maximum_total_fee_mojos)
    scope_path=tmp_path/'release.json'
    scope_path.write_text(scope.model_dump_json(by_alias=True))
    scope_path.chmod(0o600)
    order=replace(order,release_id=hx(hashlib.sha256(scope_path.read_bytes()).digest()))
    base=tmp_path/'stripe-card-mainnet'/'generations'/order.generation_id[2:]
    base.mkdir(parents=True)
    s=NS(network='mainnet',stripe_mode='live',runtime_environment='production',vault_card_delivery_enabled=True,
         mainnet_card_reconciliation_only=False,alpha_writes_enabled=False,minting_enabled=False,stripe_settlement_enabled=False,
         protocol_fee_funding_enabled=False,stripe_delivery_worker_enabled=False,zkpassport_policy_version=2,zkpassport_validator_threshold=2,
         zkpassport_validator_urls=["https://v0.invalid","https://v1.invalid","https://v2.invalid"],zkpassport_validator_pubkeys=[hx(k) for k in pubs],stripe_account_id=order.account_id,generation_preparation_path='/synthetic/preparation',
         generation_preparation_hash=hx(digest('preparation')),generation_chain_anchor_path='/synthetic/anchor',vault_card_release_file=str(scope_path),
         vault_card_release_sha256=order.release_id,generation_chain_anchor_hash=order.generation_anchor_hash,deployment_generation_id=order.generation_id,
         payment_purchase_db_path=str(base/'orders.sqlite3'),stripe_delivery_db_path=str(base/'delivery.sqlite3'))
    mint=GenerationMint(generation=digest('production generation'),registry_id=digest('registry'),governance_id=digest('governance'),
        launcher_id=digest('issuer'),component_id=digest('component'),pool_id=digest('pool'),treasury_puzzle_hash=digest('technology'),
        protocol_puzzle_hash=digest('primary proceeds'),validator_pubkeys=pubs,provider_id=STRIPE_PAYMENT_PROVIDER_ID,
        primary_batch_bindings=params,inventory_version=6)
    anchor=NS(issuance=NS(generation=mint.generation),economic_components=[mint])
    # Supply the observed external genesis / deployment files at the read boundary. The
    # original scope file, order, two signed reservation spends and fee journal are real.
    monkeypatch.setattr(guard,'verified_read_anchor',lambda settings,expected: anchor if expected is anchor else None)
    monkeypatch.setattr(guard,'read_generation_preparation',lambda settings,include_mainnet: NS(generation_id=order.generation_id,source_commits={'keyOfSolomon':'a'*40}))
    provider=NS(primary=node,get_blockchain_state_primary=node.get_blockchain_state,
        get_network_info_primary=AsyncMock(return_value=dict(network_name='mainnet',network_prefix='xch',
                                                    genesis_challenge=MAINNET_GENESIS_CHALLENGE.hex())))
    admission=GenerationAdmission(s,anchor,provider,clock=lambda: 0.)
    admission.evidence=object()
    admission.snapshot=RosterSnapshot(admission.deployment,(),admission.clock())
    with guard.original_card_journals(s,admission):
        store=PaymentPurchaseStore(s.payment_purchase_db_path)
        VaultCardStore(store.path).save(order)
        VaultCardNative.retain(store,NS(order=order,vault=NS(stamp_coin_id=digest('stamp'),bridge_coin_id=digest('bridge'),stamp_height=98)),WHEN)
        bundle=signed_spends([tr.spend for tr in reserves],keys,'mainnet')[0]
        till=Program.to(1)
        fee=Coin(digest('reserve fee'),till.get_tree_hash(),100)
        def pay(coin, amount, to=None):
            return make_spend(coin,till,Program.to([[51,to or till.get_tree_hash(),int(coin.amount)-amount],[52,amount]]))
        funded=SpendBundle.aggregate([bundle,SpendBundle([pay(fee,10)],G2Element())])
        store.record_inventory_batch_prepared(order.purchase_id,items=tuple(descriptors),bundle=bundle.to_json_dict())
        store.record_inventory_submitted(order.purchase_id,bundle_id=hx(funded.name()),mempool_observed_at='synthetic')
        store.record_inventory_confirmed(order.purchase_id,confirmation_height=101)
        funds=ProtocolFundingStore(str(base/'funding.sqlite3'))
        funds.reserve('mainnet',hx(bundle.name()),dict(feeTill=hx(till.get_tree_hash()),purpose=None,backingMojos=0),
                      dict(spendBundle=funded.to_json_dict(),spendBundleId=hx(funded.name()),feeMojos='10',backingMojos='0',
                           protocolSpendBundle=bundle.to_json_dict(),feeCoinId=hx(fee.name())))
        worker=NS(settings=s,store=NS(path=s.stripe_delivery_db_path),provider=provider,
                  faucet=NS(address_hex=hx(till.get_tree_hash()),address_puzzle_hash=till.get_tree_hash()),
                  submitter=NS(funding_store=funds,policy=NS(maximum_mojos=20)))
        coins={role:Coin(digest(role),till.get_tree_hash(),100) for role in funding_roles(bound(order))}
        funds.cards.allocate(bound(order),hx(till.get_tree_hash()),20,coins,[tr.reserved_coin for tr in reserves])
        try:
            yield NS(**locals())
        finally:
            funds.close()


@pytest.mark.asyncio
async def test_verified_mainnet_precharge_and_replayed_expired_pair(run):
    c=run
    assert len(await reservations(c.worker,c.order,WHEN))==2
    c.node.time=c.order.expires_at
    for tr, release in zip(c.reserves,c.returns,strict=True):
        c.node.records[hx(tr.reserved_coin.name())] = record(tr.reserved_coin,101,104)
        c.node.records[hx(release.next_coin.name())] = record(release.next_coin,104)
        c.node.spends[(hx(tr.reserved_coin.name()),104)] = release.spend.to_json_dict()
    c.funds.cards.transition(c.order.purchase_id,None,{'ALLOCATED'},'UNPAID_RETURNING')
    row=c.funds.cards.get(c.order.purchase_id)
    binding=card_return_binding(c.order,current_card_artifact(c.s,c.order),'production-alpha')
    options=dict(store=c.store,node=c.node,submitter=ReturnSubmitter(c.worker,row),purchase_id=c.order.purchase_id,
                 network='mainnet',release_binding=binding,authorize=lambda:None)
    result=await advance_inventory_timeout(**options)
    assert result['state']=='RELEASED'
    assert [r['availableCoinId'] for r in result['releaseEvidence']['items']] == [hx(r.next_coin.name()) for r in c.returns]
    assert (await advance_inventory_timeout(**options))['releaseEvidence']==result['releaseEvidence']
    with pytest.raises(PaymentPurchaseConflict,match='original private card return'):
        await advance_inventory_timeout(**(options|dict(submitter=NS())))
    with pytest.raises(PaymentPurchaseConflict,match='original fee allocation'):
        await advance_inventory_timeout(**(options|dict(release_binding=binding|dict(environment='staging-alpha'))))
    assert not c.store.inventory_timeout_operations(c.order.purchase_id)


@pytest.mark.asyncio
async def test_changed_genesis_freshness_and_bank_profile_rejected(run):
    c=run
    c.provider.get_network_info_primary.return_value['genesis_challenge']='00'*32
    with pytest.raises(ValueError,match='genesis'):
        await reservations(c.worker,c.order,WHEN)
    c.provider.get_network_info_primary.return_value['genesis_challenge']=MAINNET_GENESIS_CHALLENGE.hex()
    c.s.mainnet_card_reconciliation_only=True
    with pytest.raises(PaymentPurchaseConflict,match='separate exact-order'):
        await reservations(c.worker,c.order,WHEN)
    c.s.mainnet_card_reconciliation_only=False
    c.admission.evidence=None
    with pytest.raises(PaymentPurchaseConflict,match='generation evidence'):
        await reservations(c.worker,c.order,WHEN)


@pytest.mark.asyncio
@pytest.mark.parametrize("redirect_change", [False, True])
async def test_exact_mainnet_timeout_dispatch_or_fail_before_push(run, redirect_change):
    import asyncio
    from solslot_api.protocol_submission import PreparedProtocolBundle
    c = run
    c.funds.cards.transition(c.order.purchase_id, None, {'ALLOCATED'}, 'UNPAID_RETURNING')
    row = c.funds.cards.get(c.order.purchase_id)
    c.worker.submitter.funding_guard = asyncio.Lock()
    pushes = []
    async def primary_submit(prepared, *, before_push):
        await before_push()
        pushes.append(prepared["spendBundleId"])
        return dict(spendBundleId=prepared["spendBundleId"], feeCoinId=prepared["feeCoinId"])
    c.worker.submitter.reconcile_reserved = primary_submit
    for i, release in enumerate(c.returns):
        role = f'return_{i}'
        coin = row['coins'][role]
        protocol = SpendBundle([release.spend], G2Element())
        funded = SpendBundle.aggregate([protocol, SpendBundle([c.pay(coin, 2, digest('elsewhere') if redirect_change and i == 0 else None)], G2Element())])
        c.funds.cards.save_stage(c.order.purchase_id, role, protocol, PreparedProtocolBundle(funded, 2,hx(coin.name())))
    options = dict(store=c.store, node=c.node, submitter=ReturnSubmitter(c.worker, row),
                   purchase_id=c.order.purchase_id, network="mainnet",
                   release_binding=card_return_binding(c.order,current_card_artifact(c.s,c.order),"production-alpha"),
                   authorize=lambda: None)
    c.node.time=c.order.expires_at - 1
    with pytest.raises(PaymentPurchaseConflict,match="not expired"):
        await advance_inventory_timeout(**options)
    assert not pushes
    c.node.time=c.order.expires_at
    if redirect_change:
        with pytest.raises(PaymentPurchaseConflict,match="output or fee change"):
            await advance_inventory_timeout(**options)
        assert not pushes
        return
    first = await advance_inventory_timeout(**options)
    assert first["state"] == "RECOVERY_PENDING" and len(set(pushes)) == 2
    retry = await advance_inventory_timeout(**options)
    assert retry == first and pushes[:2] == pushes[2:]
    assert c.store.get(c.order.purchase_id).inventory_state == "CONFIRMED"
    for tr, release in zip(c.reserves,c.returns,strict=True):
        c.node.records[hx(tr.reserved_coin.name())] = record(tr.reserved_coin,101,104)
        c.node.records[hx(release.next_coin.name())] = record(release.next_coin,104)
        c.node.spends[(hx(tr.reserved_coin.name()),104)] = release.spend.to_json_dict()
    assert (await advance_inventory_timeout(**options))["state"] == "RELEASED"
    assert (await advance_inventory_timeout(**options))["state"] == "RELEASED"
    assert len(pushes) == 4


@pytest.mark.asyncio
async def test_redemption_rejects_live_reservation_and_returned_inventory(run):
    from solslot_api.generation_coin_evidence import read_confirmed_coin
    from solslot_api.generation_redemption_placement import require_placement

    async def read(identity):
        return read_confirmed_coin(run.node.records[hx(identity)], identity)

    async def spend(identity, height):
        return run.node.spends[identity, height]

    provider = NS(get_puzzle_and_solution_primary=spend)
    tr, release = run.reserves[-1], run.returns[-1]
    item = NS(coin=tr.spend.coin, terms=run.terms, inner=make_inventory_available_inner(run.terms))
    with pytest.raises(ValueError, match='pending deed reservation'):
        await require_placement(item, provider, read)
    run.node.records[hx(tr.reserved_coin.name())] = record(tr.reserved_coin, 101, 104)
    run.node.records[hx(release.next_coin.name())] = record(release.next_coin, 104)
    run.node.spends[(hx(tr.reserved_coin.name()), 104)] = release.spend.to_json_dict()
    with pytest.raises(ValueError, match='unsold inventory'):
        await require_placement(item, provider, read)
