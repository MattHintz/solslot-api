from types import SimpleNamespace
from hashlib import sha256
import json

from eth_account import Account
from eth_account.messages import encode_typed_data
from chia.types.blockchain_format.program import Program
from chia_rs.sized_ints import uint64
from chia_rs import AugSchemeMPL, G2Element, SpendBundle
from chia.types.mempool_inclusion_status import MempoolInclusionStatus
from solslot_api.generation_preparation import commitment
from solslot_api.generation_genesis_core import genesis_launch_funding_requests, assemble_genesis_launch
from tests.test_generation_genesis_core import standard_spend
import pytest
from solslot_api.generation_genesis_core import MainnetGenerationLaunchArtifact
from solslot_api.mainnet_genesis_public_funder import review_mainnet_genesis, verify_mainnet_genesis_receipt, inspect_funding_wallet_reply, quote_mainnet_genesis_fee
from solslot_api.mainnet_reserve_identity import PROFILE, CHIA_CAT
from solslot_api.launch_control import _source_manifest_hash
from solslot_api.genesis_store import GenesisConflict
from solslot_api.mainnet_founder_enrollment import mainnet_invitation
from solslot_api.generation_preparation import MainnetGenerationPreparation
from tests.test_generation_genesis_core import core
from tests.test_generation_genesis_launch import launch_artifact
from tests.test_generation_preparation import bind_custody, reservation
from tests.test_mainnet_founder_enrollment import h, released


def enrolled_founders(tmp_path, core):
    settings, draft, _, enrollment = released(tmp_path)
    release_path = settings.launch_source_evidence_path
    release = json.loads(release_path.read_bytes())
    manifest = release['sourceManifest']
    manifest.update(generationId=core.prep.generation_id, sourceShas=core.prep.source_commits)
    manifest['manifestHash'] = release['manifestHash'] = _source_manifest_hash(manifest)
    release_path.write_text(json.dumps(release))
    settings.deployment_generation_id = enrollment.generation_id = core.prep.generation_id
    settings.launch_source_evidence_sha256 = sha256(release_path.read_bytes()).hexdigest()
    draft.update(generationId=core.prep.generation_id, sourceShas=core.prep.source_commits,
                 releaseEvidenceHash='0x'+settings.launch_source_evidence_sha256)
    settings.mainnet_founder_enrollment_only = True
    settings.mainnet_founder_allocation_hash = core.prep.manifest_hash
    settings.mainnet_founder_allocation_path = str(tmp_path/'pinned-allocation.json')
    (tmp_path/'pinned-allocation.json').write_text(core.prep.model_dump_json(by_alias=True))
    rows = {}
    recovery = {}
    enrollment.get = lambda _: dict(ceremony_id=enrollment.generation_id, draft=draft)
    enrollment.get_invitation = lambda _, slot: rows[slot]
    enrollment.recovery_kit = lambda _, slot: recovery[slot]
    for admin in core.prep.administrators:
        slot = admin.slot
        row = dict(ceremony_id=enrollment.generation_id, slot=slot, nonce=h(133+slot),
                   created_at=10, consumed_at=80, expires_at=100, wallet_address=admin.wallet,
                   compressed_pubkey=admin.custody_owner_public_key)
        message = mainnet_invitation(settings, enrollment, row, admin.wallet)
        if slot in core.native_keys:
            digest = Program.to(('Chia Signed Message', message['message'].encode())).get_tree_hash()
            signature = bytes(AugSchemeMPL.sign(core.native_keys[slot], digest))
        else:
            signature = bytes(Account.sign_message(encode_typed_data(full_message=message), bytes([slot])*32).signature)
        rows[slot] = dict(row, enrollment_signature='0x'+signature.hex())
        recovery[slot] = dict(drillChallengeHash=admin.recovery_drill_hash, drillVerifiedAt=95,
                              offlineCopyConfirmed=True, secondDeviceConfirmed=True)
    return settings, enrollment


@pytest.mark.asyncio
@pytest.mark.parametrize('core', ['mainnet', ('mainnet',(1,)), ('mainnet',(1,2,3))], indirect=True)
async def test_review_with_public_key_and_the_same_wallets_prepared_to_receive(core, tmp_path):
    core.sim.pass_time(uint64(1000))
    await core.sim.farm_block()
    raw = launch_artifact(core).model_dump(mode='json', by_alias=True)
    for i, k in core.native_keys.items():
        raw['dailyPublicKeys'][i-1] = '0x'+bytes(k.get_g1()).hex()
    art = MainnetGenerationLaunchArtifact.model_validate(dict(raw, network='mainnet', defaultVotingSeconds=259200,
                      primaryPaymentProfile=PROFILE, reserveSettlementAsset=CHIA_CAT))
    calls = []
    async def status():
        calls.append('sync')
        return {'blockchain_state':{'sync':{'synced':True, 'sync_mode':False}}}
    read = SimpleNamespace(get_blockchain_state_primary=status,
                          get_network_info_primary=core.provider.get_network_info_primary,
                          get_coin_record_by_name_primary=core.provider.get_coin_record_by_name_primary,
                          get_puzzle_and_solution_primary=core.provider.get_puzzle_and_solution_primary)
    args = dict(preparation=core.prep,artifact=art,selected_generation=core.prep.generation_id,
                selected_preparation_hash=core.prep.manifest_hash,selected_artifact_hash=art.artifact_hash,
                acknowledgements=core.acknowledgements,funding_puzzle_reveal=bytes(core.faucet.key.puzzle),
                selected_funding_puzzle_hash='0x'+core.faucet.address_puzzle_hash.hex(),provider=read,
                issued_at=int(core.sim.timestamp)-1)
    fee = 5000 if core.native_keys else 0
    v = await review_mainnet_genesis(**args, network_fee_mojos=fee)
    assert calls==['sync','sync']
    settings, enrollment = enrolled_founders(tmp_path, core)
    fixed = args | dict(acknowledgements=None, founder_enrollment=(settings, enrollment))
    assert await review_mainnet_genesis(**fixed, network_fee_mojos=fee) == v
    with pytest.raises(ValueError, match='one source'):
        await review_mainnet_genesis(**(fixed | dict(acknowledgements=core.acknowledgements)))
    row = enrollment.get_invitation(enrollment.generation_id, 2)
    original_signature = row['enrollment_signature']
    row['enrollment_signature'] = core.acknowledgements[2]
    with pytest.raises((ValueError, GenesisConflict)):
        await review_mainnet_genesis(**fixed)
    row['enrollment_signature'] = original_signature
    raw = core.prep.model_dump(mode='json', by_alias=True)
    raw['administrators'][1]['custody'] = reservation(199)
    bind_custody(raw)
    replacement = MainnetGenerationPreparation.model_validate(raw)
    switched_artifact = MainnetGenerationLaunchArtifact.model_validate(
        art.model_dump(mode='json', by_alias=True) | dict(preparationManifest=replacement.manifest_hash))
    with pytest.raises(GenesisConflict, match='fixed destinations'):
        await review_mainnet_genesis(**(fixed | dict(preparation=replacement,
            selected_preparation_hash=replacement.manifest_hash, artifact=switched_artifact,
            selected_artifact_hash=switched_artifact.artifact_hash)))
    if fee:
        original = await review_mainnet_genesis(**args)
        assert v['fundingChangeMojos'] + fee == original['fundingChangeMojos']
        assert v['assemblyHash'] != original['assemblyHash'] and v['sgtOutputs'] == original['sgtOutputs']
        for bad in (True, -1, 2**63):
            with pytest.raises(ValueError):
                await review_mainnet_genesis(**args, network_fee_mojos=bad)
    assert v['networkFeeMojos'] == fee
    assert not v['canBroadcast'] and v['purpose']=='UNSIGNED_MAINNET_GENESIS_PREVIEW'
    assert v['defaultVotingSeconds']==259200 and v['reserveSettlementAsset']==CHIA_CAT
    assert v['supply']['total']==1_000_000 and v['supply']['distributed']==30_000
    outputs = {o['ownerPuzzleHash']:o['amount'] for o in v['sgtOutputs']}
    assert outputs=={**{a.sgt_owner_puzzle_hash:10000 for a in core.prep.administrators},core.prep.reserve_owner_puzzle_hash:970000}
    for mutation in ({'acknowledgements':{1:core.acknowledgements[1]}}, {'selected_funding_puzzle_hash':'0x'+'ab'*32},
                     {'selected_generation':'0x'+'bc'*32}, {'selected_preparation_hash':'0x'+'ab'*32},
                     {'selected_artifact_hash':'0x'+'ce'*32},{'funding_puzzle_reveal':bytes(Program.to(1))}):
        with pytest.raises(ValueError):await review_mainnet_genesis(**(args|mutation))
    from solslot_api.mainnet_genesis_consent import launch_message, inspect_launch_signatures
    from eth_account import Account
    from eth_account.messages import encode_typed_data
    consent = dict(preparation=core.prep, review=v, review_digest=commitment(v),
                   release_digest='0x'+'72'*32, now=args['issued_at']+1)
    votes = {}
    for slot in (1,2,3):
        msg = launch_message(**consent, slot=slot)
        if slot in core.native_keys:
            digest = bytes(Program.to(('Chia Signed Message',msg['message'].encode())).get_tree_hash())
            votes[slot] = '0x'+bytes(AugSchemeMPL.sign(core.native_keys[slot],digest)).hex()
        else:
            assert msg['domain']['chainId']==8453 and msg['message']['totalSGT']==1000000
            votes[slot] = '0x'+bytes(Account.sign_message(encode_typed_data(full_message=msg),bytes([slot])*32).signature).hex()
    for slots in ((1,2),(1,3),(1,2,3)):
        result=inspect_launch_signatures(signatures={i:votes[i] for i in slots},**consent)
        assert result['approvedSlots']==list(slots) and not result['canBroadcast']
    for bad in ({2:votes[2],3:votes[3]}, {1:votes[1]}, {1:votes[2],2:votes[1]}, {True:votes[1],2:votes[2]}):
        with pytest.raises(ValueError):inspect_launch_signatures(signatures=bad,**consent)
    for invalid in ({'release_digest':'0x'+'39'*32}, {'now':v['validUntil']},
                    {'review':v|{'networkFeeMojos':fee+1},'review_digest':commitment(v|{'networkFeeMojos':fee+1})}):
        with pytest.raises(ValueError):inspect_launch_signatures(**(consent|invalid),signatures=votes)
    # No network. Submit to the in-memory Chia simulator with this fixture's disposable key.
    receipt_args = dict(review=v, selected_review_digest=commitment(v), provider=read)
    assert len(v['fundingInputs']) == 8
    assert {c['coinId'] for c in v['sgtOutputs']}.issubset(v['expectedOutputs'])
    with pytest.raises(ValueError):
        await verify_mainnet_genesis_receipt(**receipt_args)
    with pytest.raises(ValueError):
        await verify_mainnet_genesis_receipt(**(receipt_args|{'review':v|{'expectedOutputs':[]}}))
    coins = dict(core.funding, pool=next(c for c in core.parents if '0x'+c.name().hex()==core.prep.coordinates['pool'].funding_coin_id))
    build_args = dict(preparation=core.prep, artifact=art, evidence=core.evidence,
                      trusted_preparation_hash=core.prep.manifest_hash, trusted_artifact_hash=art.artifact_hash,
                      consent_issued_at=args['issued_at'], network_fee_mojos=fee)
    requests = genesis_launch_funding_requests(**build_args, funding_coins=coins)
    signatures = [G2Element.from_bytes(core.faucet.sign_delegated_spend(r.coin, r.conditions, purpose='genesis')) for r in requests]
    built = assemble_genesis_launch(**build_args, funding_spends={r.name:standard_spend(core.faucet,r.coin,r.conditions) for r in requests},
                                    aggregated_signature=AugSchemeMPL.aggregate(signatures))
    bundle = built.operation.bundle()
    wallet_args = dict(review=v, selected_review_digest=commitment(v), bundle_bytes=bytes(bundle),
                       mainnet_height=9_000_000, now=args['issued_at']+1)
    reply = inspect_funding_wallet_reply(**wallet_args)
    assert reply['transactionId'] == '0x'+bundle.name().hex() and not reply['canBroadcast']
    assert reply['consensusCost'] > 0
    from solslot_api.mainnet_genesis_public_funder import prepare_sage_funding_request, inspect_sage_funding_signature
    sage_selection = dict(**fixed, network_fee_mojos=fee, selected_review_digest=commitment(v),
                          release_digest=consent['release_digest'], signed_consents=votes, now=consent['now'])
    wc, original_spends = await prepare_sage_funding_request(**sage_selection)
    assert wc['chainId'] == 'chia:mainnet' and wc['request']['method'] == 'chip0002_signCoinSpends'
    assert wc['request']['params']['partialSign'] is False
    wire_spends = wc['request']['params']['coinSpends']
    assert len(wire_spends) == len(bundle.coin_spends)
    assert all(type(w['coin']['amount']) is str for w in wire_spends)
    assert [{**w,'coin':{**w['coin'],'amount':int(w['coin']['amount'])}} for w in wire_spends] == [s.to_json_dict() for s in bundle.coin_spends]
    assert original_spends == bytes(SpendBundle(bundle.coin_spends, G2Element()))
    response_selection = {k:v for k,v in wallet_args.items() if k != 'bundle_bytes'}
    raw_signature = bytes(bundle.aggregated_signature).hex()
    for rpc_result in (raw_signature, '0x'+raw_signature):
        check, raw_signed = inspect_sage_funding_signature(**response_selection, sage_result=rpc_result, unsigned_bytes=original_spends)
        assert check == reply and raw_signed == bytes(bundle)
    for wrong in ({'signature':raw_signature}, '0x00', bytes(G2Element()).hex()):
        with pytest.raises(ValueError):
            inspect_sage_funding_signature(**response_selection, sage_result=wrong, unsigned_bytes=original_spends)
    with pytest.raises(ValueError):
        await prepare_sage_funding_request(**(sage_selection|{'signed_consents':{1:votes[1]}}))
    with pytest.raises(ValueError):
        inspect_sage_funding_signature(**response_selection, sage_result=raw_signature, unsigned_bytes=bytes(bundle))
    import solslot_api.protocol_admission as admission
    from unittest.mock import patch
    fee_reads=[]
    async def estimate(*, cost, target_times, require_primary):
        assert require_primary
        fee_reads.append(cost)
        return {'peak_height':9000000,'last_peak_timestamp':args['issued_at']+1,'node_time_utc':args['issued_at']+1,
                'mempool_size':0, 'mempool_max_size':11_000_000_000, 'full_node_synced':True,
                'target_times':target_times, 'estimates':[5000,6000][:len(target_times)]}
    read.get_fee_estimate=estimate
    quote_args=dict(review=v, selected_review_digest=commitment(v), provider=read,
                    unsigned_bytes=bytes(SpendBundle(bundle.coin_spends, G2Element())))
    with patch.object(admission, 'time', SimpleNamespace(time=lambda:args['issued_at']+1)):
        quoted=await quote_mainnet_genesis_fee(**quote_args)
    assert len(fee_reads)==2 and fee_reads[-1]==quoted['cost'] > 0
    assert quoted['standardMojos']==5000 and quoted['priorityMojos']==6000 and quoted['reviewedFeeMojos']==fee
    with pytest.raises(ValueError):
        await quote_mainnet_genesis_fee(**(quote_args|{'unsigned_bytes':bytes(bundle)}))
    for invalid in ({'now':v['validUntil']}, {'review':v|{'assemblyHash':'0x'+'ab'*32}},
                    {'mainnet_height':False}, {'bundle_bytes':bytes(SpendBundle(bundle.coin_spends, G2Element()))},
                    {'bundle_bytes':bytes(SpendBundle(bundle.coin_spends[:-1],bundle.aggregated_signature))},
                    {'bundle_bytes':bytes(SpendBundle(bundle.coin_spends,AugSchemeMPL.sign(AugSchemeMPL.key_gen(bytes([9])*32), b'other intent')))}):
        with pytest.raises(ValueError):
            inspect_funding_wallet_reply(**wallet_args|invalid)
    result, err = await core.client.push_tx(bundle)
    assert (result, err) == (MempoolInclusionStatus.SUCCESS, None)
    with pytest.raises(ValueError):
        await verify_mainnet_genesis_receipt(**receipt_args)
    await core.sim.farm_block()
    receipt = await verify_mainnet_genesis_receipt(**receipt_args)
    assert receipt['confirmedHeight'] == core.sim.block_height
    assert receipt['fundingCoinsSpent'] == 8 and receipt['sgtOutputs'] == v['sgtOutputs']
    assert receipt['initialOutputsConfirmed'] == len(v['expectedOutputs'])
    assert await verify_mainnet_genesis_receipt(**receipt_args) == receipt
    async def wrong_height(name):
        row = await core.provider.get_coin_record_by_name_primary(name)
        if name==v['sgtOutputs'][1]['coinId']:
            row['confirmed_block_index'] += 1
        return row
    read.get_coin_record_by_name_primary = wrong_height
    with pytest.raises(ValueError, match='settle together'):
        await verify_mainnet_genesis_receipt(**receipt_args)
    async def no_sync():
        return {'blockchain_state':{'sync':{'synced':False,'sync_mode':True}}}
    read.get_blockchain_state_primary=no_sync
    with pytest.raises(ValueError,match='synced'):
        await review_mainnet_genesis(**args)


@pytest.mark.asyncio
@pytest.mark.parametrize('core', [('mainnet', (2,))], indirect=True)
async def test_supplemental_fee_preserves_genesis_outputs_and_requires_both_spends(core, tmp_path):
    from solslot_api.mainnet_genesis_public_funder import _review_and_unsigned

    core.sim.pass_time(uint64(1000))
    await core.sim.farm_block(core.faucet.address_puzzle_hash)
    candidates = await core.client.get_coin_records_by_puzzle_hash(core.faucet.address_puzzle_hash)
    coin = next(record.coin for record in candidates if not record.spent and record.coin.amount > 100_000_000)
    fee_id = '0x' + coin.name().hex()
    raw = launch_artifact(core).model_dump(mode='json', by_alias=True)
    raw['dailyPublicKeys'][1] = '0x' + bytes(core.native_keys[2].get_g1()).hex()
    artifact = MainnetGenerationLaunchArtifact.model_validate(dict(raw, network='mainnet',
        defaultVotingSeconds=259200, primaryPaymentProfile=PROFILE, reserveSettlementAsset=CHIA_CAT))
    async def status():
        return {'blockchain_state': {'sync': {'synced': True, 'sync_mode': False}}}
    provider = SimpleNamespace(get_blockchain_state_primary=status,
        get_network_info_primary=core.provider.get_network_info_primary,
        get_coin_record_by_name_primary=core.provider.get_coin_record_by_name_primary,
        get_puzzle_and_solution_primary=core.provider.get_puzzle_and_solution_primary)
    args = dict(preparation=core.prep, artifact=artifact, selected_generation=core.prep.generation_id,
        selected_preparation_hash=core.prep.manifest_hash, selected_artifact_hash=artifact.artifact_hash,
        founder_enrollment=enrolled_founders(tmp_path, core), funding_puzzle_reveal=bytes(core.faucet.key.puzzle),
        selected_funding_puzzle_hash='0x'+core.faucet.address_puzzle_hash.hex(), provider=provider,
        issued_at=int(core.sim.timestamp)-1)
    initial, _ = await _review_and_unsigned(**args)
    fee = 75_000_000
    with pytest.raises(ValueError, match='Insufficient'):
        await _review_and_unsigned(**args, network_fee_mojos=fee)
    chosen, bundle_bytes = await _review_and_unsigned(**args, network_fee_mojos=fee, fee_funding_coin_id=fee_id)
    assert chosen['sgtOutputs'] == initial['sgtOutputs']
    assert set(chosen['fundingInputs']) == set(initial['fundingInputs']) | {fee_id}
    assert chosen['fundingChangeMojos'] == initial['fundingChangeMojos'] + coin.amount - fee
    unsigned = SpendBundle.from_bytes(bundle_bytes)

    def select_bundle(with_base, with_fee):
        spends = []
        signatures = []
        for spend in unsigned.coin_spends:
            sponsor = spend.coin == coin
            if not (with_fee if sponsor else with_base):
                continue
            spends.append(spend)
            if spend.coin.puzzle_hash == core.faucet.address_puzzle_hash:
                conditions = Program.from_bytes(bytes(spend.solution)).rest().first().rest()
                signatures.append(G2Element.from_bytes(core.faucet.sign_delegated_spend(
                    spend.coin, conditions, purpose='genesis')))
        return SpendBundle(spends, AugSchemeMPL.aggregate(signatures))

    for parts in ((True, False), (False, True)):
        assert (await core.client.push_tx(select_bundle(*parts)))[0] != MempoolInclusionStatus.SUCCESS
    signed = select_bundle(True, True)
    assert inspect_funding_wallet_reply(review=chosen, selected_review_digest=commitment(chosen),
        bundle_bytes=bytes(signed), mainnet_height=9_000_000, now=args['issued_at']+1)['consensusCost'] > 0
    assert await core.client.push_tx(signed) == (MempoolInclusionStatus.SUCCESS, None)
    await core.sim.farm_block()
    receipt = await verify_mainnet_genesis_receipt(review=chosen, selected_review_digest=commitment(chosen), provider=provider)
    assert receipt['fundingCoinsSpent'] == 9 and receipt['sgtOutputs'] == initial['sgtOutputs']
