"""Prepare a non-spendable review from public mainnet records and the funding wallet’s public puzzle.

The caller supplies operator-selected digests and a read-only node. No private
keys, signing client, wallet connection or broadcast path belong in this module.
"""
import asyncio
from copy import deepcopy

from chia.types.blockchain_format.program import Program
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import MOD

from chia_rs import Coin, G1Element, G2Element
from chia_rs.sized_bytes import bytes32
from .generation_genesis_core import MainnetGenerationLaunchArtifact
from .generation_launch import assemble_with_public_funding_puzzle, unsigned_launch_hash
from .generation_preparation import MainnetGenerationPreparation, commitment
from .mainnet_reserve_identity import CHIA_CAT, PROFILE
from .native_admin_identity import checked_digest, check_primary_network

_STANDARD_P2 = bytes(MOD)


async def review_mainnet_genesis(**selection):
    review, _ = await _review_and_unsigned(**selection)
    return review


async def _review_and_unsigned(*, preparation, artifact, selected_generation,
                                 selected_preparation_hash, selected_artifact_hash,
                                 funding_puzzle_reveal, selected_funding_puzzle_hash, provider, issued_at,
                                 acknowledgements=None, network_fee_mojos=0, founder_enrollment=None,
                                 fee_funding_coin_id=None):
    if type(preparation) is not MainnetGenerationPreparation or type(artifact) is not MainnetGenerationLaunchArtifact:
        raise ValueError('mainnet preparation and launch artifact are required')
    prep = MainnetGenerationPreparation.model_validate_json(preparation.model_dump_json(by_alias=True))
    art = MainnetGenerationLaunchArtifact.model_validate_json(artifact.model_dump_json(by_alias=True))
    if (prep.generation_id != selected_generation or art.generation_id != selected_generation
            or prep.manifest_hash != selected_preparation_hash or art.preparation_manifest != selected_preparation_hash
            or art.artifact_hash != selected_artifact_hash or art.primary_payment_profile != PROFILE
            or art.reserve_settlement_asset != CHIA_CAT):
        raise ValueError('review differs from the selected production release or reserve asset')
    if type(funding_puzzle_reveal) is not bytes or not 0 < len(funding_puzzle_reveal) <= 4096:
        raise ValueError('expected a public standard Chia wallet puzzle')
    puzzle = Program.from_bytes(funding_puzzle_reveal)
    mod, args = puzzle.uncurry()
    parts = tuple(args.as_iter())
    if bytes(mod) != _STANDARD_P2 or len(parts) != 1 or parts[0].atom is None:
        raise ValueError('expected a standard Chia funding coin')
    pk = G1Element.from_bytes(parts[0].atom)
    if pk == G1Element() or bytes(Program.from_bytes(_STANDARD_P2).curry(pk)) != funding_puzzle_reveal:
        raise ValueError('invalid public funding puzzle')
    if type(issued_at) is not int or issued_at <= 0:
        raise ValueError('invalid review time')
    funder = bytes32.from_hexstr(selected_funding_puzzle_hash)
    if puzzle.get_tree_hash() != funder:
        raise ValueError('funding puzzle differs from the selected wallet')
    if (acknowledgements is None) == (founder_enrollment is None):
        raise ValueError('Select one source of receiving vault evidence')
    if fee_funding_coin_id is not None:
        checked_digest(fee_funding_coin_id)
    await check_primary_network(provider, 'mainnet')
    built, _, inputs = await assemble_with_public_funding_puzzle(prep, art, acknowledgements, provider, puzzle,
        funder, issued_at, network_fee_mojos=network_fee_mojos, founder_enrollment=founder_enrollment,
        fee_funding_coin_id=fee_funding_coin_id)
    await check_primary_network(provider, 'mainnet')
    if built.operation.aggregated_signature != G2Element() or not built.complete_assembly:
        raise ValueError('expected a complete unsigned mainnet assembly')
    result = built.review()
    bundle = built.operation.bundle()
    input_ids = {coin.name() for coin in inputs.values()}
    change = [coin for coin in bundle.additions() if coin.parent_coin_info in input_ids and coin.puzzle_hash == funder]
    outputs = [state.coin for state in built.operation.successors] + list(built.operation.auxiliary_outputs) + change
    review = {'purpose':'UNSIGNED_MAINNET_GENESIS_PREVIEW', 'canBroadcast':False,
            'fundingPuzzleHash':'0x'+funder.hex(), 'assemblyHash':'0x'+built.operation.commitment.hex(),
            'generationId':result['generationId'], 'preparationManifest':result['preparationManifest'],
            'artifactHash':result['artifactHash'], 'network':result['network'], 'sgtOutputs':result['sgtOutputs'],
            'validFrom':issued_at, 'validUntil':issued_at+86400,
            'fundingInputs':sorted('0x'+coin.name().hex() for coin in inputs.values()),
            'expectedOutputs':sorted('0x'+coin.name().hex() for coin in outputs),
            'networkFeeMojos':network_fee_mojos,'fundingChangeMojos':sum(c.amount for c in change),
            'supply':result['supply'], 'sgtTailHash':result['sgtTailHash'],
            'defaultVotingSeconds':result['defaultVotingSeconds'], 'reserveSettlementAsset':art.reserve_settlement_asset}
    if fee_funding_coin_id is not None:
        review['networkFeeFundingCoin'] = fee_funding_coin_id
    return review, bytes(bundle)


async def verify_mainnet_genesis_receipt(*, review, selected_review_digest, provider):
    """Re-read the selected funding inputs and all published outputs, including the four SGT coins.

    This is a historical issuance receipt. A later spend of a child's coin is legitimate
    and does not erase its original block. A receipt makes no assertion about today's balances.
    """
    doc = deepcopy(review)
    if (checked_digest(selected_review_digest) != commitment(doc)
            or doc.get('purpose') != 'UNSIGNED_MAINNET_GENESIS_PREVIEW' or doc.get('network') != 'mainnet'):
        raise ValueError('Expected the independently selected mainnet genesis review')
    inputs, outputs = doc['fundingInputs'], doc['expectedOutputs']
    sgt = doc['sgtOutputs']
    fee_input = doc.get('networkFeeFundingCoin')
    if (len(inputs) != (9 if fee_input is not None else 8)
            or (fee_input is not None and (fee_input not in inputs or doc['networkFeeMojos'] <= 0))
            or not 4 <= len(outputs) <= 128 or len(sgt) != 4
            or sorted(c['amount'] for c in sgt) != [10000, 10000, 10000, 970000]
            or len({c['coinId'] for c in sgt}) != 4
            or not {c['coinId'] for c in sgt}.issubset(outputs)
            or len(set(inputs + outputs)) != len(inputs) + len(outputs)):
        raise ValueError('Incomplete or duplicated genesis coin set')
    input_set = set(inputs)
    all_ids = tuple(checked_digest(i) for i in inputs + outputs)
    sgt_by_id = {c['coinId']:c for c in sgt}
    async def sample():
        semaphore = asyncio.Semaphore(8)
        async def read(coin_id):
            async with semaphore:
                row = await provider.get_coin_record_by_name_primary(coin_id)
            if not isinstance(row, dict) or not isinstance(row.get('coin'), dict):
                raise ValueError('A reviewed genesis coin has no confirmed record')
            coin = Coin.from_json_dict(row['coin'])
            made, spent = row.get('confirmed_block_index'), row.get('spent_block_index')
            if ('0x' + coin.name().hex() != coin_id or type(made) is not int or made <= 0
                    or type(spent) is not int or spent < 0 or (spent and spent < made)
                    or ('spent' in row and row['spent'] is not bool(spent))):
                raise ValueError('Inconsistent primary coin record')
            if coin_id in input_set:
                if not spent:
                    raise ValueError('The reviewed funding coins have not been spent')
                return spent
            if coin_id in sgt_by_id:
                expected = sgt_by_id[coin_id]
                if coin.amount != expected['amount'] or '0x' + coin.puzzle_hash.hex() != expected['puzzleHash']:
                    raise ValueError('The confirmed SGT coin differs from the reviewed allocation')
            return made
        # Drain outstanding RPCs even when an early input has no receipt yet.
        heights = await asyncio.gather(*(read(i) for i in all_ids), return_exceptions=True)
        for result in heights:
            if isinstance(result, BaseException):
                raise result
        if len(set(heights)) != 1:
            raise ValueError('The exact genesis inputs and outputs did not settle together')
        return heights[0]
    async with asyncio.timeout(45):
        await check_primary_network(provider, 'mainnet')
        height = await sample()
        if await sample() != height:
            raise ValueError('Genesis settlement changed during observation')
        await check_primary_network(provider, 'mainnet')
    return {'purpose':'OBSERVED_MAINNET_GENESIS', 'network':'mainnet', 'generationId':doc['generationId'],
            'reviewDigest':selected_review_digest, 'confirmedHeight':height, 'fundingCoinsSpent':len(inputs),
            'initialOutputsConfirmed':len(outputs), 'sgtOutputs':sgt, 'supply':doc['supply']}


async def quote_mainnet_genesis_fee(*, review, selected_review_digest, unsigned_bytes, provider):
    """Measure these reviewed spends and request advice from the synced mainnet primary.

    A changed fee requires rebuilding the review and measuring the revised transaction.
    No fee is signed or attached by this reader.
    """
    from chia.consensus.default_constants import DEFAULT_CONSTANTS
    from chia_rs import SpendBundle, get_conditions_from_spendbundle
    from .buyer_network_fees import buyer_fee_choices
    from .generation_operations import MAX_BUNDLE_BYTES
    from .protocol_admission import primary_admission_state
    if (checked_digest(selected_review_digest) != commitment(review) or review.get('network') != 'mainnet'
            or review.get('purpose') != 'UNSIGNED_MAINNET_GENESIS_PREVIEW' or review.get('canBroadcast') is not False
            or type(unsigned_bytes) is not bytes or not 0 < len(unsigned_bytes) <= MAX_BUNDLE_BYTES):
        raise ValueError('Expected the selected mainnet review and unsigned spends')
    bundle = SpendBundle.from_bytes(unsigned_bytes)
    if (bundle.aggregated_signature != G2Element() or bytes(bundle) != unsigned_bytes
            or unsigned_launch_hash(bundle, review['generationId']) != review['assemblyHash']):
        raise ValueError('Unsigned spends differ from the selected fee review')
    limit = int(DEFAULT_CONSTANTS.MAX_BLOCK_COST_CLVM) // 2
    async with asyncio.timeout(30):
        await check_primary_network(provider, 'mainnet')
        # An initial read obtains the current height only. Quote the actual cost below.
        initial = await provider.get_fee_estimate(cost=limit, target_times=[300], require_primary=True)
        height, _, _, timestamp = primary_admission_state(initial)
        if not review['validFrom'] <= timestamp < review['validUntil']:
            raise ValueError('Mainnet has not reached the review interval or it has ended')
        cond = get_conditions_from_spendbundle(bundle, limit, DEFAULT_CONSTANTS, height)
        if cond.reserve_fee != review['networkFeeMojos'] or cond.removal_amount - cond.addition_amount != review['networkFeeMojos']:
            raise ValueError('Mainnet spend fees differ from the review')
        choices = await buyer_fee_choices(provider, cost=int(cond.cost))
        if choices.peak_height < height:
            raise ValueError('Mainnet height moved backwards during the quote')
        if choices.peak_height != height:
            latest = get_conditions_from_spendbundle(bundle, limit, DEFAULT_CONSTANTS, choices.peak_height)
            if latest.cost != cond.cost:
                raise ValueError('Network rules changed the transaction cost; refresh the review')
        await check_primary_network(provider, 'mainnet')
    return {'cost':choices.cost, 'mainnetHeight':choices.peak_height, 'minimumMojos':choices.minimum_mojos,
            'standardMojos':choices.standard_mojos, 'priorityMojos':choices.priority_mojos,
            'reviewedFeeMojos':review['networkFeeMojos'], 'canBroadcast':False}


def inspect_funding_wallet_reply(*, review, selected_review_digest, bundle_bytes, mainnet_height, now):
    """Offline check of a returned, signed envelope. This function cannot authorize or submit genesis.

    Height and time are supplied by the caller. A separate release and primary-node check
    are still needed before dispatch. It will not accept a replacement spend or an added fee input.
    """
    from chia.consensus.default_constants import DEFAULT_CONSTANTS
    from chia_rs import SpendBundle, MEMPOOL_MODE, get_flags_for_height_and_constants, validate_clvm_and_signature
    from chia_rs.sized_ints import uint32
    from .generation_operations import MAX_BUNDLE_BYTES
    if (checked_digest(selected_review_digest) != commitment(review) or review.get('network') != 'mainnet'
            or review.get('purpose') != 'UNSIGNED_MAINNET_GENESIS_PREVIEW' or review.get('canBroadcast') is not False
            or type(now) is not int or not review['validFrom'] <= now < review['validUntil']
            or review['validUntil'] - review['validFrom'] != 86400):
        raise ValueError('A current selected mainnet review is required')
    if type(bundle_bytes) is not bytes or not 0 < len(bundle_bytes) <= MAX_BUNDLE_BYTES:
        raise ValueError('Invalid funding wallet reply size')
    if type(mainnet_height) is not int or not 0 < mainnet_height < 2**32:
        raise ValueError('Expected a verified mainnet height')
    bundle = SpendBundle.from_bytes(bundle_bytes)
    if (bytes(bundle) != bundle_bytes or bundle.aggregated_signature == G2Element()
            or unsigned_launch_hash(bundle, review['generationId']) != review['assemblyHash']):
        raise ValueError('Funding wallet reply differs from the reviewed genesis transaction')
    limit = int(DEFAULT_CONSTANTS.MAX_BLOCK_COST_CLVM) // 2
    flags = get_flags_for_height_and_constants(uint32(mainnet_height), DEFAULT_CONSTANTS) | MEMPOOL_MODE
    conditions, *_ = validate_clvm_and_signature(bundle, limit, DEFAULT_CONSTANTS, flags)
    if conditions.reserve_fee != review['networkFeeMojos'] or conditions.removal_amount - conditions.addition_amount != review['networkFeeMojos']:
        raise ValueError('Network fee differs from the exact amount reviewed')
    if not 0 < conditions.cost <= limit:
        raise ValueError('Genesis exceeds the individual transaction cost limit')
    return {'purpose':'CHECKED_GENESIS_WALLET_REPLY', 'network':'mainnet', 'canBroadcast':False,
            'reviewDigest':selected_review_digest, 'assemblyHash':review['assemblyHash'],
            'transactionId':'0x'+bundle.name().hex(), 'consensusCost':int(conditions.cost)}


async def prepare_sage_funding_request(*, selected_review_digest, release_digest, signed_consents, now, **selection):
    """Rebuild the agreed spends and verify founder consent before handing them to Sage."""
    from chia_rs import SpendBundle
    from .mainnet_genesis_consent import inspect_launch_signatures
    review, raw = await _review_and_unsigned(**selection)
    inspect_launch_signatures(preparation=selection['preparation'], review=review,
                              review_digest=selected_review_digest, release_digest=release_digest,
                              signatures=signed_consents, now=now)
    spends = []
    for spend in SpendBundle.from_bytes(raw).coin_spends:
        item = spend.to_json_dict()
        # Sage accepts decimal strings. Keep mojo amounts exact in JavaScript as well.
        item['coin']['amount'] = str(item['coin']['amount'])
        spends.append(item)
    return {'chainId':'chia:mainnet','request':{'method':'chip0002_signCoinSpends',
            'params':{'coinSpends':spends,'partialSign':False}}}, raw


def inspect_sage_funding_signature(*, sage_result, unsigned_bytes, **selection):
    """Sage returns only the aggregate signature. Attach it solely to the saved review and verify it."""
    import re
    from chia_rs import SpendBundle
    from .generation_operations import MAX_BUNDLE_BYTES
    if (type(sage_result) is not str or not re.fullmatch(r'(?:0x)?[0-9a-fA-F]{192}',sage_result)
            or type(unsigned_bytes) is not bytes or not 0 < len(unsigned_bytes) <= MAX_BUNDLE_BYTES):
        raise ValueError('A Sage signature and the original unsigned genesis are required')
    unsigned = SpendBundle.from_bytes(unsigned_bytes)
    if bytes(unsigned) != unsigned_bytes or unsigned.aggregated_signature != G2Element():
        raise ValueError('The stored genesis funding request must be canonical and unsigned')
    signature = G2Element.from_bytes(bytes.fromhex(sage_result.removeprefix('0x')))
    signed = bytes(SpendBundle(unsigned.coin_spends, signature))
    return inspect_funding_wallet_reply(bundle_bytes=signed, **selection), signed
