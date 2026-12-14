"""Synthetic saved SOLS settlement. No node, wallet or customer data."""
from hashlib import sha256
from types import SimpleNamespace

import pytest
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia_rs import Coin, G2Element
from chia_rs.sized_bytes import bytes32

from solslot_puzzles.eip712_helpers import MAINNET_GENESIS_CHALLENGE
from solslot_puzzles.generation_transactions import NativeOperation
from solslot_api.generation_operations import GenerationOperationJournal, bundle_id, canonical
from solslot_api.generation_sols_batch_recovery import release_batch_quote
from solslot_api.generation_storage import generation_path
from solslot_api.protocol_funding_store import ProtocolFundingStore
from solslot_api.protocol_submission import PreparedProtocolBundle


def digest(n):
    return bytes32(bytes([n]) * 32)


def hx(value):
    return '0x' + value.hex()


@pytest.mark.asyncio
@pytest.mark.parametrize('case', [
    'confirmed', 'later_spent', 'missing', 'wrong_amount', 'wrong_height',
    'reorg', 'other_network', 'other_genesis', 'observation_lost', 'mempool',
])
async def test_expiry_recovery_checks_every_output_before_mainnet_credit(tmp_path, case):
    # Real durable journals and two synthetic terminal coins. Simulate a
    # restart after retaining funding but before the journal callback.
    generation = hx(digest(1))
    journal = GenerationOperationJournal(str(tmp_path / 'ops.db'), generation, network='mainnet', sols_batch=True)
    puzzle = Program.to(1)
    origin = Coin(digest(2), puzzle.get_tree_hash(), 100)
    spend = make_spend(origin, puzzle, Program.to([[51, digest(3), 60], [51, digest(4), 40], [85, 120]]))
    backing = Coin(origin.name(), digest(4), 40)
    action = NativeOperation(digest(1), 'PRIMARY_SOLS_BATCH', (spend,),
        tuple(Coin(digest(10 + i), digest(20 + i), 1) for i in range(3)), (backing,), G2Element())
    bundle = action.bundle()
    outputs = {hx(c.name()): c for c in bundle.additions()}
    source = hx(origin.name())
    request = {
        'generationId': generation, 'kind': action.kind, 'requestKey': 'sols-batch:fixture',
        'feeCapMojos': 10, 'batchCommitment': hx(digest(5)), 'primaryCoinId': source,
        'primaryCoinIds': [source], 'orderIds': [hx(digest(6))], 'backingCoinId': hx(backing.name()),
        'backingCoinIds': [hx(backing.name())], 'issuanceBackingMojos': '0', 'expiresAt': 120,
    }
    identity = journal.prepare(action, request['requestKey'], 10, 100,
        request_digest=hx(sha256(canonical(request).encode()).digest()), request_document=request)
    store = ProtocolFundingStore(generation_path(str(tmp_path / 'funding.db'), generation),
                                 mainnet_sols_generation=generation)
    reads = set()
    observations = []

    async def network():
        return {'network_name': 'testnet11' if case == 'other_network' else 'mainnet',
                'network_prefix': 'xch',
                'genesis_challenge': 'ab'*32 if case == 'other_genesis' else MAINNET_GENESIS_CHALLENGE.hex()}

    async def observe(document):
        assert document == bundle.to_json_dict()
        observations.append(len(reads))
        if case == 'mempool':
            return {'status': 'MEMPOOL'}
        if case == 'observation_lost' and len(observations) > 1:
            return None
        return {'status': 'CONFIRMED', 'confirmed_height': 201 if case == 'reorg' and reads else 200}

    async def record(name):
        reads.add(name)
        coin = outputs[name]
        if coin != backing:
            if case == 'missing':
                return None
            if case == 'wrong_amount':
                coin = Coin(coin.parent_coin_info, coin.puzzle_hash, coin.amount - 1)
        spent = case == 'later_spent'
        return {'coin': coin.to_json_dict(), 'confirmed_block_index': 199 if case == 'wrong_height' else 200,
                'spent': spent, 'spent_block_index': 238 if spent else 0}

    provider = SimpleNamespace(get_network_info_primary=network, observe_exact_protocol_bundle=observe,
                               get_coin_record_by_name_primary=record)
    book = SimpleNamespace(generation_id=generation, repair_saved_links=lambda _: None)
    # No sender method exists. Observed funding must never be broadcast or released here.
    sender = SimpleNamespace(faucet=SimpleNamespace(address_hex=hx(digest(7))),
                             provider=provider, funding_store=store)
    funded = PreparedProtocolBundle(bundle, 0, source, 0)
    try:
        store.reserve('mainnet', bundle_id(bundle),
            {'feeTill': sender.faucet.address_hex, 'purpose': None, 'backingMojos': 0},
            {**funded.to_json(), 'protocolSpendBundle': bundle.to_json_dict()})
        result = await release_batch_quote(book, journal, identity, sender, clock=lambda: 130)
        assert journal.expiry_proof(identity) is None
        assert not store.is_released('mainnet', bundle_id(bundle))
        assert journal.saved_funding(identity) == funded.to_json()
        assert result['transactionId'] == bundle_id(bundle)
        if case in ('confirmed', 'later_spent'):
            assert result['stage'] == 'CONFIRMED' and result['confirmedHeight'] == 200
            assert reads == set(outputs) and observations[-1] == len(outputs)
        else:
            assert result['stage'] == ('SUBMITTED' if case == 'mempool' else 'RECONCILING')
            assert result['confirmedHeight'] is None and journal.reserved_input_coin_ids()
            # Recover later against the exact same transaction, with no new order.
            case = 'confirmed'
            result = await release_batch_quote(book, journal, identity, sender, clock=lambda: 140)
            assert result['stage'] == 'CONFIRMED' and result['confirmedHeight'] == 200
        count = len(observations)
        assert await release_batch_quote(book, journal, identity, sender, clock=lambda: 150) == result
        assert len(observations) == count
    finally:
        store.close()
