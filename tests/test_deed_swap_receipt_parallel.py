"""Receipt verification is read-only and bounded on the nine-input deposit path."""
import asyncio
from collections import Counter

import pytest
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia_rs import Coin, G2Element, SpendBundle
from chia_rs.sized_bytes import bytes32

from solslot_api.sols_swap_execution import execution_confirmation_height, hx


class Node:
    def __init__(self, delay=0):
        puzzle = Program.to(1)
        spends = [make_spend(Coin(bytes32([i]*32), puzzle.get_tree_hash(), 100), puzzle,
                             Program.to([[51, bytes([42]*32), 1]] if i == 0 else [])) for i in range(9)]
        self.bundle = SpendBundle(spends, G2Element())
        out, = self.bundle.additions()
        self.out = hx(out.name())
        self.ins = [hx(s.coin.name()) for s in spends]
        self.coins = {self.out: dict(coin=out.to_json_dict(), confirmed_block_index=15, spent_block_index=0, spent=False)}
        self.solutions = {}
        for s, name in zip(spends, self.ins):
            self.coins[name] = dict(coin=s.coin.to_json_dict(), confirmed_block_index=10, spent_block_index=15, spent=True)
            self.solutions[name] = s.to_json_dict()
        self.calls = Counter()
        self.active = self.max_active = 0
        self.reorg = self.output_changed = self.offline = self.unsynced = False
        self.delay = delay

    async def read(self, key):
        self.active += 1
        self.max_active = max(self.max_active, self.active)
        self.calls[key] += 1
        try:
            await asyncio.sleep(self.delay)
        finally:
            self.active -= 1

    async def get_blockchain_state_primary(self):
        await self.read('peak')
        changed = self.reorg and self.calls['peak'] > 1
        return {'success': True, 'blockchain_state': {'sync': {'synced': not self.unsynced, 'sync_mode': False},
                'peak': {'height': 20, 'header_hash': ('bb' if changed else 'aa')*32}}}

    async def get_coin_record_by_name_primary(self, name):
        await self.read(name)
        if self.output_changed and name == self.out and self.calls[name] == 2:
            return None
        return self.coins.get(name)

    async def get_puzzle_and_solution_primary(self, name, height):
        assert height == self.coins[name]["spent_block_index"]
        await self.read(('spend', name))
        if self.offline:
            raise ConnectionError('node unavailable')
        return self.solutions.get(name)


@pytest.mark.asyncio
@pytest.mark.parametrize('parallel,limit', [(False, 1), (True, 3)])
async def test_all_nine_exact_inputs_and_both_anchors_remain_required(parallel, limit):
    n = Node()
    assert await execution_confirmation_height(n, n.bundle, n.out, concurrent_inputs=parallel) == 15
    assert n.calls['peak'] == n.calls[n.out] == 2
    assert all(n.calls[i] == n.calls['spend', i] == 1 for i in n.ins)
    assert n.max_active == limit and n.active == 0


@pytest.mark.asyncio
@pytest.mark.parametrize('case', ['missing_record', 'missing_spend', 'unspent', 'changed_output', 'reorg'])
async def test_partial_or_reorganized_receipt_never_confirms(case):
    n = Node(); i = n.ins[7]
    if case == 'missing_record':
        del n.coins[i]
    elif case == 'missing_spend':
        del n.solutions[i]
    elif case == 'unspent':
        n.coins[i].update(spent=False, spent_block_index=0)
    elif case == 'changed_output':
        n.output_changed = True
    else:
        n.reorg = True
    assert await execution_confirmation_height(n, n.bundle, n.out, concurrent_inputs=True) is None
    assert n.active == 0


@pytest.mark.asyncio
@pytest.mark.parametrize('case', ['changed_spend', 'wrong_height', 'partial_and_conflict', 'node_offline', 'node_unsynced'])
async def test_contradiction_or_outage_is_never_success(case):
    n = Node(); i = n.ins[1]
    if case in {'changed_spend', 'partial_and_conflict'}:
        n.solutions[i] = n.solutions[n.ins[2]]
        if case == 'partial_and_conflict':
            del n.coins[n.ins[0]]
    elif case == 'wrong_height':
        n.coins[i]['spent_block_index'] = 14
    elif case == 'node_unsynced':
        n.unsynced = True
    else:
        n.offline = True
    with pytest.raises(ConnectionError if case == 'node_offline' else ValueError):
        await execution_confirmation_height(n, n.bundle, n.out, concurrent_inputs=True)
    assert n.active == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("buyer,read,exception", [(True, True, RuntimeError), (True, False, ValueError),
                                                    (False, True, ValueError), (False, False, ValueError)])
async def test_only_native_status_can_treat_incomplete_proof_as_an_interrupted_read(buyer, read, exception):
    from solslot_api.generation_deed_swap_execution import _deposit_confirmation
    n = Node()
    n.reorg = True
    with pytest.raises(exception):
        await _deposit_confirmation(n, n.bundle, n.out, 15, buyer_funded=buyer, read_only=read)
    assert n.max_active == (3 if buyer else 1)
    assert n.active == 0


@pytest.mark.asyncio
async def test_contradictions_stay_conflicts_for_status_reads_and_only_exact_proof_confirms():
    from solslot_api.generation_deed_swap_execution import _deposit_confirmation
    n = Node()
    assert await _deposit_confirmation(n, n.bundle, n.out, 15, buyer_funded=True, read_only=True) == 15
    with pytest.raises(ValueError):
        await _deposit_confirmation(n, n.bundle, n.out, 14, buyer_funded=True, read_only=True)
    n.solutions[n.ins[1]] = n.solutions[n.ins[2]]
    with pytest.raises(ValueError):
        await _deposit_confirmation(n, n.bundle, n.out, 15, buyer_funded=True, read_only=True)
