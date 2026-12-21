"""Primary delivery is different from a reservation, even after extension."""
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

import pytest
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_MOD, SINGLETON_MOD_HASH
from chia_rs import Coin
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64

from solslot_api import generation_redemption_placement as placement
from solslot_puzzles.generation_primary_inventory import reservation_module


def ident(i):
    return bytes32(i.to_bytes(32, 'big'))


def fixture(mode=None, *, wrong=False):
    # Exercise the reader's decoding independently of program execution.
    terms = NS(deed_launcher_id=ident(1), deed_launcher_puzzle_hash=ident(2))
    struct = (SINGLETON_MOD_HASH, (ident(1), ident(2)))
    original = Program.to(1)
    inner = original
    args = [b''] * 22
    if isinstance(mode, int):
        fields = [b''] * 30
        fields[9] = ident(1)
        fields[22] = ident(3) if wrong else original.get_tree_hash()
        inner = reservation_module(6).curry(*fields)
        args = [b''] * 32
        args[21] = mode
    else:
        args[0] = mode or ident(7)
    reveal = SINGLETON_MOD.curry(struct, inner)
    coin = Coin(ident(1), reveal.get_tree_hash(), uint64(1))
    spend = make_spend(coin, reveal, Program.to([[], 1, args]))
    return NS(inner=original, terms=terms, coin=coin), spend


@pytest.mark.parametrize(('mode', 'expected'), [
    (None, 'reserved'), (b'PRIMARY_SOLS', 'placed'), (1, 'placed'), (2, 'placed'),
    (3, 'placed'), (4, 'available'), (5, 'available'), (6, 'reserved')])
def test_exact_mode(mode, expected):
    item, spend = fixture(mode)
    assert placement._transition(spend, item, isinstance(mode, int)) == expected


@pytest.mark.parametrize(('mode', 'wrong'), [(7, False), (1, True)])
def test_unknown_or_rebound_reservation(mode, wrong):
    item, spend = fixture(mode, wrong=wrong)
    with pytest.raises(ValueError):
        placement._transition(spend, item, True)


@pytest.mark.asyncio
@pytest.mark.parametrize(('actions', 'reason'), [
    ([], 'unsold'), ([None], 'pending'), ([None, 6], 'pending'),
    ([None, 4], 'unsold'), ([None, 5], 'unsold'), ([None, 6, 4], 'unsold'),
    ([None, 3], 'unconfirmed'), ([b'PRIMARY_SOLS'], 'unconfirmed')])
async def test_unplaced_inventory_refuses_funding(monkeypatch, actions, reason):
    item, _ = fixture()
    current = item.coin
    observations = {}
    spends = {}
    successors = {}
    for height, mode in enumerate(actions, 2):
        _, spend = fixture(mode)
        observations[current.name()] = NS(coin=current, confirmed_height=height-1, spent_height=height)
        spends['0x'+current.name().hex()] = spend
        target = item.coin.puzzle_hash if mode in (4, 5) else ident(10+height)
        child = Coin(current.name(), target, uint64(1))
        successors[bytes(spend)] = child
        current = child
    observations[current.name()] = NS(coin=current, confirmed_height=len(actions)+1, spent_height=0)
    monkeypatch.setattr(placement, '_spend', lambda payload, coin: payload)
    monkeypatch.setattr(placement, 'compute_additions_with_cost',
                        lambda spend, **kw: ([successors[bytes(spend)]], 1))
    provider = NS(get_puzzle_and_solution_primary=AsyncMock(side_effect=lambda cid, h: spends[cid]))
    with pytest.raises(ValueError, match=reason):
        await placement.require_all_placed((item,), provider, AsyncMock(side_effect=observations.__getitem__))


@pytest.mark.asyncio
async def test_all_shares_checked_even_if_only_last_is_unsold(monkeypatch):
    walk = AsyncMock(side_effect=[None] * 99 + [ValueError('unsold')])
    monkeypatch.setattr(placement, 'require_placement', walk)
    with pytest.raises(ValueError, match='unsold'):
        await placement.require_all_placed(tuple(range(100)), None, None)
    assert walk.await_count == 100
