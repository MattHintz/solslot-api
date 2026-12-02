import asyncio
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from chia_rs import Coin
from chia_rs.sized_bytes import bytes32
from chia_rs.sized_ints import uint64

from solslot_api import vault_card_authority_reads as authority
from solslot_api import vault_card_native as native
from solslot_api import vault_card_pending_read as pending


@pytest.mark.asyncio
@pytest.mark.parametrize('change', ['same', 'fork', 'spent', 'missing_tip', 'release', 'anchor', 'stale', 'unsynced', 'missing_header'])
async def test_reuse_requires_same_release_anchor_canonical_history_and_current_tips(monkeypatch, change):
    header_hash = '0x' + 'a1' * 32
    record = {'success': True, 'block_record': {'height': 300, 'header_hash': header_hash}}
    state = {'success': True, 'blockchain_state': {'peak': {'height': 300, 'header_hash': header_hash},
                                                   'sync': {'synced': True, 'sync_mode': False}}}
    provider = SimpleNamespace(primary=SimpleNamespace(get_block_record_by_height=AsyncMock(return_value=record)),
                               get_blockchain_state_primary=AsyncMock(return_value=state))
    proofs = [SimpleNamespace(current_records=[SimpleNamespace(confirmed_height=200)]) for _ in range(2)]
    rebuild = AsyncMock(side_effect=proofs)
    current = AsyncMock(return_value=True)
    monkeypatch.setattr(authority, 'resolve_generation_chain', rebuild)
    monkeypatch.setattr(authority, 'current_evidence_unchanged', current)
    network = {'success': True, 'network_name': 'testnet11'}
    assert await authority.checkout_authority_history('anchor', provider, 'order', network) is proofs[0]
    if change == 'fork':
        record['block_record']['header_hash'] = '0x' + 'a2' * 32
    elif change == 'spent':
        current.return_value = False
    elif change == 'missing_tip':
        current.side_effect = ValueError('Coin disappeared from the previous branch')
    elif change == 'stale':
        provider._vault_card_authority_history = replace(provider._vault_card_authority_history, read_at=0)
    elif change == 'unsynced':
        state['blockchain_state']['sync']['synced'] = False
    elif change == 'missing_header':
        provider.primary.get_block_record_by_height.side_effect = OSError()
    again = await authority.checkout_authority_history(
        'replacement' if change == 'anchor' else 'anchor', provider,
        'other-order' if change == 'release' else 'order', network)
    assert again is (proofs[0] if change == 'same' else proofs[1])
    assert rebuild.await_count == (1 if change == 'same' else 2)


@pytest.mark.asyncio
@pytest.mark.parametrize('case', ['confirmed', 'available', 'pending', 'partial', 'height', 'foreign', 'pending_vault'])
async def test_two_deeds_checked_concurrently_and_must_match(monkeypatch, case):
    def coin(n):
        return Coin(bytes32(bytes([n]) * 32), bytes32.zeros, uint64(1))
    vault = coin(1)
    transitions = [SimpleNamespace(spend=SimpleNamespace(coin=coin(n)), reserved_coin=coin(n + 2)) for n in (2, 3)]
    evidence = SimpleNamespace(vault=SimpleNamespace(coin=vault), order=object(), transitions=transitions)
    awaited = set()
    together = asyncio.Event()

    async def read(identity):
        awaited.add(identity)
        if len(awaited) == 2:
            together.set()
        await asyncio.wait_for(together.wait(), timeout=1)
        ix = next(i for i, t in enumerate(transitions) if native.h(t.spend.coin.name()) == identity)
        spent = 0 if case in ('available', 'pending') or (case == 'partial' and ix == 1) else 25
        if case == 'height' and ix == 1:
            spent += 1
        return SimpleNamespace(coin=transitions[ix].spend.coin, spent_height=spent)

    async def spend(identity, _height):
        if case == 'foreign':
            return object()
        return next(t.spend for t in transitions if native.h(t.spend.coin.name()) == identity)

    async def unspent(_provider, target):
        return SimpleNamespace(coin=target, confirmed_height=26 if case == 'height' and target == transitions[1].reserved_coin else 25)

    async def is_pending(_primary, _order, identity):
        return (case == 'pending_vault' and identity == native.h(vault.name())
                or case == 'pending' and identity != native.h(vault.name()))

    provider = SimpleNamespace(primary=object(), get_coin_record_by_name_primary=read, get_puzzle_and_solution_primary=spend)
    monkeypatch.setattr(native, 'read_confirmed_coin', lambda raw, _name: raw)
    monkeypatch.setattr(native, '_spend', lambda raw, _coin: raw)
    monkeypatch.setattr(native, 'unspent', unspent)
    monkeypatch.setattr(pending, 'card_coin_pending', is_pending)
    if case in ('partial', 'height', 'foreign', 'pending_vault'):
        with pytest.raises(ValueError, match='atomically|another order|pending spend'):
            await native.VaultCardNative.stage(evidence, provider)
    else:
        assert await native.VaultCardNative.stage(evidence, provider) == (
            case.upper(), 25 if case == 'confirmed' else None)
    assert len(awaited) == (0 if case == 'pending_vault' else 2)
