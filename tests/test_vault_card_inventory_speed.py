"""Use an actual simulated 25-deed edition for the paid-order read paths."""
from collections import Counter
from types import SimpleNamespace
from time import perf_counter

import pytest
from chia_rs.sized_bytes import bytes32

from solslot_api import generation_customer_inventory as inventory
from tests.test_current_collection_native_integration import collection_world, core, real_synthetic_identity_policy


@pytest.mark.asyncio
@pytest.mark.parametrize('real_synthetic_identity_policy', ['forwarding'], indirect=True)
async def test_purchased_pair_keeps_full_authority_and_exact_custody(collection_world, monkeypatch):
    world = collection_world
    edition = world.inventory
    original = inventory.current_inventory
    calls = Counter()

    async def observed(item, provider):
        calls[item.terms.deed_launcher_id] += 1
        return await original(item, provider)

    monkeypatch.setattr(inventory, 'current_inventory', observed)
    provider = world.c.provider
    async def network():
        return {'success': True, 'network_name': 'testnet11'}
    async def head():
        peak = world.c.sim.block_records[-1]
        return {'success': True, 'blockchain_state': {'peak': {'height': int(peak.height),
                'header_hash': peak.header_hash.hex()}, 'sync': {'synced': True, 'sync_mode': False}}}
    async def header(height):
        record = next(block for block in world.c.sim.block_records if block.height == height)
        return {'success': True, 'block_record': {'height': int(record.height), 'header_hash': record.header_hash.hex()}}
    monkeypatch.setattr(provider, 'get_network_info_primary', network)
    monkeypatch.setattr(provider, 'get_blockchain_state_primary', head, raising=False)
    monkeypatch.setattr(provider, 'primary', SimpleNamespace(get_block_record_by_height=header), raising=False)
    args = dict(settings=world.ctx.settings, anchor=world.ctx.kwargs['anchor'], provider=world.c.provider,
                collection=edition.collection, edition_hash=edition.edition, metadata_root=edition.metadata_root)
    pair = tuple(edition.items[index].original.terms.deed_launcher_id for index in (23, 2))

    started = perf_counter()
    all_items = await inventory.resolve_current_primary_inventory(**args)
    elapsed_all = perf_counter() - started
    assert len(calls) == sum(calls.values()) == 25
    calls.clear()
    started = perf_counter()
    selected = await inventory.resolve_current_primary_inventory(**args, deed_launchers=pair, checkout_release="pair")
    elapsed_pair = perf_counter() - started
    assert calls == Counter(pair)
    assert selected.items == tuple(all_items.items[index] for index in (23, 2))
    assert selected.mint_coin_id == all_items.mint_coin_id
    assert selected.pool_launcher_id == all_items.pool_launcher_id
    print(f"25-deed edition: full={elapsed_all:.3f}s / 25 custody histories, "
          f"paid pair={elapsed_pair:.3f}s / 2 custody histories")

    # A later block with the same authorities must still read both deeds.
    await world.c.sim.farm_block()
    calls.clear()
    started = perf_counter()
    repeated = await inventory.resolve_current_primary_inventory(**args, deed_launchers=pair, checkout_release="pair")
    elapsed_recheck = perf_counter() - started
    assert repeated.evidence is selected.evidence and repeated.items == selected.items and calls == Counter(pair)
    print(f"Pair on next block={elapsed_recheck:.3f}s; rechecked current authority tips and both deed histories")

    for bad in ((), (pair[0], pair[0]), (pair[0], bytes32.zeros)):
        calls.clear()
        with pytest.raises(ValueError, match='REVIEWED_DEEDS_MISSING'):
            await inventory.resolve_current_primary_inventory(**args, deed_launchers=bad)
        assert not calls

    async def changed_authority(*_args, **_kw):
        return False

    monkeypatch.setattr(inventory, 'current_evidence_unchanged', changed_authority)
    with pytest.raises(ValueError, match='AUTHORITY_CHANGED_DURING_READ'):
        await inventory.resolve_current_primary_inventory(**args, deed_launchers=pair)
