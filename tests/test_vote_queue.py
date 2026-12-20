from types import SimpleNamespace
import pytest

from solslot_api.customer_committee import relay_crowded
from solslot_api.chia_provider import ChiaProviderError


@pytest.mark.asyncio
@pytest.mark.parametrize('cost,capacity,synced,held', [
    (99_000_000_000, 110_000_000_000, True, False),
    (99_000_000_001, 110_000_000_000, True, True),
    (101_640_209_560, 110_000_000_000, True, True),
    (20, 110_000_000_000, True, False),
    (True, 110_000_000_000, True, None),
    (None, 110_000_000_000, True, None),
    (-1, 110_000_000_000, True, None),
    (100_000_000_000, 110_000_000_000, False, None),
    (111_000_000_000, 110_000_000_000, True, None),
    (1, 0, True, None),
])
async def test_relay_queue_matches_cost_not_transaction_count(cost, capacity, synced, held):
    async def primary():
        return {'blockchain_state': {'sync': {'synced': synced, 'sync_mode': False},
                                    'mempool_cost': cost, 'mempool_size': 1,
                                    'mempool_max_total_cost': capacity}}
    assert await relay_crowded(SimpleNamespace(get_blockchain_state_primary=primary)) is held


@pytest.mark.asyncio
async def test_unavailable_is_not_a_fee_decision():
    async def unavailable():
        raise ChiaProviderError('simulated disconnection')
    assert await relay_crowded(SimpleNamespace(get_blockchain_state_primary=unavailable)) is None
