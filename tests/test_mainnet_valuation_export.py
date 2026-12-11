import time
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock

import pytest

from solslot_api import mainnet_valuation_export as export
from solslot_api.mainnet_registration_provider import CHECKPOINT_HEIGHT
from solslot_api.protocol_submission import ProtocolSubmissionError
from solslot_puzzles.eip712_helpers import MAINNET_GENESIS_CHALLENGE


@pytest.fixture
def fixture(monkeypatch):
    now = int(time.time())
    peak = {'height': CHECKPOINT_HEIGHT + 400, 'header_hash': '01' * 32}
    state = {'success': True, 'blockchain_state': {'peak': peak, 'sync': {'synced': True, 'sync_mode': False}}}
    fee = {'target_times': [300], 'estimates': [0], 'full_node_synced': True, 'peak_height': peak['height'],
           'mempool_size': 1, 'mempool_max_size': 100_000, 'last_peak_timestamp': now, 'node_time_utc': now}
    node = NS(get_network_info_primary=AsyncMock(return_value={'network_name': 'mainnet', 'network_prefix': 'xch',
              'genesis_challenge': MAINNET_GENESIS_CHALLENGE.hex()}),
              get_blockchain_state_primary=AsyncMock(return_value=state), get_fee_estimate=AsyncMock(return_value=fee),
              _primary_inputs_clear=AsyncMock(return_value=True))
    conditions = NS(cost=1_000, height_absolute=peak['height']-1, seconds_absolute=now-60, spends=[],
                    before_height_absolute=None, before_seconds_absolute=None)
    monkeypatch.setattr(export, 'admission_conditions', Mock(return_value=conditions))
    bundle = NS(removals=lambda: [NS(amount=1)], additions=lambda: [NS(amount=1)],
                to_json_dict=lambda: {'example': 'locally held signed bytes'}, name=lambda: bytes(32))
    return NS(node=node, fee=fee, state=state, bundle=bundle, conditions=conditions)


@pytest.mark.asyncio
async def test_zero_preflight_sends_only_the_cost_to_primary(fixture):
    f=fixture
    proof=await export.check_zero_fee(f.bundle, f.node, 300)
    assert (proof['cost'], proof['feeMojos'], proof['quoteHeight'])==(1_000, 0, f.fee['peak_height'])
    f.node.get_fee_estimate.assert_awaited_once_with(cost=1000, target_times=[300], require_primary=True)


@pytest.mark.asyncio
@pytest.mark.parametrize('change', ['quote', 'room', 'malformed', 'spent', 'amount', 'future', 'expired', 'reorg', 'wrong_domain', 'stale'])
async def test_preflight_failures_do_not_return_a_bundle(change,fixture):
    f=fixture
    if change=='quote': f.fee['estimates']=[1]
    if change=='room': f.fee['mempool_size']=f.fee['mempool_max_size']
    if change=='malformed': f.fee['estimates']=[False]
    if change=='spent': f.node._primary_inputs_clear.return_value=False
    if change=='amount': f.bundle.additions=lambda:[NS(amount=0)]
    if change=='future': f.conditions.seconds_absolute=f.fee['last_peak_timestamp']+1
    if change=='expired': f.conditions.before_seconds_absolute=f.fee['last_peak_timestamp']
    if change=='wrong_domain': f.node.get_network_info_primary.return_value['network_name']='testnet11'
    if change=='stale': f.fee['last_peak_timestamp']-=700
    if change=='reorg':
        from copy import deepcopy
        replacement=deepcopy(f.state)
        replacement['blockchain_state']['peak']['header_hash']='03'*32
        f.node.get_blockchain_state_primary.side_effect=[f.state, f.state, replacement, replacement]
    with pytest.raises((ValueError,ProtocolSubmissionError)):
        await export.check_zero_fee(f.bundle, f.node, 300)


@pytest.mark.asyncio
async def test_paid_opening_enforces_signed_amount_quote_and_cost(fixture):
    f = fixture
    f.bundle.removals = lambda: [NS(amount=26)]
    f.bundle.additions = lambda: [NS(amount=21)]
    f.fee['estimates'] = [5]
    receipt = await export.check_network_fee(f.bundle, f.node, 300, expected_fee=5, max_cost=1000)
    assert receipt['feeMojos'] == 5
    with pytest.raises(ValueError, match='approved sponsor payment'):
        await export.check_network_fee(f.bundle, f.node, 300, expected_fee=4, max_cost=1000)
    with pytest.raises(ValueError, match='priced native cost'):
        await export.check_network_fee(f.bundle, f.node, 300, expected_fee=5, max_cost=999)
    f.fee['estimates'] = [6]
    with pytest.raises(ValueError, match='above the approved sponsor payment'):
        await export.check_network_fee(f.bundle, f.node, 300, expected_fee=5, max_cost=1000)
