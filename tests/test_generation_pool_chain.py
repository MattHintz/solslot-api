"""Primary-node replay of the actual stable pool authority, not launch approval."""
from dataclasses import replace

import pytest
from chia.types.mempool_inclusion_status import MempoolInclusionStatus
from chia_rs import G2Element, SpendBundle

from solslot_api.generation_chain_evidence import resolve_generation_chain, current_evidence_unchanged
from tests.test_generation_chain_evidence import generation_chain
from tests.test_generation_recipient_evidence import prepared


@pytest.mark.asyncio
@pytest.mark.parametrize('generation_chain',['pool'],indirect=True)
async def test_pool_reader_tracks_current_native_output_and_rejects_wrong_initial_binding(generation_chain):
    sim,client,provider,anchor,_=generation_chain
    initial=anchor.economic_components[2]
    chain=await resolve_generation_chain(anchor,provider=provider)
    history=chain.economic_components[initial.component_id]
    tip=history.verified_tip(initial.launcher_id,initial.inner())
    proof=tip.spend(initial.solution(tip.coin,'READ',b'STATE'))
    assert await client.push_tx(SpendBundle([proof],G2Element()))==(MempoolInclusionStatus.SUCCESS,None)
    await sim.farm_block()
    assert not await current_evidence_unchanged(chain,provider=provider)
    replay=await resolve_generation_chain(anchor,provider=provider)
    current=replay.economic_components[initial.component_id]
    assert current.parent_spend==proof and current.state.state()==initial.state()
    assert current.current.coin!=tip.coin and len(current.transitions)==1
    assert replay.public_status(123)['componentEvidence']['0x'+initial.component_id.hex()]['transitions']==1
    assert await current_evidence_unchanged(replay,provider=provider)
    for field in ('registry_id','generation'):
        wrong=replace(initial,**{field:type(initial.generation)(b'X'*32)})
        with pytest.raises(ValueError):
            replace(anchor,economic_components=(*anchor.economic_components[:2],wrong))


@pytest.mark.asyncio
@pytest.mark.parametrize('generation_chain', ['pool'], indirect=True)
async def test_reserve_reference_uses_pool_economics_and_never_asserts_redeemable_cash(generation_chain):
    from solslot_puzzles.sols_economics_v3 import SolsEconomicState
    _, _, provider, anchor, _ = generation_chain
    chain = await resolve_generation_chain(anchor, provider=provider)
    pool = anchor.economic_components[2]
    history = chain.economic_components[pool.component_id]
    assert chain.public_status(123)['solsReserveValue'] is None  # The single bootstrap anchor has no price.
    economics = SolsEconomicState(True, 3000000000, 0, 0, 1, 900901, 1)
    state = replace(pool, economics=replace(pool.economics, economics=economics))
    projected = replace(chain, economic_components={pool.component_id: replace(history, state=state)})
    public = projected.public_status(123)
    r = public['solsReserveValue']
    assert (r['testUsdDeedValueMicros'], r['testUsdTreasuryMicros'], r['testUsdLiabilitiesMicros']) == ('3000000000','0','0')
    assert (r['circulatingAtomic'], r['reserveAtomic'], r['deedCount']) == ('900900','1',1)
    assert (r['coinId'], r['block'], r['stateHash']) == tuple(
        public['componentEvidence'][r['componentId']][k] for k in ('coinId','confirmedHeight','stateHash'))
    assert r['solsAssetId'] == '0x' + pool.permanent.permanent_rules.sols_tail_hash.hex()
    assert 'availableMojos' not in r
    assert replace(chain, economic_components={}).public_status(123)['solsReserveValue'] is None
