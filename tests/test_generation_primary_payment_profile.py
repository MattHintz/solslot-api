from chia.types.mempool_inclusion_status import MempoolInclusionStatus
from chia_rs import AugSchemeMPL, G2Element
from pydantic import ValidationError
import pytest

from solslot_api.generation_chain_evidence import resolve_generation_chain
from solslot_api.generation_genesis_core import GenerationLaunchArtifact, assemble_genesis_launch, genesis_launch_funding_requests
from tests.test_generation_genesis_core import core, standard_spend
from tests.test_generation_genesis_launch import launch_artifact


@pytest.mark.asyncio
async def test_profile_requires_its_own_approved_genesis_and_round_trips_from_chain(core):
    c = core
    existing = launch_artifact(c)
    raw = existing.model_dump(mode='json', by_alias=True)
    assert 'primaryPaymentProfile' not in raw
    with pytest.raises(ValidationError):
        GenerationLaunchArtifact.model_validate({**raw, 'primaryPaymentProfile': 'MAINNET'})
    profile = GenerationLaunchArtifact.model_validate({**raw, 'primaryPaymentProfile': 'SEPOLIA_CIRCLE_USDC_V1'})
    config = dict(preparation=c.prep, artifact=profile, evidence=c.evidence,
                  trusted_preparation_hash=c.prep.manifest_hash, trusted_artifact_hash=profile.artifact_hash)
    pool = next(coin for coin in c.parents if '0x'+coin.name().hex()==c.prep.coordinates['pool'].funding_coin_id)
    funding = {**c.funding, 'pool':pool}
    with pytest.raises(ValueError, match='separately reviewed'):
        genesis_launch_funding_requests(**{**config,'trusted_artifact_hash':existing.artifact_hash}, funding_coins=funding)
    requests = genesis_launch_funding_requests(**config, funding_coins=funding)
    spends = {r.name:standard_spend(c.faucet, r.coin, r.conditions) for r in requests}
    signatures = [G2Element.from_bytes(c.faucet.sign_delegated_spend(r.coin,r.conditions,purpose='genesis')) for r in requests]
    result = assemble_genesis_launch(**config, funding_spends=spends, aggregated_signature=AugSchemeMPL.aggregate(signatures))
    human = result.review()['primaryPaymentProfile']
    assert human['decimals']==6 and human['network']=='testnet11'
    assert {asset['chainId'] for asset in human['sourceAssets']}=={84532,11155111}
    assert await c.client.push_tx(result.operation.bundle())==(MempoolInclusionStatus.SUCCESS,None)
    await c.sim.farm_block()
    read = await resolve_generation_chain(result.anchor, provider=c.provider)
    mint = result.anchor.economic_components[1]
    assert mint.inventory_version==5 and read.economic_components[mint.component_id].state.inner()==mint.inner()
