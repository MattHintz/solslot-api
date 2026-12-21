"""Exact primary-node funding evidence, read only on an explicit review."""
from chia_rs.sized_bytes import bytes32
from solslot_puzzles.generation_redemptions import TreasuryInput
from .generation_coin_evidence import read_confirmed_coin
from .generation_registry_evidence import _spend


def require_issued_schedule(evidence, plan, launcher_hash):
    """For NEW funding only. Never require a fresh mark or a live API for a funded claim."""
    from solslot_puzzles.funded_redemption_v1 import build_funded_redemption_plan
    from solslot_puzzles.generation_mint import GenerationMint, MainnetMintEdition
    from solslot_puzzles.generation_pool import GenerationPool, verify_cash_generation_authorities
    from solslot_puzzles.generation_statutes import GenerationStatutes
    from solslot_puzzles.pool_economics_v2 import deed_metadata_commitment
    from .mainnet_reserve_identity import CHIA_CAT

    gov, registry = evidence.governance.state, evidence.registry.state
    if evidence.network != 'mainnet' or not gov.reserve_status or gov.registry_id != registry.launcher_id:
        raise ValueError('redemption needs the confirmed Mainnet reserve authority')
    if gov.funded_key(plan.collection_id) in gov.closed.keys:
        raise ValueError('collection is already funded')

    def confirmed(kind):
        histories = [entry for entry in evidence.economic_components.values() if isinstance(entry.state, kind)]
        if len(histories) != 1 or evidence.economic_components.get(histories[0].state.component_id) is not histories[0]:
            raise ValueError('redemption needs one confirmed history per economic authority')
        return histories[0]

    history = confirmed(GenerationMint)
    mint = history.state
    pool = confirmed(GenerationPool).state
    verify_cash_generation_authorities(pool, registry=registry, statutes=confirmed(GenerationStatutes).state,
                                       sgt=gov.sgt, admitted_asset=bytes32.from_hexstr(CHIA_CAT))
    if (pool.config().pool_puzzle_version != 10 or mint.inventory_version != 6
            or mint.launcher_id != gov.mint_id or mint.registry_id != registry.launcher_id
            or mint.governance_id != gov.sgt.governance_launcher_id or mint.pool_id != pool.launcher_id
            or mint.generation != gov.sgt.generation or mint.component() not in registry.components
            or launcher_hash != pool.permanent.deed_launcher_puzzle_hash or plan.payment_asset_id != pool.cash_asset):
        raise ValueError('redemption differs from the confirmed mint, pool or settlement asset')

    # Histories come from the primary node replay, never from the submitted schedule.
    matches = [step for step in history.transitions if step.action == 'MINT'
               and isinstance(step.edition, MainnetMintEdition) and step.edition.collection == plan.collection_id]
    if len(matches) != 1 or plan.collection_id not in mint.issued.keys:
        raise ValueError('redemption needs one confirmed issuance of this collection')
    step = matches[0]
    edition = step.edition
    if (not isinstance(step.before, GenerationMint) or step.before.launcher_id != mint.launcher_id
            or step.before.generation != mint.generation or step.before.pool_id != mint.pool_id
            or step.before.component_id != mint.component_id or not isinstance(step.after, GenerationMint)
            or step.before.minted(edition).inner() != step.after.inner()):
        raise ValueError('redemption issuance history does not match its authority')

    # Re-derive the original immutable deeds even after a sale, swap or change of mark.
    shares, commitments = {}, {}
    items = tuple(step.before.inventories(edition))
    for item, row in zip(items, edition.rows, strict=True):
        if item.terms.deed_launcher_puzzle_hash != launcher_hash:
            raise ValueError('minted launcher differs from the redemption program')
        deed = item.terms.deed_launcher_id
        shares[deed] = row.share_ppm
        commitments[deed] = deed_metadata_commitment(deed, row.sealed_par_mojos, edition.asset_class,
                                                      edition.property_id, edition.collection, row.share_ppm)
    expected = build_funded_redemption_plan(
        collection_id=edition.collection, settlement_id=plan.settlement_id,
        payment_asset_id=pool.cash_asset, total_payment_amount=plan.total_payment_amount,
        deed_shares_ppm=shares, deed_commitments=commitments)
    if plan != expected:
        raise ValueError('redemption must cover every issued deed with its exact allocation')
    return items


async def verified_redemption_source(intent, *, governance, provider, evidence=None):
    items = ()
    if governance.reserve_status or (evidence is not None and evidence.network == 'mainnet'):
        if evidence is None or evidence.governance.state != governance:
            raise ValueError('redemption requires the matching confirmed generation history')
        items = require_issued_schedule(evidence, intent.plan(), bytes32.from_hexstr(intent.deed_launcher_puzzle_hash))
    observed = {}
    async def read(identity):
        value = read_confirmed_coin(await provider.get_coin_record_by_name_primary('0x'+identity.hex()), identity)
        if identity in observed and observed[identity] != value:
            raise ValueError('redemption funding changed during review')
        observed[identity] = value
        return value
    record = await read(bytes32.from_hexstr(intent.treasury_coin_id))
    if record.spent_height or record.coin.parent_coin_info != bytes32.from_hexstr(intent.treasury_parent_id):
        raise ValueError('redemption treasury input is spent or its parent changed')
    parent = await read(record.coin.parent_coin_info)
    if parent.spent_height != record.confirmed_height:
        raise ValueError('treasury parent is not the atomic confirmed funding source')
    spend = _spend(await provider.get_puzzle_and_solution_primary('0x'+parent.coin.name().hex(), parent.spent_height), parent.coin)
    source = TreasuryInput(record.coin, spend)
    source.validate(governance, intent.plan(), bytes32.from_hexstr(intent.deed_launcher_puzzle_hash))
    if items:
        from .generation_redemption_placement import require_all_placed
        await require_all_placed(items, provider, read)
    for identity in tuple(observed): await read(identity)
    return source, tuple(observed.values())


async def redemption_inputs_unchanged(records, provider):
    for record in records:
        current = read_confirmed_coin(await provider.get_coin_record_by_name_primary('0x'+record.coin.name().hex()), record.coin.name())
        if current != record:
            raise ValueError('confirmed redemption funding changed before the review was saved')
