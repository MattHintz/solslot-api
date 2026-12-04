"""Prove a saved matched purchase unusable on a stable primary chain before revoking a listing."""

from .generation_coin_evidence import read_confirmed_coin
from .protocol_admission import admission_conditions, primary_admission_state
from .sols_swap_execution import _primary_peak


async def expired_unspent(node, bundle, reviewed_deadline):
    """Return a read-only proof, or None. Time at this computer cannot satisfy the check."""
    if (await node.get_network_info_primary()).get("network_name") != "testnet11":
        return None
    tip = await _primary_peak(node)
    fee_state = await node.get_fee_estimate(
        target_times=[300], cost=1_000_000, require_primary=True
    )
    height, _, _, clock = primary_admission_state(fee_state)
    if height != tip[0] or clock < reviewed_deadline:
        return None
    # This executes the whole aggregate and authorizations using Testnet11 constants.
    # The before condition extracted by consensus must equal the saved buyer quote.
    conds = admission_conditions(bundle, height, "testnet11")
    if (
        conds.before_seconds_absolute is None
        or int(conds.before_seconds_absolute) != reviewed_deadline
    ):
        return None
    if await node.observe_exact_protocol_bundle(bundle.to_json_dict()) is not None:
        return None
    children = {coin.name() for coin in bundle.additions()}
    roots = [coin for coin in bundle.removals() if coin.name() not in children]
    if not roots:
        return None
    for coin in roots:
        raw = await node.get_coin_record_by_name_primary("0x" + coin.name().hex())
        if raw is None:
            return None
        record = read_confirmed_coin(raw, coin.name())
        if (
            record.coin != coin
            or record.spent_height
            or record.confirmed_height > height
        ):
            return None
    if await _primary_peak(node) != tip:
        return None
    return {
        "deadline": reviewed_deadline,
        "checked_height": height,
        "checked_hash": "0x" + tip[1].hex(),
        "checked_at": clock,
    }
