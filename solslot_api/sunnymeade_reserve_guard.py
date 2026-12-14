"""Confirmed reserve checks before advertising a new Mainnet primary order."""
from chia_rs import Coin

from .generation_coin_evidence import read_confirmed_coin
from .sols_delivery_receipt import hx, puzzle


def require_collected_inventory(governance, inventory):
    """A funded deed still included in NAV must be collected before repricing."""
    if not governance.reserve_status:
        raise ValueError('SOLS_RESERVE_FUNDING_STATUS_UNKNOWN')
    if any(governance.funded_key(row.collection_id) in governance.closed.keys
           for row in inventory):
        raise ValueError('SOLS_RESERVE_COLLECTION_PENDING')


async def require_single_reserve_input(pool, provider):
    """Mirror the primary builder's one-input constraint at catalog time.

    The execution path still verifies exact current inputs, lineage and authority.
    This function cannot consolidate, sign or send any coin.
    """
    expected = puzzle(pool.permanent.permanent_rules.sols_tail_hash,
                      pool.permanent.reserve_puzzle_hash)
    try:
        rows = await provider.get_coin_records_by_puzzle_hash_primary(
            hx(expected), include_spent=False)
    except (OSError, TimeoutError, RuntimeError, ValueError, TypeError, AttributeError) as exc:
        raise ValueError('SOLS_RESERVE_READ_UNAVAILABLE') from exc
    if not isinstance(rows, (list, tuple)) or not rows:
        raise ValueError('SOLS_RESERVE_READ_UNAVAILABLE')
    if len(rows) != 1:
        raise ValueError('SOLS_RESERVE_NEEDS_REVIEWED_CONSOLIDATION')
    try:
        coin = Coin.from_json_dict(rows[0]['coin'])
        record = read_confirmed_coin(rows[0], coin.name())
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError) as exc:
        raise ValueError('SOLS_RESERVE_READ_UNAVAILABLE') from exc
    if (record.spent_height or record.coin.puzzle_hash != expected or
            record.coin.amount != pool.economics.economics.reserve_sols_mojos):
        raise ValueError('SOLS_RESERVE_BALANCE_CHANGED')

def require_first_sale_reserve(pool):
    """Hold new primary SOLS sales while pre-existing cash could fund new exits.

    This temporary first-collection profile has no proven segregation mechanism.
    Recycled SOLS are distinct from treasury cash. Independent holder transfers
    and reconciliation of committed operations do not use this test.
    """
    from solslot_puzzles.sols_economics_v3 import SolsEconomicState

    try:
        state = pool.economics.economics
        if type(state) is not SolsEconomicState:
            raise ValueError
        state.validate()
        for amount in (state.treasury_assets_micro_usd, state.proven_liabilities_micro_usd):
            if type(amount) is not int or amount != 0:
                raise ValueError
    except (ValueError, AttributeError, TypeError, OverflowError) as exc:
        raise ValueError("SOLS_LAUNCH_NOT_READY") from exc


def recheck_first_sale_pool(evidence, catalog):
    """Read the observed pool again before a new offer or first funding."""
    from solslot_puzzles.generation_pool import GenerationPool

    try:
        pool, = (row for row in evidence.economic_components.values()
                 if isinstance(row.state, GenerationPool))
        if "0x" + pool.current.coin.name().hex() != catalog["poolCoinId"]:
            raise ValueError
        require_first_sale_reserve(pool.state)
    except (ValueError, AttributeError, KeyError, TypeError) as exc:
        raise ValueError("SOLS_LAUNCH_NOT_READY") from exc
