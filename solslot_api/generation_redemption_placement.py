"""Require a completed V6 primary placement before paying any issued share.

Only a confirmed purchase establishes placement. After placement the deed may
change hands. Its permanent payment stays attached to the launcher, never to
the initial buyer, a checkout record, or an assumed reserve owner.
"""
import asyncio

from chia.types.blockchain_format.program import Program
from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_MOD
from chia.wallet.util.compute_additions import compute_additions_with_cost

from solslot_puzzles.generation_primary_inventory import reservation_module
from solslot_puzzles.generation_registry_reader import exact_list
from solslot_puzzles.generation_transactions import MAX_NATIVE_COST

from .generation_registry_evidence import _spend


def _transition(spend, item, reserved):
    """Decode the actual confirmed branch, including reservation returns."""
    mod, args = Program.from_bytes(bytes(spend.puzzle_reveal)).uncurry()
    structure, inner = exact_list(args, 2)
    if (mod != SINGLETON_MOD or structure.rest().first().as_atom() != item.terms.deed_launcher_id
            or structure.rest().rest().as_atom() != item.terms.deed_launcher_puzzle_hash):
        raise ValueError('redemption placement changed deed identity')
    _, amount, solution = exact_list(Program.from_bytes(bytes(spend.solution)), 3)
    if amount.as_atom() != b'\x01':
        raise ValueError('invalid redemption inventory amount')
    if not reserved:
        if inner != item.inner:
            raise ValueError('redemption expected the original available puzzle')
        # The immutable batch branch requires simultaneous delivery to the pool.
        return 'placed' if exact_list(solution, 22)[0].as_atom() == b'PRIMARY_SOLS' else 'reserved'

    module, bindings = inner.uncurry()
    if module != reservation_module(6):
        raise ValueError('unrecognized redemption reservation')
    fields = exact_list(bindings, 30)
    if (fields[9].as_atom() != item.terms.deed_launcher_id
            or fields[22].as_atom() != item.inner.get_tree_hash()):
        raise ValueError('reservation differs from the original inventory')
    mode = exact_list(solution, 32)[21].as_atom()
    if mode in (b'\x01', b'\x02', b'\x03'):  # Direct, voucher or external delivery
        return 'placed'
    if mode in (b'\x04', b'\x05'):  # Timeout or failed purchase
        return 'available'
    if mode == b'\x06':
        return 'reserved'
    raise ValueError('unknown redemption reservation action')


async def require_placement(item, provider, read):
    """Trace the singleton from the replayed mint until its first paid delivery."""
    coin, height, reserved = item.coin, None, False
    for _ in range(64):
        record = await read(coin.name())
        if record.coin != coin or (height is not None and record.confirmed_height != height):
            raise ValueError('redemption inventory lineage changed')
        if not record.spent_height:
            if reserved:
                raise ValueError('settlement blocked by a pending deed reservation')
            raise ValueError('unsold inventory requires zero retirement, unsupported by this treasury')
        raw = await provider.get_puzzle_and_solution_primary('0x'+coin.name().hex(), record.spent_height)
        spend = _spend(raw, coin)
        action = _transition(spend, item, reserved)
        outputs, _ = compute_additions_with_cost(spend, max_cost=MAX_NATIVE_COST)
        continuation = [child for child in outputs if child.amount % 2]
        if len(continuation) != 1 or continuation[0].amount != 1:
            raise ValueError('missing or ambiguous redemption inventory successor')
        coin, height = continuation[0], record.spent_height
        if action == 'placed':
            # The V6 buyer offer or batch must settle in this same block.
            delivery = await read(coin.name())
            if delivery.coin != coin or delivery.confirmed_height != height or delivery.spent_height != height:
                raise ValueError('unconfirmed primary delivery')
            return
        reserved = action == 'reserved'
        if (coin.puzzle_hash == item.coin.puzzle_hash) == reserved:
            raise ValueError('reservation successor differs from its confirmed action')
    raise ValueError('redemption inventory history exceeds review bound')


async def require_all_placed(items, provider, read):
    # Bound both concurrency and failure cleanup. Do not leave background
    # readers running against a provider after its review has failed.
    for offset in range(0, len(items), 4):
        results = await asyncio.gather(*(require_placement(item, provider, read)
                                        for item in items[offset:offset + 4]), return_exceptions=True)
        for result in results:
            if isinstance(result, BaseException):
                raise result
