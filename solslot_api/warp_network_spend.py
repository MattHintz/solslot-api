"""Build only the unsigned network-fee contribution to an already verified transfer.

The issuer of the customer spend must announce the action and require our exact
first coin's response. All fee coins must be from the same dedicated standard
wallet. Never accepts an arbitrary payout, key, puzzle or destination for change.
No service, signing, or broadcast entry point is provided here.
"""
from dataclasses import dataclass
from time import time
from hashlib import sha256

from chia.consensus.default_constants import DEFAULT_CONSTANTS
from chia.types.blockchain_format.program import Program
from chia.types.coin_spend import make_spend
from chia.types.condition_opcodes import ConditionOpcode as Op
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import (
    DEFAULT_HIDDEN_PUZZLE_HASH, calculate_synthetic_public_key, solution_for_delegated_puzzle,
)
from chia_puzzles_py.programs import P2_CONDITIONS, P2_DELEGATED_PUZZLE_OR_HIDDEN_PUZZLE
from chia_rs import Coin, G1Element, G2Element, SpendBundle, get_conditions_from_spendbundle

from .buyer_network_fees import buyer_fee_choices
from .generation_coin_evidence import primary_network_matches
from .warp_network_fees import WARP_BPS, NetworkQuote, Transfer, commitment, ensure, positive, quote

TAG = b"solslot/warp/chia-fee/v1"


@dataclass(frozen=True)
class Contribution:
    unsigned: SpendBundle
    action: str
    customer_message: bytes
    required_response: bytes
    sponsor_inputs: tuple[str, ...]
    change_mojos: int


def plan(tx: Transfer, terms: NetworkQuote, *, customer_input: Coin, fee_coins: tuple[Coin, ...],
         reserve_pk: G1Element, reserve_puzzle_hash: bytes, now: int) -> Contribution:
    """Construct the plan after checking inputs against the live dedicated inventory.

    The caller must verify the Chia source separately. A valid coin shape does not
    prove inclusion, an unspent balance, or authorization from the vault owner.
    """
    key = commitment(tx, terms)
    fee = terms.sponsor_network_mojos
    ensure(positive(fee) and positive(now) and now < tx.expires_at, "No current fee reservation")
    ensure(isinstance(reserve_pk, G1Element) and reserve_pk != G1Element())
    # Chia lazy programs belong to their creating thread. Deserialize the
    # standard programs inside the worker, never share an imported lazy node.
    synthetic = calculate_synthetic_public_key(reserve_pk, DEFAULT_HIDDEN_PUZZLE_HASH)
    puzzle = Program.from_bytes(P2_DELEGATED_PUZZLE_OR_HIDDEN_PUZZLE).curry(bytes(synthetic))
    delegated = Program.from_bytes(P2_CONDITIONS)
    origin = puzzle.get_tree_hash()
    ensure(origin == reserve_puzzle_hash, "Wrong fee reserve")
    ensure(isinstance(customer_input, Coin) and customer_input.amount > 0
           and customer_input.puzzle_hash != origin)
    ensure(type(fee_coins) is tuple and 1 <= len(fee_coins) <= 16)
    ensure(all(isinstance(c, Coin) and c.puzzle_hash == origin and c.amount > 0 for c in fee_coins))
    coins = sorted(fee_coins, key=lambda c: c.name())
    ids = [c.name() for c in coins]
    ensure(len(set(ids)) == len(ids))
    change = sum(int(c.amount) for c in coins) - fee
    ensure(0 <= change < 2**64, "Insufficient or invalid Chia fee inventory")

    # The response commits the entire set, including the customer input. Each
    # secondary contribution requires the very same primary contribution.
    message = sha256(TAG + bytes.fromhex(key) + customer_input.name() + b"".join(ids)).digest()
    required = sha256(customer_input.name() + message).digest()
    answer = sha256(ids[0] + message).digest()
    spends = []
    for index, coin in enumerate(coins):
        conditions = [
            [Op.ASSERT_MY_COIN_ID, ids[index]],
            [Op.ASSERT_BEFORE_SECONDS_ABSOLUTE, tx.expires_at],
            [Op.ASSERT_COIN_ANNOUNCEMENT, required],
        ]
        if index == 0:
            conditions.extend([[Op.ASSERT_CONCURRENT_SPEND, oid] for oid in ids[1:]])
            conditions.extend([[Op.CREATE_COIN_ANNOUNCEMENT, message], [Op.RESERVE_FEE, fee]])
            if change:
                conditions.append([Op.CREATE_COIN, origin, change])
        else:
            conditions.append([Op.ASSERT_COIN_ANNOUNCEMENT, answer])
        solution = solution_for_delegated_puzzle(delegated.run([conditions]), Program.to(0))
        spends.append(make_spend(coin, puzzle, solution))
    unsigned = SpendBundle(spends, G2Element())
    outputs = unsigned.additions()
    ensure(outputs == ([Coin(ids[0], origin, change)] if change else []))
    return Contribution(unsigned, key, message, answer, tuple(oid.hex() for oid in ids), change)


async def measured_quote(provider, tx: Transfer, *, cost: int, peak: int, toll: int, tip_bps: int):
    """Use the complete spend cost and a synced Mainnet primary, never a client fee.

    The protocol's XCH toll and the burned CAT principal already contribute to
    the withdrawal's total removal delta. Do not pay that portion a second time.
    """
    ensure(primary_network_matches(await provider.get_network_info_primary(), "mainnet"),
           "Incorrect Chia network")
    fees = await buyer_fee_choices(provider, cost=cost)
    ensure(positive(peak) and fees.peak_height == peak, "Refresh the chain snapshot")
    base = quote(tx, network_mojos=0, toll=toll, tip_bps=tip_bps)
    paid = base.customer_toll_mojos + (tx.units if tx.direction == "withdraw" else 0)
    return quote(tx, network_mojos=max(0, fees.standard_mojos - paid), toll=toll, tip_bps=tip_bps)


async def register_plan(journal, tx: Transfer, terms: NetworkQuote, *, customer_input: Coin,
                  fee_coins: tuple[Coin, ...], reserve_pk: G1Element, verified_inputs: tuple[Coin, ...],
                  unsigned: SpendBundle, provider, peak: int, previous_tx_height: int,
                  clock=time) -> str:
    """Check the exact unsigned bundle and acquire one durable attempt.

    This must run AFTER the caller independently validates the customer puzzles,
    current owner, finality, payment terms, canonical source and all outputs.
    The returned digest identifies the only plan that may proceed. An exception
    always stops processing, including a repeat of the same plan.
    """
    from .warp_network_journal import NetworkJournal

    ensure(isinstance(journal, NetworkJournal) and journal.generation == tx.generation)
    now = int(clock())
    expected = plan(tx, terms, customer_input=customer_input, fee_coins=fee_coins,
                    reserve_pk=reserve_pk, reserve_puzzle_hash=bytes.fromhex(journal.reserve), now=now)
    ensure(isinstance(unsigned, SpendBundle) and unsigned.aggregated_signature == G2Element())
    ensure(type(verified_inputs) is tuple and 1 <= len(verified_inputs) <= 64)
    ensure(all(isinstance(c, Coin) and c.puzzle_hash.hex() != journal.reserve for c in verified_inputs))
    ensure(customer_input in verified_inputs)
    roots = (*verified_inputs, *fee_coins)
    ids = tuple(c.name().hex() for c in roots)
    ensure(len(set(ids)) == len(ids))
    # Count only chain inputs as locks. A Warp mint and burn each spend
    # ephemeral coins created in the same bundle.
    removals = unsigned.removals()
    ensure(len(removals) == len({c.name() for c in removals}), "Repeated input")
    sponsor = [s for s in unsigned.coin_spends if s.coin.puzzle_hash.hex() == journal.reserve]
    ensure(sponsor == expected.unsigned.coin_spends, "Changed fee contribution")
    ensure(positive(peak, 2**32 - 1) and positive(previous_tx_height, peak))
    # Evaluate announcements, concurrency, CLVM costs and output totals before
    # taking a slot. Signature and input-chain checks are separate gates.
    conditions = get_conditions_from_spendbundle(
        unsigned, DEFAULT_CONSTANTS.MAX_BLOCK_COST_CLVM, DEFAULT_CONSTANTS, previous_tx_height
    )
    expected_fee = terms.sponsor_network_mojos + terms.customer_toll_mojos
    burned = tx.units if tx.direction == "withdraw" else 0
    ensure(conditions.reserve_fee == expected_fee, "Unexpected reserved fee")
    ensure(conditions.removal_amount - conditions.addition_amount == expected_fee + burned,
           "Unexpected coin value delta")
    ensure(conditions.before_seconds_absolute == tx.expires_at, "Wrong deadline")
    created = {c.name() for c in unsigned.additions()}
    external = {c.name().hex() for c in removals if c.name() not in created}
    ensure(external == set(ids), "Unexpected external inputs")
    checked = await measured_quote(provider, tx, cost=int(conditions.cost), peak=peak,
                                   toll=terms.customer_toll_wei or terms.customer_toll_mojos,
                                   tip_bps=WARP_BPS)
    ensure(checked == terms, "Reprice the transfer before signing")
    seal = unsigned.name().hex()
    now = int(clock())
    ensure(now < tx.expires_at, "Expired during verification")
    state = journal.reserve_action(tx, terms, inputs=ids, now=now)
    ensure(state == "held", "Attempt already recorded")
    journal.start_once(expected.action, seal, now=now)
    return seal
