"""Isolated fixtures, no wallet or network needed."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from itertools import product

import pytest

from solslot_api.warp_network_fees import (
    MAX_ACTIONS, MAX_ACTION_MOJOS, MAX_TOTAL_MOJOS, ROUTES, Transfer, commitment, fingerprint, quote,
)
from solslot_api.warp_network_journal import NetworkJournal

GEN = fingerprint("generation")
RESERVE = fingerprint("dedicated")
ROUTE = (8453, "USDC")


def reader(standard, network="mainnet", height=9_700_000):
    from time import time
    from unittest.mock import AsyncMock
    from solslot_puzzles.eip712_helpers import MAINNET_GENESIS_CHALLENGE

    now = int(time())
    return AsyncMock(
        get_network_info_primary=AsyncMock(return_value=dict(
            network_name=network, network_prefix="xch", genesis_challenge=MAINNET_GENESIS_CHALLENGE.hex())),
        get_fee_estimate=AsyncMock(return_value=dict(
            full_node_synced=True, peak_height=height, node_time_utc=now,
            last_peak_timestamp=now, mempool_size=0, mempool_max_size=11_000_000_000,
            estimates=[standard, standard + 1], target_times=[300, 60])),
    )


def transfer(n=1, route=ROUTE, direction="deposit"):
    recipient = fingerprint(["recipient", n])
    return Transfer(GEN, fingerprint(["vault", n]), fingerprint(["owner", n % 83]),
                    fingerprint(["event", n]), direction, *route, *ROUTES[route],
                    recipient if direction == "deposit" else recipient[:40], 997, 600)


def terms(t, fee=MAX_ACTION_MOJOS):
    toll = 10**13 if t.direction == "deposit" else 10**9
    return quote(t, network_mojos=fee, toll=toll, tip_bps=30)


def lock(j, t, **kw):
    return j.reserve_action(t, terms(t), inputs=kw.get("inputs", (fingerprint(t.source),)), now=2)


@pytest.fixture
def journal(tmp_path):
    return NetworkJournal.provision(tmp_path / "fees.db", generation=GEN, reserve=RESERVE)


@pytest.mark.parametrize("route", ROUTES)
def test_user_pays_evm_toll_and_token_fee(route):
    inbound = terms(transfer(route=route))
    outbound = terms(transfer(route=route, direction="withdraw"))
    for q in (inbound, outbound):
        assert q.customer_pays_evm_gas is True and q.sponsor_network_mojos == 2_500_000_000
        assert q.sent_micro == q.received_micro + q.warp_fee_micro == 997000
    assert (inbound.warp_fee_micro, inbound.received_micro) == (2000, 995000)
    assert (outbound.warp_fee_micro, outbound.received_micro) == (2991, 994009)
    assert (inbound.customer_toll_wei, inbound.customer_toll_mojos, inbound.customer_backing_mojos) == (10**13, 0, 995)
    assert (outbound.customer_toll_wei, outbound.customer_toll_mojos, outbound.customer_backing_mojos) == (0, 10**9, 0)
    one = terms(replace(transfer(route=route), units=1000))
    assert (one.received_micro, one.warp_fee_micro) == (997000, 3000)


def test_atomic_precision_and_drift():
    t = transfer()
    for units in [2, 3, 333, 334, 666, 667, 999, 1000, 2**53 - 1]:
        q = terms(replace(t, units=units), 1)
        assert q.customer_backing_mojos * 1000 == q.received_micro
        assert q.warp_fee_micro == max(1, units * 30 // 10000) * 1000
        assert q.sponsor_network_mojos == 1
    for change in [dict(units=True), dict(units=1), dict(units=2**53), dict(units=2.1), dict(chain_id=True),
                   dict(chain_id=1), dict(asset_id=ROUTES[1, "USDC"][1]), dict(recipient="0"*64),
                   dict(source=""), dict(token="USDT"), dict(contract="0"*40)]:
        with pytest.raises(ValueError):
            terms(replace(t, **change))
    for fee in (-1, 2_500_000_001, True, 1.0):
        with pytest.raises(ValueError):
            terms(t, fee)
    for toll, bps in ((10**9, 30), (10**13, 31), (10**13, 30.0)):
        with pytest.raises(ValueError):
            quote(t, network_mojos=1, toll=toll, tip_bps=bps)


def test_refuse_changed_fees_and_no_zero_claim(journal):
    t = transfer()
    for f in (terms(t, 0), replace(terms(t), customer_pays_evm_gas=False),
              replace(terms(t), customer_toll_wei=0), replace(terms(t), warp_fee_micro=0)):
        with pytest.raises(ValueError):
            journal.reserve_action(t, f, inputs=(fingerprint(1),), now=1)
    assert journal.usage() == (0, 0)


def test_atomic_inputs_and_pending_recovery(journal):
    j, t = journal, transfer()
    assert lock(j, t) == lock(j, t) == "held"
    coin = fingerprint(88)
    for tx, inputs in [(t, (coin,)), (replace(t, owner=fingerprint(22)), (coin,)),
                       (transfer(2), (coin, fingerprint(t.source)))]:
        with pytest.raises(ValueError):
            lock(j, tx, inputs=inputs)
    assert lock(j, transfer(3), inputs=(coin,)) == "held"
    j.cancel(commitment(transfer(3), terms(transfer(3))))
    assert j.usage() == (1, MAX_ACTION_MOJOS)
    key = commitment(t, terms(t))
    j.start_once(key, fingerprint("plan"), now=3)
    j = NetworkJournal(j.path, generation=GEN, reserve=RESERVE)
    assert lock(j, t) == "pending"
    with pytest.raises(ValueError):
        j.cancel(key)
    with pytest.raises(ValueError):
        j.start_once(key, fingerprint("plan"), now=4)
    with pytest.raises(ValueError):
        j.confirm(key, fingerprint("wrong plan"), fingerprint("receipt"))
    j.confirm(key, fingerprint("plan"), fingerprint("receipt"))
    assert lock(j, t) == "confirmed"


def test_pin_and_expiry(journal):
    t = transfer()
    lock(journal, t)
    with pytest.raises(ValueError):
        journal.start_once(commitment(t, terms(t)), fingerprint(1), now=t.expires_at)
    with pytest.raises(ValueError):
        NetworkJournal(journal.path, generation=GEN, reserve=fingerprint("wrong"))
    with pytest.raises(FileExistsError):
        NetworkJournal.provision(journal.path, generation=GEN, reserve=RESERVE)
    with pytest.raises(FileNotFoundError):
        NetworkJournal(journal.path.parent / "missing", generation=GEN, reserve=RESERVE)


def test_one_campaign_under_contention(journal):
    assert (MAX_ACTIONS, MAX_TOTAL_MOJOS) == (1000, 2_500_000_000_000)
    routes = list(product(ROUTES, ("deposit", "withdraw")))
    def item(n):
        return transfer(n, *routes[n % len(routes)])
    for n in range(999):
        assert lock(journal, item(n)) == "held"
    def try_last(n):
        try:
            j = NetworkJournal(journal.path, generation=GEN, reserve=RESERVE)
            return lock(j, item(n)) == "held"
        except ValueError as exc:
            assert str(exc) == "Campaign limit reached"
            return False
    with ThreadPoolExecutor(max_workers=8) as pool:
        assert sum(pool.map(try_last, range(999, 1015))) == 1
    assert journal.usage() == (MAX_ACTIONS, MAX_TOTAL_MOJOS)
    assert lock(journal, item(0)) == "held"
    for n in range(1015, 1021):
        assert not try_last(n)


def test_only_network_fee_can_leave_reserve():
    from chia.types.blockchain_format.program import Program
    from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import puzzle_for_pk
    from chia_rs import AugSchemeMPL, Coin
    from solslot_api.warp_network_spend import plan
    import os

    pk = AugSchemeMPL.key_gen(os.urandom(32)).get_g1()
    ph = puzzle_for_pk(pk).get_tree_hash()
    a, b = (Coin(os.urandom(32), ph, 2_000_000_000) for _ in range(2))
    cust = Coin(os.urandom(32), Program.to(1).get_tree_hash(), 10**9)
    t = transfer(direction="withdraw")

    def check(values=(a, b), when=1):
        return plan(t, terms(t), customer_input=cust, fee_coins=values, reserve_pk=pk,
                    reserve_puzzle_hash=ph, now=when)

    p = check()
    assert p == check((b, a))
    assert p.change_mojos == 1_500_000_000
    assert sum(c.amount for c in p.unsigned.removals()) - sum(
        c.amount for c in p.unsigned.additions()) == MAX_ACTION_MOJOS
    assert all(c.puzzle_hash == ph for c in p.unsigned.additions())
    for values in [(a,), (a, a), (a, cust), ()]:
        with pytest.raises(ValueError):
            check(values)
    with pytest.raises(ValueError):
        check(when=t.expires_at)


def test_expiration_never_recycles_uncertain_funds(journal):
    a, b = transfer(1), transfer(2)
    lock(journal, a)
    lock(journal, b)
    key = commitment(a, terms(a))
    journal.start_once(key, fingerprint("plan"), now=599)
    assert journal.expire_unused(now=599) == 0
    assert journal.expire_unused(now=600) == 1
    assert journal.expire_unused(now=601) == 0
    assert lock(journal, a) == "pending"
    assert lock(journal, b) == "cancelled"
    assert journal.usage() == (1, MAX_ACTION_MOJOS)
    with pytest.raises(ValueError):
        lock(journal, transfer(3), inputs=(fingerprint(a.source),))
    assert lock(journal, transfer(4), inputs=(fingerprint(b.source),)) == "held"


def test_private_files(journal):
    journal.path.chmod(0o644)
    with pytest.raises(ValueError):
        journal.usage()
    journal.path.chmod(0o600)
    alias = journal.path.with_name("alias")
    alias.symlink_to(journal.path)
    with pytest.raises(ValueError):
        NetworkJournal(alias, generation=GEN, reserve=RESERVE)
    alias = journal.path.with_name("link")
    alias.hardlink_to(journal.path)
    with pytest.raises(ValueError):
        journal.usage()


@pytest.mark.parametrize("amounts", [(MAX_ACTION_MOJOS,), (2_000_000_000, 2_000_000_000)])
def test_exact_aggregate_and_attempt_race(tmp_path, amounts):
    import os
    import chia_rs
    from chia.consensus.default_constants import DEFAULT_CONSTANTS
    from chia.consensus.condition_tools import conditions_dict_for_solution, pkm_pairs_for_conditions_dict
    from chia.types.blockchain_format.program import Program
    from chia.types.coin_spend import make_spend
    from chia.types.condition_opcodes import ConditionOpcode as Op
    from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import (
        DEFAULT_HIDDEN_PUZZLE_HASH, calculate_synthetic_secret_key, puzzle_for_pk,
    )
    from chia_rs import AugSchemeMPL, Coin, G2Element, SpendBundle
    from solslot_api.warp_network_spend import plan, register_plan

    secret = AugSchemeMPL.key_gen(os.urandom(32))
    pk = secret.get_g1()
    origin = puzzle_for_pk(pk).get_tree_hash()
    journal = NetworkJournal.provision(tmp_path / "fees.db", generation=GEN, reserve=origin.hex())
    coins = tuple(Coin(os.urandom(32), origin, amount) for amount in amounts)
    # This puzzle only tests the paired announcement and value accounting.
    # It is never an owner or asset verifier.
    test_puzzle = Program.to(1)
    user = Coin(os.urandom(32), test_puzzle.get_tree_hash(), 10**9)
    t = transfer()
    q = terms(t)
    p = plan(t, q, customer_input=user, fee_coins=coins, reserve_pk=pk, reserve_puzzle_hash=origin, now=1)
    fee_spends = p.unsigned.coin_spends

    def build(value=user.amount, message=p.customer_message):
        conditions = [[Op.CREATE_COIN, user.puzzle_hash, value],
                      [Op.CREATE_COIN_ANNOUNCEMENT, message],
                      [Op.ASSERT_COIN_ANNOUNCEMENT, p.required_response]]
        customer = make_spend(user, test_puzzle, Program.to(conditions))
        return SpendBundle([customer, *fee_spends], G2Element())

    unsigned = build()

    def record(bundle=unsigned, inputs=(user,), fee=MAX_ACTION_MOJOS, clock=lambda: 2):
        return asyncio.run(register_plan(journal, t, q, customer_input=user, fee_coins=coins,
                             reserve_pk=pk, verified_inputs=inputs, unsigned=bundle, clock=clock,
                             previous_tx_height=9_700_000, peak=9_700_000, provider=reader(fee)))

    for bad in [build(value=user.amount-1), build(message=os.urandom(32)),
                SpendBundle(unsigned.coin_spends[:-1], G2Element()), p.unsigned]:
        with pytest.raises(ValueError):
            record(bad)
    with pytest.raises(ValueError):
        record(inputs=(user, *coins))
    with pytest.raises(ValueError, match="Reprice"):
        record(fee=MAX_ACTION_MOJOS-1)
    with pytest.raises(ValueError, match="Expired during"):
        record(clock=iter([2, t.expires_at]).__next__)
    assert journal.usage() == (0, 0)

    def attempt(_):
        try:
            return record()
        except ValueError:
            return None
    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = list(pool.map(attempt, range(8)))
    assert outcomes.count(unsigned.name().hex()) == 1 and outcomes.count(None) == 7
    synthetic = calculate_synthetic_secret_key(secret, DEFAULT_HIDDEN_PUZZLE_HASH)
    signatures = []
    cost = DEFAULT_CONSTANTS.MAX_BLOCK_COST_CLVM
    for spend in fee_spends:
        conditions = conditions_dict_for_solution(spend.puzzle_reveal, spend.solution, cost)
        for pubkey, msg in pkm_pairs_for_conditions_dict(
            conditions, spend.coin, DEFAULT_CONSTANTS.AGG_SIG_ME_ADDITIONAL_DATA
        ):
            assert pubkey == synthetic.get_g1()
            signatures.append(AugSchemeMPL.sign(synthetic, msg))
    assert len(signatures) == len(coins)
    signed = SpendBundle(unsigned.coin_spends, AugSchemeMPL.aggregate(signatures))
    flags = chia_rs.get_flags_for_height_and_constants(9_700_000, DEFAULT_CONSTANTS) | chia_rs.MEMPOOL_MODE

    def validate(sb):
        return chia_rs.validate_clvm_and_signature(sb, cost, DEFAULT_CONSTANTS, flags)[0]

    verified = validate(signed)
    assert verified.reserve_fee == verified.removal_amount - verified.addition_amount == MAX_ACTION_MOJOS
    for omitted in range(len(signed.coin_spends)):
        with pytest.raises(ValueError):
            validate(SpendBundle([s for i, s in enumerate(signed.coin_spends) if i != omitted],
                                 signed.aggregated_signature))
    journal.confirm(p.action, unsigned.name().hex(), signed.name().hex())
    assert journal.usage() == (1, MAX_ACTION_MOJOS)

@pytest.mark.asyncio
async def test_measure_only_the_additional_network_cost():
    from solslot_api.warp_network_spend import measured_quote

    async def read(node):
        return await measured_quote(node, transfer(direction="withdraw"), cost=181847587,
                                    peak=9_700_000, toll=10**9, tip_bps=30)
    already_paid = 10**9 + 997
    assert (await read(reader(1))).sponsor_network_mojos == 0
    assert (await read(reader(already_paid))).sponsor_network_mojos == 0
    node = reader(already_paid+1)
    assert (await read(node)).sponsor_network_mojos == 1
    node.get_fee_estimate.assert_awaited_once_with(cost=181847587, target_times=[300, 60], require_primary=True)
    for other in [reader(already_paid+1, "testnet11"), reader(already_paid+1, height=9_700_001),
                  reader(already_paid+MAX_ACTION_MOJOS+1)]:
        with pytest.raises(ValueError):
            await read(other)
