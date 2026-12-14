"""Offline arithmetic checks using the same native quote as primary settlement."""

from dataclasses import replace

import pytest
from solslot_puzzles.generation_batch_orders import primary_route_sols_distribution
from solslot_puzzles.sols_economics_v3 import SolsEconomicState

from solslot_api.sols_stripe.pricing import Budget, split


BOOTSTRAP = SolsEconomicState(False, 0, 0, 0, 0, 1, 1)
ACH = Budget("a", "ach", 75_750)
CREDIT = Budget("b", "card", 25_500, 250, 250, 250, "credit", True)


def test_ach_pays_only_one_technology_fee():
    quote, rows = split(BOOTSTRAP, [ACH])
    assert rows == [dict(order="a", gross=75_750, card=0, tech=750, principal=75_000, sols_mojos=261_261)]
    assert quote.used_bootstrap_price
    assert quote.reserve_sols_mojos_paid == 0
    assert quote.fresh_sols_mojos_minted == 261_261
    assert quote.next_state.reserve_sols_mojos == 1


@pytest.mark.parametrize("available,used,shortfall", [
    (0, 0, 217_500),
    (100_000, 100_000, 117_500),
    (217_499, 217_499, 1),
    (217_500, 217_500, 0),
    (300_000, 217_500, 0),
])
def test_dynamic_quote_preserves_anchor_and_uses_only_shortfall(available, used, shortfall):
    state = SolsEconomicState(True, 400_000_000, 0, 0, 1, 100_001 + available, 1 + available)
    quote, rows = split(state, [ACH])
    assert not quote.used_bootstrap_price
    assert rows[0]["sols_mojos"] == quote.seller_sols_mojos == used + shortfall == 217_500
    assert quote.reserve_sols_mojos_paid == used
    assert quote.fresh_sols_mojos_minted == shortfall
    assert quote.next_state.total_sols_mojos == state.total_sols_mojos + shortfall
    assert quote.next_state.reserve_sols_mojos == 1 + available - used
    assert quote.next_state.treasury_assets_micro_usd == state.treasury_assets_micro_usd


def test_reject_missing_reserve_anchor():
    with pytest.raises(ValueError):
        split(replace(BOOTSTRAP, reserve_sols_mojos=0), [ACH])


@pytest.mark.parametrize("count", range(1, 33))
def test_conservation_and_native_buyer_order(count):
    small, extra = divmod(75_750, count)
    orders = [Budget(str(i), "ach", small + int(i < extra)) for i in range(count)]
    quote, rows = split(BOOTSTRAP, orders)
    expected = primary_route_sols_distribution(quote.seller_sols_mojos, tuple(o.gross for o in orders))
    assert tuple(r["sols_mojos"] for r in rows) == expected
    assert [r["order"] for r in rows] == [o.order for o in orders]
    assert sum(r["principal"] for r in rows) == 75_000
    assert sum(r["tech"] for r in rows) == 750
    assert all(r["principal"] + r["tech"] + r["card"] == r["gross"] for r in rows)


def test_equal_fee_remainders_follow_original_order():
    orders = [Budget("z", "ach", 50), Budget("a", "ach", 50), Budget("b", "ach", 75_650)]
    _, rows = split(BOOTSTRAP, orders)
    assert [r["tech"] for r in rows] == [1, 0, 749]


def test_credit_deduction_reduces_allocation_and_does_not_change_gross():
    with pytest.raises(ValueError):
        split(BOOTSTRAP, [CREDIT, replace(ACH, gross=50_250)])
    _, paid = split(BOOTSTRAP, [CREDIT, replace(ACH, gross=50_500)])
    free_credit = Budget("b", "card", 25_500, funding_type="credit")
    _, free = split(BOOTSTRAP, [free_credit, replace(ACH, gross=50_250)])
    assert paid[0]["gross"] == free[0]["gross"] == 25_500
    assert paid[0]["sols_mojos"] == 87_087 < free[0]["sols_mojos"]
    assert paid[0]["card"] == paid[0]["tech"] == 250
    assert paid[1]["card"] == 0 and paid[1]["tech"] == 500
    assert sum(r["sols_mojos"] for r in paid) == 261_261


@pytest.mark.parametrize("kind", ["credit", "debit", "prepaid"])
def test_verified_card_without_deduction_matches_ach(kind):
    assert split(BOOTSTRAP, [replace(ACH, method="card", funding_type=kind)]) == split(BOOTSTRAP, [ACH])


@pytest.mark.parametrize("change", [
    dict(method="ach"), dict(method="wire"), dict(funding_type="debit"), dict(funding_type="prepaid"),
    dict(funding_type="unknown"), dict(disclosed_and_accepted=False), dict(disclosed_and_accepted=1),
    dict(cost_limit=249), dict(approved_limit=249), dict(approved_limit=0), dict(card_cost=True),
    dict(card_cost=-1), dict(gross=250), dict(gross=25_500.0), dict(order=""), dict(order=" b"),
])
def test_block_unauthorized_or_malformed_fee(change):
    with pytest.raises(ValueError):
        replace(CREDIT, **change).net()


def test_card_limit_is_rounded_down_on_net_budget():
    assert Budget("c", "card", 103, 3, 3, 3, "credit", True).net() == 100
    with pytest.raises(ValueError):
        Budget("c", "card", 102, 3, 3, 3, "credit", True).net()


@pytest.mark.parametrize("change", [
    dict(funding_type="credit"), dict(card_cost=1), dict(cost_limit=1), dict(approved_limit=1),
])
def test_ach_rejects_card_policy(change):
    with pytest.raises(ValueError):
        replace(ACH, **change).net()


@pytest.mark.parametrize("orders", [
    [], [replace(ACH, gross=75_749)], [replace(ACH, gross=75_751)],
    [replace(ACH, gross=37_875)] * 2, [Budget(str(i), "ach", 1) for i in range(33)],
])
def test_invalid_batch(orders):
    with pytest.raises(ValueError):
        split(BOOTSTRAP, orders)


@pytest.mark.parametrize("change", [dict(price=74_999), dict(tech=751), dict(mark=870_000_001),
                                     dict(price=75_000.0), dict(tech=True)])
def test_reject_modified_terms(change):
    with pytest.raises(ValueError):
        split(BOOTSTRAP, [ACH], **change)
