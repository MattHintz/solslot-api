"""Calculate a sponsored whole-deed quote, without charging or authorizing a sale.

All amounts are USD cents except the valuation in micro-USD and SOLS in mojos.
The caller supplies authenticated economic state and independently verified
funding type, fee ceilings and assent. These values are never proof of approval,
payment, available backing, or delivery.
"""

from dataclasses import dataclass

from solslot_puzzles.generation_batch_orders import (
    MAX_BATCH_ORDERS,
    primary_route_sols_distribution,
)
from solslot_puzzles.sols_economics_v3 import SolsEconomicState, quote_deed_to_sols


def need(condition, message):
    if not condition:
        raise ValueError(message)


def nat(value):
    return type(value) is int and 0 <= value < 2**63


@dataclass(frozen=True)
class Budget:
    """One gross budget with a zero card deduction by default."""

    order: str
    method: str
    gross: int
    card_cost: int = 0
    cost_limit: int = 0
    approved_limit: int = 0
    funding_type: str = ""
    disclosed_and_accepted: bool = False

    def net(self) -> int:
        need(type(self.order) is str and 0 < len(self.order) <= 128
             and self.order.strip() == self.order, "original order required")
        need(all(nat(v) for v in (self.gross, self.card_cost, self.cost_limit, self.approved_limit))
             and self.gross > self.card_cost, "invalid cents")
        need(type(self.disclosed_and_accepted) is bool, "invalid assent")
        if self.method == "ach":
            need(self.funding_type == "" and not (self.card_cost or self.cost_limit or self.approved_limit),
                 "ACH cannot include a card cost")
        elif self.method == "card":
            need(self.funding_type in ("credit", "debit", "prepaid"), "unverified funding type")
            if self.card_cost:
                need(self.disclosed_and_accepted and self.funding_type == "credit",
                     "credit deduction requires disclosure and assent")
                # This calculation only limits the deduction. Independent approval
                # may set a lower limit or prohibit it entirely.
                ceiling = (self.gross - self.card_cost) * 3 // 100
                need(self.card_cost <= min(self.cost_limit, self.approved_limit, ceiling),
                     "card cost exceeds limit")
        else:
            raise ValueError("unexpected method")
        return self.gross - self.card_cost


def split(state: SolsEconomicState, orders, *, price=75_000, tech=750, mark=870_000_000):
    """Quote the fixed scenario in canonical buyer order using native allocation.

    The sponsor still must fund the exact native tender. The projected reserve
    use and issuance shortfall come from the protocol's quote for this state.
    """
    terms = price, tech, mark
    need(all(nat(v) for v in terms) and terms == (75_000, 750, 870_000_000),
         "different inventory terms")
    need(isinstance(orders, (list, tuple)) and 1 <= len(orders) <= MAX_BATCH_ORDERS,
         "invalid batch size")
    orders = tuple(orders)
    need(all(type(order) is Budget for order in orders), "invalid budget")
    weights = tuple(order.net() for order in orders)
    need(len({order.order for order in orders}) == len(orders), "duplicate order")
    total = sum(weights)
    need(total == price + tech, "whole exact funding required")

    quote = quote_deed_to_sols(state, deed_value_micro_usd=mark)
    payouts = primary_route_sols_distribution(quote.seller_sols_mojos, weights)

    # Allocate the single technology fee by largest remainder. Ties follow
    # the native buyer order. Each row must retain a positive principal.
    fees = [weight * tech // total for weight in weights]
    ranks = sorted(range(len(weights)), key=lambda i: (-(weights[i] * tech % total), i))
    for i in ranks[:tech - sum(fees)]:
        fees[i] += 1
    need(all(weight > fee for weight, fee in zip(weights, fees, strict=True)), "below cent precision")
    rows = [
        dict(order=order.order, gross=order.gross, card=order.card_cost, tech=fee,
             principal=weight - fee, sols_mojos=payout)
        for order, weight, fee, payout in zip(orders, weights, fees, payouts, strict=True)
    ]
    return quote, rows
