"""Offline Chia settlement with synthetic inputs and a funded test counterparty.
This checks CNI offer compatibility and recipient attribution, not issuance or a real fill.
"""

from types import SimpleNamespace as NS

import pytest
from chia.consensus.default_constants import DEFAULT_CONSTANTS
from chia.wallet.cat_wallet.cat_utils import (
    CAT_MOD,
    SpendableCAT,
    construct_cat_puzzle,
    unsigned_spend_bundle_for_spendable_cats,
)
from chia.wallet.conditions import CreateCoin
from chia.wallet.lineage_proof import LineageProof
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import (
    DEFAULT_HIDDEN_PUZZLE_HASH,
    calculate_synthetic_secret_key,
    puzzle_for_pk,
    solution_for_conditions,
)
from chia.wallet.trading.offer import OFFER_MOD_HASH, Offer
from chia_rs import (
    AugSchemeMPL,
    Coin,
    get_flags_for_height_and_constants,
    validate_clvm_and_signature,
)
from chia_rs.sized_ints import uint64
from sdk import make_offer, vault
from solslot_puzzles.generation_batch_orders import (
    combine_buyer_orders,
    inspect_buyer_offer,
)
from solslot_puzzles.native_offer_file import aggregate_offers
from solslot_puzzles.primary_purchase_v2_driver import chia_cat_driver
from test_market import published_book

from solslot_api.cloud_sols.market import (
    GENERATION,
    SOLS,
    TOKENS,
    binary,
    parse_signed_order,
)
from solslot_api.sols_delivery_receipt import (
    confirmed_delivery,
    delivery_rows,
    hx,
    puzzle,
)
from tests.test_sunnymeade_sols import b, setup
from tests.test_vault_card_mainnet_consensus import signed_spends


def opposite(asset, amount, sols):
    sk = AugSchemeMPL.key_gen(bytes(b(43)))
    key = calculate_synthetic_secret_key(sk, DEFAULT_HIDDEN_PUZZLE_HASH)
    wallet = puzzle_for_pk(sk.get_g1())
    qty = uint64(sols)
    lineage = LineageProof(b(20), wallet.get_tree_hash(), qty)
    cat = construct_cat_puzzle(CAT_MOD, SOLS, wallet)
    parent = Coin(b(20), cat.get_tree_hash(), qty)
    coin = Coin(parent.name(), cat.get_tree_hash(), qty)
    requested = Offer.notarize_payments(
        {asset: [CreateCoin(wallet.get_tree_hash(), uint64(amount))]}, [coin]
    )
    drivers = {SOLS: chia_cat_driver(SOLS), asset: chia_cat_driver(asset)}
    conditions = [
        [51, OFFER_MOD_HASH, qty],
        *[v.to_program() for v in Offer.calculate_announcements(requested, drivers)],
    ]
    legs = unsigned_spend_bundle_for_spendable_cats(
        CAT_MOD,
        [
            SpendableCAT(
                coin,
                SOLS,
                wallet,
                solution_for_conditions(conditions),
                lineage_proof=lineage,
            )
        ],
    ).coin_spends
    signed, count = signed_spends(legs, [key], "mainnet")
    assert count == 1
    return Offer(requested, signed, drivers), wallet.get_tree_hash()


@pytest.mark.parametrize("asset", list(TOKENS))
@pytest.mark.parametrize("extra", [0, 8123])
async def test_cni_delivery(tmp_path, monkeypatch, asset, extra):
    app, _now, book = await setup(tmp_path, monkeypatch)
    (q,) = [q for q in await published_book(app).quotes() if q.asset == asset]
    v, _ = vault()
    pay = binary(asset)
    offer = parse_signed_order(make_offer(q, extra))
    order = inspect_buyer_offer(
        offer,
        generation=binary(GENERATION),
        sols_asset=SOLS,
        sols_driver=chia_cat_driver(SOLS),
        payment_asset=pay,
        destination_inner_hash=v.primary,
        approved_payment_assets=book.approved_assets,
    )
    batch = combine_buyer_orders((order,))
    counter, seller = opposite(pay, q.paid, q.received)
    both = aggregate_offers([order.offer(), counter])
    assert both.is_valid()
    bundle = both.to_valid_spend()
    flags = get_flags_for_height_and_constants(9731231, DEFAULT_CONSTANTS)
    conditions, _, _ = validate_clvm_and_signature(
        bundle, DEFAULT_CONSTANTS.MAX_BLOCK_COST_CLVM, DEFAULT_CONSTANTS, flags
    )
    assert conditions.before_seconds_absolute == q.expiry
    spent = {coin.name() for coin in bundle.removals()}
    final = [c for c in bundle.additions() if c.name() not in spent]
    expected = [
        (v.coin.puzzle_hash, 1),
        (puzzle(SOLS, v.primary), q.received),
        (puzzle(pay, seller), q.paid),
    ]
    if extra:
        expected.append((puzzle(pay, v.primary), extra))
    assert sorted((c.puzzle_hash, int(c.amount)) for c in final) == sorted(expected)
    settlement = NS(
        batch=batch,
        buyer_change=(0,),
        bundle=bundle,
        receipts=[NS(deed_to_sols_quote=NS(seller_sols_mojos=q.received))],
    )
    (proof,) = delivery_rows(settlement, SOLS)
    assert proof["deliveredSolsCoinIds"] == [
        hx(c.name()) for c in final if c.puzzle_hash == puzzle(SOLS, v.primary)
    ]
    fields = {
        "generationId": GENERATION,
        "operationId": hx(b(13)),
        "transactionId": hx(bundle.name()),
        "confirmedHeight": 1,
    }
    terms = {
        "orderId": hx(order.order_id),
        "destinationInnerHash": hx(v.primary),
        "paymentAmount": str(q.paid),
    }
    row = dict(
        **terms,
        netPaymentAmount=str(q.paid),
        minimumSolsAmount=str(q.received),
        changeAmount="0",
        **proof,
    )
    review = {
        "generationId": GENERATION,
        "buyers": [row],
        "orderIds": [terms["orderId"]],
        "solsDeliveryAsset": hx(SOLS),
        "solsPaymentAsset": asset,
        "paymentDecimals": 3,
    }
    operation = dict(
        **fields,
        stage="CONFIRMED",
        network="mainnet",
        kind="PRIMARY_SOLS_BATCH",
        review=review,
    )
    receipt = dict(
        **fields,
        **terms,
        stage="FILLED",
        paymentAsset=asset,
        solsAmount=str(q.received),
        errorCode=None,
    )
    assert confirmed_delivery(receipt, operation, SOLS)["deliveredSolsAmount"] == str(
        q.received
    )
    assert not confirmed_delivery(
        dict(receipt, destinationInnerHash=hx(seller)), operation, SOLS
    )
