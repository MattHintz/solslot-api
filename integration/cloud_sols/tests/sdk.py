import os
import subprocess
from pathlib import Path

from chia.types.blockchain_format.program import Program
from chia.wallet.cat_wallet.cat_utils import (
    CAT_MOD,
    SpendableCAT,
    construct_cat_puzzle,
    unsigned_spend_bundle_for_spendable_cats,
)
from chia.wallet.conditions import CreateCoin
from chia.wallet.lineage_proof import LineageProof
from chia.wallet.trading.offer import OFFER_MOD_HASH, Offer
from chia.wallet.wallet_spend_bundle import WalletSpendBundle
from chia_rs import Coin, CoinSpend, G2Element
from chia_rs.sized_ints import uint64
from solslot_puzzles.primary_purchase_v2_driver import chia_cat_driver

from solslot_api.cloud_sols.market import SOLS, binary
from solslot_api.cloud_sols.vault import Vault, full_hash

BIN = Path(os.environ["CARGO_TARGET_DIR"]) / "debug"
SEED = "64" * 32


def fixture(*args):
    return subprocess.check_output(
        [BIN / "examples/fixture", SEED, *args], text=True, env={}
    ).strip()


def vault():
    l, c, p = [binary(x) for x in fixture().split()]
    return Vault("Wallet_test", l, p, Coin(l, full_hash(l, c), uint64(1))), c


def make_offer(q, change=0, substitute=False):
    v, _c = vault()
    asset = binary(q.asset)
    amount = uint64(q.paid + change)
    ph = construct_cat_puzzle(CAT_MOD, asset, v.primary).get_tree_hash_precalc(
        v.primary
    )
    prev = Coin(binary("28" * 32), ph, amount)
    coin = Coin(prev.name(), ph, amount)
    line = LineageProof(prev.parent_coin_info, v.primary, amount)
    requested = Offer.notarize_payments(
        {SOLS: [CreateCoin(v.primary, uint64(q.received))]}, [coin]
    )
    drivers = {SOLS: chia_cat_driver(SOLS), asset: chia_cat_driver(asset)}
    conditions = [[51, OFFER_MOD_HASH, q.paid], [85, q.expiry]]
    if change:
        conditions.append([51, binary("29" * 32) if substitute else v.primary, change])
    conditions.extend(
        a.to_program() for a in Offer.calculate_announcements(requested, drivers)
    )
    delegated = Program.to((1, conditions))
    ctrl, inner = [
        CoinSpend.from_bytes(bytes.fromhex(x))
        for x in fixture(
            bytes(delegated).hex(), prev.name().hex(), str(amount), coin.name().hex()
        ).split()
    ]
    assert ctrl.coin == v.coin
    cat = SpendableCAT(
        coin,
        asset,
        Program.from_bytes(bytes(inner.puzzle_reveal)),
        Program.from_bytes(bytes(inner.solution)),
        lineage_proof=line,
    )
    (leg,) = unsigned_spend_bundle_for_spendable_cats(CAT_MOD, [cat]).coin_spends
    return Offer(
        requested, WalletSpendBundle([ctrl, leg], G2Element()), drivers
    ).to_bech32()
