"""Validate card basket dimensions independently of transaction authority."""
from solslot_puzzles.payment_artifacts_v3 import MAX_PURCHASE_BATCH_QUANTITY


def permits_quantity(network, mode, bank_configuration, quantity):
    if type(quantity) is not int or not 1 <= quantity <= MAX_PURCHASE_BATCH_QUANTITY:
        return False
    if (network, mode) not in {("mainnet", "live"), ("testnet11", "test")}:
        return False
    return quantity == 2 or ((network, mode) == ("mainnet", "live") and not bank_configuration)


def funding_roles(binding):
    quantity = len(binding["reserved_coin_ids"])
    # Historical Testnet funding records may omit mode. They retain only the original pair.
    mode = binding.get("mode", "test" if binding.get("network") == "testnet11" else None)
    if not permits_quantity(binding.get("network"), mode, binding.get("bank_payment_configuration"), quantity):
        raise ValueError("Card allocation quantity differs")
    return ("receipt_parent", "receipt_fee", "delivery_fee", *(f"return_{i}" for i in range(quantity)))


def _mainnet_limits(height, node_limit):
    from chia.consensus.default_constants import DEFAULT_CONSTANTS
    from chia_rs.sized_ints import uint32

    limit = int(DEFAULT_CONSTANTS.MAX_BLOCK_COST_CLVM) // 2
    if type(height) is not int or not 0 < height < 2**32:
        raise ValueError("Missing verified mainnet height")
    if node_limit is not None:
        if type(node_limit) is not int or node_limit <= 0:
            raise ValueError("Invalid node transaction limit")
        limit = min(limit, node_limit)
    return DEFAULT_CONSTANTS, uint32(height), limit


def check_mainnet_card_shape(transitions, terms, receipt_probe, height, *, node_limit=None):
    """Reject an oversized or non-runnable selection before presenting a charge.

    The receipt uses a placeholder payment hash. These are unsubmitted, unsigned
    spends without sponsorship, not a substitute for validating the final payment,
    signatures, fee-bearing spends or current unspent inventory.
    """
    from chia.types.blockchain_format.program import Program
    from chia.wallet.puzzles.singleton_top_layer_v1_1 import SINGLETON_MOD_HASH, lineage_proof_for_coinsol
    from chia_rs import G2Element, SpendBundle, get_conditions_from_spendbundle
    from solslot_puzzles.stripe_settlement_v1_driver import (
        build_external_primary_batch_offer_v5, prepare_purchase_batch_receipt_offer,
    )

    constants, height, limit = _mainnet_limits(height, node_limit)
    receipt, coin, receipt_spend = receipt_probe
    structs = tuple(Program.to((SINGLETON_MOD_HASH, (t.deed_launcher_id, t.deed_launcher_puzzle_hash))) for t in terms)
    offer = prepare_purchase_batch_receipt_offer(receipt_spend=receipt_spend, receipt=receipt,
        terms=terms, deed_singleton_structs=structs)
    delivery = build_external_primary_batch_offer_v5(receipt_offer=offer, receipt_coin=coin, receipt=receipt,
        deed_coins=tuple(t.reserved_coin for t in transitions), deed_singleton_structs=structs,
        lineage_proofs=tuple(lineage_proof_for_coinsol(t.spend) for t in transitions),
        terms=terms, reservations=tuple(t.reservation for t in transitions))
    reserve = SpendBundle([t.spend for t in transitions], G2Element())
    for bundle in (reserve, delivery.to_valid_spend()):
        conditions = get_conditions_from_spendbundle(bundle, limit, constants, height)
        if not 0 < conditions.cost <= limit:
            raise ValueError("Card basket exceeds the single-transaction cost limit")


def require_mainnet_card_bundle_cost(bundle, height, *, node_limit=None):
    """Check the complete signed spend under current height rules and an individual tx ceiling.

    The default is the Chia mempool manager's individual limit. A node may impose a
    lower limit. This read does not check unspent coins, timelocks, fees, or admission.
    """
    from chia_rs import MEMPOOL_MODE, get_flags_for_height_and_constants, validate_clvm_and_signature

    constants, height, limit = _mainnet_limits(height, node_limit)
    if not bundle.coin_spends:
        raise ValueError("Card bundle contains no coin spends")
    flags = get_flags_for_height_and_constants(height, constants) | MEMPOOL_MODE
    conditions, *_ = validate_clvm_and_signature(bundle, limit, constants, flags)
    if not 0 < conditions.cost <= limit:
        raise ValueError("Card bundle exceeds the single-transaction cost limit")
    return int(conditions.cost)
