"""Read-only evidence for an owner review after a paid direct order cannot deliver."""

from solslot_puzzles.payment_artifacts_v3 import purchase_batch_from_json
from solslot_puzzles.sepolia_primary_payment import is_sepolia_usdc
from .external_settlement import base_evidence_hash
from .inventory_recovery import hx, observe_timeout_batch
from .payment_purchase_store import PaymentPurchaseConflict
from .stripe_delivery_store import DELIVERY_SMARTDEED, PAYMENT_RAIL_BASE_USDC


async def review_direct_returns(store, node, operation):
    """Never submit a return, change the inventory cursor, or authorize a payout."""
    stored, rows, _, _ = before = store.inventory_status_snapshot(operation.purchase_id)
    if (stored.rail not in ('base_usdc', 'evm_usdc')
            or operation.payment_rail != PAYMENT_RAIL_BASE_USDC or operation.delivery_kind != DELIVERY_SMARTDEED
            or operation.confirmation_height is not None or operation.settlement_authorization is not None
            or not stored.external_message or operation.evidence != stored.external_message
            or operation.external_payment_id != stored.external_message.get('globalPaymentId')
            or stored.purchase_artifact.get('schema') != 'solslot.purchase-batch.v1'
            or stored.inventory_state != 'CONFIRMED' or stored.inventory_extension_receipts):
        raise PaymentPurchaseConflict('A paid, unresolved Sepolia deed batch and its original reservations are required')
    batch = purchase_batch_from_json(stored.purchase_artifact)
    evidence = stored.external_message
    if (batch.quantity != 2 or len(rows) != 2 or stored.purchase_id != hx(batch.purchase_id)
            or stored.artifact_hash != hx(batch.batch_hash) or batch.total_rail_amount != 1_000_000
            or str(evidence.get('amount')) != str(batch.total_rail_amount)
            or any(not is_sepolia_usdc(child) or child.rail_chain_id != evidence.get('source', {}).get('chainId')
                   or hx(child.rail_asset_id)[-40:] != str(evidence.get('settlementToken', '')).lower().removeprefix('0x')
                   for child in batch.artifacts)):
        raise PaymentPurchaseConflict('Original payment and the two signed reservation assets must match')
    returned = await observe_timeout_batch(node, 'testnet11', stored, rows, reviewed_sepolia_pair=True)
    if store.inventory_status_snapshot(stored.purchase_id) != before:
        raise PaymentPurchaseConflict('Recheck the saved purchase after its inventory changed')
    return {'state': 'BOTH_DEEDS_RETURNED', 'nextAction': 'OWNER_REFUND_REVIEW', 'purchaseId': stored.purchase_id,
            'artifactHash': stored.artifact_hash, 'globalPaymentId': operation.external_payment_id,
            'depositor': evidence['depositor'], 'sourceChainId': evidence['source']['chainId'],
            'spoke': evidence['source']['spoke'], 'token': evidence['settlementToken'],
            'amountAtomic': batch.total_rail_amount, 'depositEvidenceHash': hx(base_evidence_hash(evidence)),
            'chia': returned, 'automaticRefundAuthorized': False}
