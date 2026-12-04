"""Authorize only the retained two-deed card receipt or delivery at the private sender."""
from dataclasses import replace
from hashlib import sha256

from chia_rs.sized_bytes import bytes32
from solslot_api.kos_exact_execution import ExactExecutionAction
from solslot_api.stripe_delivery_worker import _bound_outputs, _operation_output_ids


class ScopedSender:
    def __init__(self, delegate, *, receipt_store, order_store, release, purchase, batch,
                 max_fee, allow_until, clock):
        self.delegate = delegate
        self.orders = order_store
        self.receipts = receipt_store
        self.release = release
        self.purchase = purchase
        self.batch = batch
        self.max_fee = max_fee
        self.allow_until = allow_until
        self.clock = clock

    async def release_ready(self, sha):
        return self.clock() < self.allow_until and await self.delegate.release_ready(sha)

    async def dispatch(self, request, prepared):
        if (self.clock() >= self.allow_until
                or '0x' + request.purchase_id.hex() != self.purchase
                or '0x' + request.artifact_hash.hex() != self.batch
                or request.refund_continuation is not None
                or not 0 < prepared.fee_mojos <= self.max_fee):
            raise ValueError('Different exact card handoff')
        order = self.orders.by_release(self.release)
        if not order or (order.purchase_id, order.release_id, order.batch_hash) != (
            self.purchase, self.release, self.batch
        ):
            raise ValueError('Missing original card order')
        operation = self.receipts.get(self.purchase)
        if (operation.purchase_id != self.purchase
                or operation.receipt_hash != '0x' + request.claim_hash.hex()):
            raise ValueError('Different original card receipt')
        if request.action == ExactExecutionAction.RECEIPT:
            bundle = operation.receipt_funding_bundle
            exact = operation.receipt_funding_exact_bundle
            ids = (operation.receipt_coin_id,)
        elif request.action == ExactExecutionAction.DELIVER:
            deeds, proceeds = _operation_output_ids(operation)
            if len(deeds) != 2 or len(proceeds) != 2:
                raise ValueError('Expected both deeds and both proceeds')
            bundle = operation.delivery_bundle
            exact = operation.delivery_exact_bundle
            ids = (*deeds, *proceeds)
        else:
            raise ValueError('Unsupported card sender operation')
        if (exact != prepared.to_json() or not bundle
                or _bound_outputs(bundle, ids) != request.expected_outputs):
            raise ValueError('The handoff differs from the retained exact native spend')
        # The original sender journals claim_hash globally. Both phases concern
        # the same Stripe receipt, but each signed execution needs its own ID.
        # Keep the receipt phase unchanged. Map only the validated delivery;
        # the same receipt always maps to the same delivery claim across orders.
        if request.action == ExactExecutionAction.DELIVER:
            request = replace(request, claim_hash=delivery_execution_claim(request.claim_hash))
        return await self.delegate.dispatch(request, prepared)


def delivery_execution_claim(receipt_hash: bytes32) -> bytes32:
    return bytes32(sha256(b"SOLSLOT_FIELD_CARD_KOS_DELIVERY_V1\x00" + bytes(receipt_hash)).digest())
