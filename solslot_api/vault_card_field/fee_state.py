"""Reconstruct fee commitments from the retained two-item order and native runtime records."""
from chia_rs import SpendBundle
from solslot_puzzles.stripe_settlement_v1_driver import curry_purchase_batch_settlement_receipt
from solslot_api import vault_stripe_protection as cover
from .private_fee_policy import NativeStage


def stage_from_worker(worker, scope, order, role, *, buyer_window_live, purchases=None):
    if ((order.network,order.mode,order.bank_payment_configuration) != ('testnet11','test',None)
            or (order.release_id,order.purchase_id,order.batch_hash,order.vault_launcher_id)
                != (scope.release,scope.purchase,scope.batch,scope.vault)
            or tuple(order.original_coin_ids) != tuple(scope.original_ids)
            or tuple(order.reserved_coin_ids) != tuple(scope.held_ids)):
        raise ValueError('Different native purchase')
    order.check()
    sources = purchases if purchases is not None else cover.records(worker)
    saved = sources.get(scope.purchase)
    if saved.purchase_artifact != order.batch or saved.inventory_expires_at != order.expires_at:
        raise ValueError('Different saved inventory')
    binding = dict(purchase=scope.purchase,release=scope.release,batch=scope.batch,vault=scope.vault)
    if purchases is not None:
        items = cover.timeout_items(purchases, scope.purchase)
        if (tuple(item.launcher for item in items) != order.deed_launcher_ids
                or tuple(cover.hx(item.reservation_spend.coin.name()) for item in items) != scope.original_ids
                or tuple(cover.hx(item.release_spend.coin.name()) for item in items) != scope.held_ids):
            raise ValueError('Independent native reservations differ from the approved pair')
    if role == 'reservation':
        if not saved.inventory_bundle or saved.inventory_state != 'PREPARED':
            raise ValueError('Reservation already sent or unavailable')
        return NativeStage(**binding,state='PREPARED',protocol=saved.inventory_bundle,buyer_window_live=buyer_window_live)
    row = cover.card(worker,scope.purchase)
    if (not row or row['binding'] != cover.bound(order) or row['till'] != worker.faucet.address_hex
            or any(row['coins'][r] != c for r,c in scope.coins.items() if r != 'reservation')):
        raise ValueError('Native funding assignment changed')
    if role.startswith('return_'):
        if purchases is None:
            raw = cover.planned_bundle(worker,row,role)
        else:
            from chia_rs import G2Element
            raw = SpendBundle([items[int(role[-1])].release_spend], G2Element())
        return NativeStage(**binding,state=row['state'],protocol=raw.to_json_dict())
    op = worker.store.get(scope.purchase)
    cover.paid(worker,op)
    if not row['payment'] or op.evidence.get('paymentIntentId') != row['payment']:
        raise ValueError('Original payment missing')
    paid_at = int(op.evidence['observedAt'])
    if role == 'receipt_parent':
        batch, receipt, terms = worker._receipt_terms(op)
        if '0x'+batch.batch_hash.hex() != scope.batch or batch.quantity != 2:
            raise ValueError('Different receipt terms')
        puzzle = curry_purchase_batch_settlement_receipt(terms)
        return NativeStage(**binding,state=row['state'],paid_at=paid_at,receipt_puzzle=bytes(puzzle.get_tree_hash()),
                           receipt_hash=bytes(receipt.receipt_hash),receipt_program=bytes(puzzle))
    raw = cover.planned_bundle(worker,row,role)
    return NativeStage(**binding,state=row['state'],paid_at=paid_at,protocol=raw.to_json_dict())
