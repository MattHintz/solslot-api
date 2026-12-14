"""Synthetic attribution and authenticated Mainnet receipt tests."""
from types import SimpleNamespace as Obj

import pytest
from chia.wallet.trading.offer import OFFER_MOD_HASH
from chia_rs import Coin
from chia_rs.sized_bytes import bytes32
from solslot_api.generation_sols_batch_routes import order_status
from solslot_api.generation_sols_batches import GenerationSolsOrderBook, DELIVERY_PENDING, DELIVERY_CONFIRMED
from solslot_api.generation_sols_batch_assets import MAINNET_SOLS_TENDERS
from solslot_api.sols_delivery_receipt import delivery_rows, hx, puzzle


def key(n):
    return bytes32(bytes([n]) * 32)


ASSET, DEST = key(1), key(2)
ORDER, OPERATION, GENERATION, TX = [hx(key(i)) for i in range(3, 7)]


def grouped(amounts=(40, 60, 80, 20), *, consumed=False):
    parent = Coin(key(21), puzzle(ASSET, OFFER_MOD_HASH), 200)
    outputs = [Coin(parent.name(), puzzle(ASSET, DEST), n) for n in amounts]
    bundle = Obj(removals=lambda: [parent, *outputs[:int(consumed)]], additions=lambda: outputs)
    orders = [Obj(destination_inner_hash=DEST, sols_amount=n, payment_amount=110) for n in (40, 80)]
    return Obj(batch=Obj(orders=orders), buyer_change=(10, 10), bundle=bundle,
               receipts=[Obj(deed_to_sols_quote=Obj(seller_sols_mojos=200))])


def test_shared_destination_and_change_are_attributed_once_per_order():
    settlement = grouped()
    rows = delivery_rows(settlement, ASSET)
    assert [row['deliveredSolsAmount'] for row in rows] == ['100', '100']
    assert [cid for row in rows for cid in row['deliveredSolsCoinIds']] == [
        hx(c.name()) for c in settlement.bundle.additions()]


@pytest.mark.parametrize('fault', ['duplicate', 'missing', 'wrong_asset', 'extra', 'spent_in_bundle'])
def test_incomplete_or_ambiguous_attribution_blocks_preparation(fault):
    amounts = {'duplicate': (40, 60, 40, 60), 'missing': (40, 60, 80),
               'extra': (40, 60, 80, 20, 3)}.get(fault, (40, 60, 80, 20))
    with pytest.raises(ValueError, match='SOLS_OUTPUT'):
        delivery_rows(grouped(amounts, consumed=fault == 'spent_in_bundle'), key(33) if fault == 'wrong_asset' else ASSET)


@pytest.mark.parametrize('fault', [None, 'pending', 'wrong_height', 'wrong_tx', 'wrong_owner', 'legacy', 'bad_coin', 'pending_error', 'negative_change',
                                   'duplicate', 'wrong_generation', 'under_minimum', 'wrong_issuer',
                                   'missing_journal', 'missing_operation', 'unavailable', 'noncanonical'])
def test_receipt_publishes_only_its_exact_confirmed_outputs(fault):
    ids = [ORDER, hx(key(8))]
    receipt = dict(orderId=ORDER, stage='FILLED', generationId=GENERATION, operationId=OPERATION,
                   transactionId=TX, confirmedHeight=64, destinationInnerHash=hx(DEST),
                   paymentAsset=min(MAINNET_SOLS_TENDERS), nextAction=DELIVERY_CONFIRMED, paymentAmount='110', solsAmount='40', errorCode=None)
    rows = [dict(orderId=i, paymentAmount='110', netPaymentAmount='100', minimumSolsAmount=n,
                 changeAmount='10', destinationInnerHash=hx(DEST), **row)
            for i, n, row in zip(ids, ('40', '80'), delivery_rows(grouped(), ASSET), strict=True)]
    review = dict(generationId=GENERATION, buyers=rows, orderIds=ids, solsDeliveryAsset=hx(ASSET),
                  solsPaymentAsset=receipt['paymentAsset'], paymentDecimals=3)
    operation = dict(operationId=OPERATION, stage='CONFIRMED', kind='PRIMARY_SOLS_BATCH', review=review,
                     network='mainnet', generationId=GENERATION, transactionId=TX, confirmedHeight=64)
    if fault == 'pending': operation['stage'] = 'SUBMITTED'
    if fault == 'wrong_height': operation['confirmedHeight'] = 63
    if fault == 'wrong_tx': operation['transactionId'] = hx(key(11))
    if fault == 'wrong_owner': rows[0]['destinationInnerHash'] = hx(key(12))
    if fault == 'legacy': rows[0].pop('deliveredSolsAmount')
    if fault == 'duplicate': rows[1]['deliveredSolsCoinIds'] = rows[0]['deliveredSolsCoinIds']
    if fault == 'wrong_generation': operation['generationId'] = hx(key(13))
    if fault == 'under_minimum': rows[0]['deliveredSolsAmount'] = '39'
    if fault == 'wrong_issuer': review['solsDeliveryAsset'] = hx(key(14))
    if fault == 'bad_coin': rows[0]['deliveredSolsCoinIds'][0] = 'bad'
    if fault == 'pending_error': operation['errorCode'] = 'RECONCILIATION_REQUIRED'
    if fault == 'negative_change': rows[0].update(changeAmount='-1', netPaymentAmount='111')
    if fault == 'noncanonical': rows[0]['changeAmount'] = '010'
    checks = []
    book = Obj(generation_id=GENERATION, sols_asset=ASSET,
               authorize_receipt=lambda *args: checks.append(args), status=lambda _: dict(receipt))
    state = Obj(generation_sols_orders=book, generation_operations=Obj(status=lambda _: operation))
    if fault == 'missing_journal': state.generation_operations = None
    if fault == 'missing_operation': receipt['operationId'] = None
    if fault == 'unavailable':
        def unavailable(_):
            raise ValueError('missing operation')
        state.generation_operations.status = unavailable
    settings = Obj(network='mainnet', generation_sols_batch_enabled=True, mainnet_confirmed_admin_only=True,
                   deployment_generation_id=GENERATION)
    result = order_status(ORDER, Obj(app=Obj(state=state)), settings, 'synthetic')
    assert checks == [(ORDER, 'synthetic')] and result['solsAmount'] == '40'
    if fault is None:
        assert result['nextAction'] == DELIVERY_CONFIRMED
        assert result['changeAmount'] == '10' and result['netPaymentAmount'] == '100'
        assert result['deliveredSolsAmount'] == '100' and result['deliveredSolsAssetId'] == hx(ASSET)
        assert result['deliveredSolsCoinIds'] == rows[0]['deliveredSolsCoinIds']
    else:
        assert not any(k.startswith('deliveredSols') for k in result)
        assert 'changeAmount' not in result and result['nextAction'] == DELIVERY_PENDING
    if fault == 'unavailable':
        state.generation_operations.status = lambda _: operation
        assert order_status(ORDER, Obj(app=Obj(state=state)), settings, 'synthetic')['nextAction'] == DELIVERY_CONFIRMED


def test_saved_mainnet_summary_never_implies_delivery_before_receipt_lookup():
    row = dict(order_id=ORDER, stage='FILLED', asset=min(MAINNET_SOLS_TENDERS), payment='110', sols='40',
               destination=hx(DEST), expires_at=111, operation_id=OPERATION, error_code=None, last_checked_at=110)
    done = dict(transaction_id=TX, confirmed_height=64)
    book = Obj(network='mainnet', generation_id=GENERATION)
    summary = GenerationSolsOrderBook._receipt(book, row, done)
    assert summary['nextAction'] == DELIVERY_PENDING and 'delivered' not in summary['nextAction']
    assert summary['stage'] == 'FILLED' and summary['transactionId'] == TX and summary['solsAmount'] == '40'



def test_funded_bundle_must_retain_the_exact_topup_as_a_terminal_output():
    from solslot_api.sols_delivery_receipt import verify_funded_delivery
    transaction = grouped()
    rows = [dict(proof, destinationInnerHash=hx(DEST), minimumSolsAmount=str(order.sols_amount))
            for order, proof in zip(transaction.batch.orders, delivery_rows(transaction, ASSET), strict=True)]
    review = dict(solsDeliveryAsset=hx(ASSET), buyers=rows)
    outputs = transaction.bundle.additions()
    verify_funded_delivery(review, outputs)
    with pytest.raises(ValueError, match='SOLS_FUNDED_OUTPUT_CHANGED'):
        verify_funded_delivery(review, outputs[:-1])
    rows[1]['destinationInnerHash'] = hx(key(22))
    with pytest.raises(ValueError, match='SOLS_FUNDED_OUTPUT_CHANGED'):
        verify_funded_delivery(review, outputs)
