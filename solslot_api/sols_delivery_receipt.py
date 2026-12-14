"""Attribute terminal SOLS outputs once at preparation. Never run CLVM on receipt GET."""
from chia.types.blockchain_format.program import Program
from chia.wallet.cat_wallet.cat_utils import CAT_MOD
from chia.wallet.trading.offer import OFFER_MOD_HASH
from chia.wallet.util.curry_and_treehash import curry_and_treehash, calculate_hash_of_quoted_mod_hash
from solslot_puzzles.generation_batch_orders import primary_route_sols_distribution


def hx(value):
    return '0x' + value.hex()


def puzzle(asset, destination):
    mod = CAT_MOD.get_tree_hash()
    return curry_and_treehash(calculate_hash_of_quoted_mod_hash(mod),
                              Program.to(mod).get_tree_hash(), Program.to(asset).get_tree_hash(), destination)


def delivery_rows(settlement, asset):
    orders = settlement.batch.orders
    gross = sum(int(r.deed_to_sols_quote.seller_sols_mojos) for r in settlement.receipts)
    weights = tuple(o.payment_amount - change for o, change in
                    zip(orders, settlement.buyer_change, strict=True))
    payouts = primary_route_sols_distribution(gross, weights)
    bundle = settlement.bundle
    spent = {c.name() for c in bundle.removals()}
    parents = {c.name() for c in bundle.removals() if c.puzzle_hash == puzzle(asset, OFFER_MOD_HASH)}
    # Never group by address alone. Two orders may use the same destination.
    remaining = {}
    for coin in bundle.additions():
        if coin.parent_coin_info not in parents or coin.name() in spent:
            continue
        key = coin.puzzle_hash, int(coin.amount)
        if key in remaining:
            raise ValueError('SOLS_OUTPUT_AMBIGUOUS')
        remaining[key] = hx(coin.name())
    rows = []
    for order, paid in zip(orders, payouts, strict=True):
        if paid < order.sols_amount:
            raise ValueError('SOLS_PAYOUT_UNDER_MINIMUM')
        dest = puzzle(asset, order.destination_inner_hash)
        parts = [order.sols_amount]
        if paid > order.sols_amount:
            parts.append(paid - order.sols_amount)
        ids = [remaining.pop((dest, amount), None) for amount in parts]
        if None in ids:
            raise ValueError('SOLS_OUTPUT_UNVERIFIED')
        rows.append({'deliveredSolsAmount': str(paid), 'deliveredSolsCoinIds': ids})
    if remaining:
        raise ValueError('SOLS_OUTPUT_UNASSIGNED')
    return rows


def _coin_id(value):
    return (type(value) is str and len(value) == 66 and value.startswith('0x')
            and bytes.fromhex(value[2:]).hex() == value[2:] and value != '0x' + '00' * 32)


def confirmed_delivery(receipt, operation, asset):
    """Only use a matching confirmed journal entry and its immutable reviewed payouts."""
    try:
        review = operation['review']
        rows = review['buyers']
        if (receipt['stage'] != 'FILLED' or receipt['errorCode'] is not None
                or operation['stage'] != 'CONFIRMED' or operation['network'] != 'mainnet'
                or operation['kind'] != 'PRIMARY_SOLS_BATCH'
                or type(receipt['confirmedHeight']) is not int or receipt['confirmedHeight'] <= 0
                or operation.get('errorCode') is not None or type(operation['confirmedHeight']) is not int
                or not all(_coin_id(receipt[k]) for k in
                           ('transactionId', 'operationId', 'generationId', 'orderId', 'destinationInnerHash'))
                or any(receipt[k] != operation[k] for k in
                       ('generationId', 'operationId', 'transactionId', 'confirmedHeight'))
                or review['generationId'] != operation['generationId']
                or review['solsDeliveryAsset'] != hx(asset)
                or review['solsPaymentAsset'] != receipt['paymentAsset']
                or review['paymentDecimals'] != 3
                or [b['orderId'] for b in rows] != review['orderIds']
                or len(set(review['orderIds'])) != len(rows)):
            return {}
        ids = [coin for b in rows for coin in b['deliveredSolsCoinIds']]
        if not all(map(_coin_id, ids)) or len(set(ids)) != len(ids):
            return {}
        buyer, = [b for b in rows if b['orderId'] == receipt['orderId']]
        amount = buyer['deliveredSolsAmount']
        coins = buyer['deliveredSolsCoinIds']
        if (buyer['destinationInnerHash'] != receipt['destinationInnerHash']
                or buyer['minimumSolsAmount'] != receipt['solsAmount']
                or buyer['paymentAmount'] != receipt['paymentAmount']
                or type(coins) is not list
                or any(type(buyer[k]) is not str or str(int(buyer[k])) != buyer[k]
                       for k in ('changeAmount', 'netPaymentAmount', 'paymentAmount', 'minimumSolsAmount'))
                or not 0 <= int(buyer['changeAmount']) < int(receipt['paymentAmount']) < 2**64
                or int(buyer['changeAmount']) + int(buyer['netPaymentAmount']) != int(receipt['paymentAmount'])
                or not 0 < int(receipt['solsAmount']) <= int(amount) < 2**64
                or str(int(amount)) != amount
                or len(coins) != (1 if amount == receipt['solsAmount'] else 2)):
            return {}
        return {'deliveredSolsAssetId': hx(asset), 'deliveredSolsAmount': amount,
                'deliveredSolsCoinIds': coins}
    except (KeyError, TypeError, ValueError, OverflowError):
        return {}


def verify_funded_delivery(review, outputs):
    """A funded bundle must keep every attributed payout as a terminal output."""
    from chia_rs.sized_bytes import bytes32
    if 'solsDeliveryAsset' not in review:
        return  # Legacy journal. Never infer an amount for an older receipt.
    available = {hx(coin.name()): coin for coin in outputs}
    asset = bytes32.from_hexstr(review['solsDeliveryAsset'])
    for row in review['buyers']:
        target = puzzle(asset, bytes32.from_hexstr(row['destinationInnerHash']))
        minimum, total = int(row['minimumSolsAmount']), int(row['deliveredSolsAmount'])
        parts = [minimum] if total == minimum else [minimum, total - minimum]
        for coin_id, amount in zip(row['deliveredSolsCoinIds'], parts, strict=True):
            coin = available.pop(coin_id, None)
            if coin is None or coin.puzzle_hash != target or coin.amount != amount or amount <= 0:
                raise ValueError('SOLS_FUNDED_OUTPUT_CHANGED')
