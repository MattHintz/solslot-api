"""Owner-scoped projection of previously verified and retained EVM terminal receipts."""
import json
import re
import sqlite3
from contextlib import closing
from pathlib import Path

HASH = re.compile(r'0x[0-9a-f]{64}')
PAGE_SIZE = 25
SCHEMA = 'solslot.ethereum-sepolia-confirmed-order.v1'
TOKEN = '0x1c7d4b196cb0c7b01d743fbc6116a902379c7238'


class UnknownReceipt(LookupError):
    pass


def hash_value(value):
    if not isinstance(value, str) or not HASH.fullmatch(value):
        raise ValueError('Malformed persisted receipt identity')
    return value


def pair(values):
    if not isinstance(values, list) or len(values) != 2 or len(set(map(hash_value, values))) != 2:
        raise ValueError('Incomplete persisted deed pair')
    return values


def summary(row, vault, detail=False):
    purchase, payment, state, raw = row
    receipt = json.loads(raw)
    if (receipt['schema'] != SCHEMA or receipt['globalPaymentId'] != hash_value(payment)
            or receipt['purchaseId'] != hash_value(purchase)
            or receipt['vaultLauncherId'] != vault or receipt['paymentChainId'] != 11155111
            or receipt['hubChainId'] != 84532 or receipt['token'] != TOKEN or receipt['assetDecimals'] != 6
            or receipt['amountAtomic'] != 1_000_000 or receipt['perDeedAmountAtomic'] != [500000, 500000]):
        raise ValueError('Customer receipt binding changed')
    launchers = pair(receipt['deedLauncherIds'])
    chia = receipt['chia']
    if state == 'FINALIZED' and receipt['outcome'] == 'DELIVERED' and chia['state'] == 'BOTH_DEEDS_DELIVERED':
        coins = pair(chia['deedCoinIds'])
        status = 'DELIVERED'
    elif state == 'REFUNDED' and receipt['outcome'] == 'REFUNDED' and chia['state'] == 'BOTH_DEEDS_RETURNED':
        items = chia['items']
        if [row['deedLauncherId'] for row in items] != launchers:
            raise ValueError('Refund receipt differs from the original pair')
        coins = pair([row['availableCoinId'] for row in items])
        status = 'REFUNDED'
    else:
        raise ValueError('Incomplete terminal receipt')
    return {
        'purchaseId': purchase, 'paymentId': payment, 'status': status,
        'assetSymbol': 'USDC', 'amountAtomic': '1000000', 'decimals': 6,
        'paymentNetwork': {'name': 'Ethereum Sepolia', 'chainId': 11155111},
        'routingNetwork': {'name': 'Base Sepolia', 'chainId': 84532},
        'deedNetwork': 'Chia Testnet11', 'deedLauncherIds': launchers,
        'description': ('Both deeds were delivered to your Chia vault.' if status == 'DELIVERED'
                        else 'Your test USDC was returned to the wallet that paid. Both deeds returned to inventory.'),
        'deliveryCoinIds' if status == 'DELIVERED' else 'returnedInventoryCoinIds': coins,
        'depositTransactionId': hash_value(receipt['originalDepositTransactionHash']),
        'hubRequestTransactionId': hash_value(receipt['hubRequestTransactionHash']),
        'payoutTransactionId' if status == 'DELIVERED' else 'refundTransactionId': hash_value(receipt['sourceTransactionHash']),
        # A relative link works through the installed reverse proxy as well as at its origin.
        'orderLink': './' + purchase if detail else 'evm-orders/' + purchase,
    }


def read_customer_receipts(settings, vault, owner_record, purchase=None, before=None):
    generation = hash_value(settings.deployment_generation_id)
    if settings.network != 'testnet11' or vault != '0x' + owner_record.launcher_id.hex():
        raise ValueError('Customer receipt network or vault unavailable')
    # Both stores already retain the material needed to exclude other buyers:
    # immutable quote/admission identity, original signed-in owner, original
    # payment and point-in-time Chia outputs. Never attach caller-supplied paths.
    paths = [Path(p).resolve(strict=True).as_uri() + '?mode=ro' for p in
             (settings.payment_purchase_db_path, settings.stripe_delivery_db_path)]
    source = """
        FROM payment_purchase_admission a JOIN payment_purchases p
          ON p.purchase_id=a.purchase_id AND p.purchase_intent_id=a.purchase_intent_id
        JOIN delivery.stripe_delivery_operations d ON d.purchase_id=p.purchase_id
        WHERE a.vault_launcher_id=? AND a.owner_auth_type=? AND a.owner_key=?
          AND a.state IN ('SIGNING','CLOSED') AND p.rail IN ('evm_usdc','base_usdc')
          AND d.payment_rail='base_usdc' AND d.delivery_kind='smartdeed'
          AND d.state IN ('FINALIZED','REFUNDED') AND d.external_settlement_evidence_json IS NOT NULL
          AND d.external_payment_id=p.external_global_payment_id
          AND json_extract(d.external_settlement_evidence_json,'$.schema')=?
    """
    params = [vault, owner_record.auth_type, '0x' + bytes(owner_record.owner_pubkey).hex(), SCHEMA]
    with closing(sqlite3.connect(paths[0], uri=True, timeout=2)) as db:
        db.execute('ATTACH DATABASE ? AS delivery', (paths[1],))
        db.execute('PRAGMA query_only=ON')
        db.execute('BEGIN')
        for namespace in ('main', 'delivery'):
            marker=db.execute(f'SELECT generation_id,network FROM {namespace}.deployment_generation_binding').fetchall()
            if marker != [(generation,'testnet11')]:
                raise ValueError('Receipt journal belongs to another deployment')
        if before:
            position = db.execute('SELECT a.rowid' + source + ' AND p.purchase_id=?', [*params,before]).fetchone()
            if position is None:
                raise UnknownReceipt()
            source += ' AND a.rowid < ?'
            params.append(position[0])
        if purchase:
            source += ' AND p.purchase_id=?'
            params.append(purchase)
        rows = db.execute('SELECT p.purchase_id,d.external_payment_id,d.state,d.external_settlement_evidence_json,'
                          'p.artifact_hash,p.purchase_artifact_json,p.external_message_json,d.evidence_json'
                          + source + ' ORDER BY a.rowid DESC LIMIT ?', [*params,1 if purchase else PAGE_SIZE+1]).fetchall()
    if purchase and not rows:
        raise UnknownReceipt()
    rendered = []
    for row in rows[:PAGE_SIZE]:
        order = summary(row[:4],vault,detail=bool(purchase))
        # A past terminal receipt must still match the immutable original purchase,
        # independently of the current receipt-verifier and fee-service settings.
        from solslot_puzzles.payment_artifacts_v3 import purchase_batch_from_json
        from .external_settlement import base_evidence_hash
        artifact = purchase_batch_from_json(json.loads(row[5]))
        purchased_message, delivery_message = json.loads(row[6]), json.loads(row[7])
        receipt = json.loads(row[3])
        if (row[4] != '0x'+artifact.batch_hash.hex() or row[0] != '0x'+artifact.purchase_id.hex()
                or '0x'+artifact.vault_launcher_id.hex()!=vault
                or order['deedLauncherIds'] != ['0x'+a.deed_launcher_id.hex() for a in artifact.artifacts]
                or purchased_message != delivery_message or purchased_message['depositor'] != receipt['originalPayer']
                or purchased_message['source']['chainId']!=11155111 or purchased_message['settlementToken']!=TOKEN
                or purchased_message['source']['transactionHash'] != order['depositTransactionId']
                or purchased_message['hub']['warpTransactionHash'] != order['hubRequestTransactionId']
                or receipt['recipient'] != (receipt['originalPayer'] if order['status']=='REFUNDED' else receipt['merchant'])
                or '0x'+base_evidence_hash(purchased_message).hex() != receipt['depositEvidenceHash']):
            raise ValueError('Customer receipt differs from saved purchase')
        rendered.append(order)
    result = {'schema':'solslot.customer-evm-order.v1' if purchase else 'solslot.customer-evm-orders.v1',
              'generationId':generation, 'network':'testnet11', 'vaultLauncherId':vault}
    if purchase:
        return {**result,'order':rendered[0]}
    return {**result,'orders':rendered,'nextCursor':rows[PAGE_SIZE-1][0] if len(rows)>PAGE_SIZE else None}
