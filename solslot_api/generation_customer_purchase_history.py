"""Read confirmed native purchases from the original owner-bound checkout journal."""
from contextlib import closing
import json
from pathlib import Path
import re
import sqlite3

from solslot_puzzles.payment_artifacts_v2 import PaymentRail
from solslot_puzzles.payment_artifacts_v3 import PurchaseDeliveryKind

from .generation_customer_purchase_batch import artifacts, h, reservation_from_json
from .generation_storage import generation_path


HASH = re.compile(r'0x[0-9a-f]{64}')
PAGE_SIZE = 25


class UnknownNativeOrderCursor(LookupError):
    pass


def _receipt(row, generation, vault):
    claim = reservation_from_json(row['canonical_claim'])
    items = artifacts(claim)
    first = items[0]
    if (claim.generation_id != generation or claim.digest() != row['claim_hash']
            or first.rail not in (PaymentRail.CHIA_XCH, PaymentRail.CHIA_CAT)
            or any(a.network != 'testnet11' or h(a.vault_launcher_id) != vault
                   or a.delivery_kind != PurchaseDeliveryKind.SMARTDEED or
                   (a.collection_id, a.rail, a.rail_asset_id, a.rail_asset_decimals) !=
                   (first.collection_id, first.rail, first.rail_asset_id, first.rail_asset_decimals)
                   for a in items)):
        raise ValueError('Native receipt binding changed')
    tx = row['transaction_id']
    height = row['confirmed_height']
    if not HASH.fullmatch(tx or '') or type(height) is not int or height < 1:
        raise ValueError('Missing confirmation')
    receipt = dict(purchaseId=row['intent_id'], collectionId=h(first.collection_id),
                   deedLauncherIds=[h(a.deed_launcher_id) for a in items],
                   transactionId=tx, confirmedHeight=height, rail=first.rail.name,
                   amountAtomic=str(sum(a.rail_amount for a in items)), decimals=first.rail_asset_decimals,
                   assetId=h(first.rail_asset_id) if first.rail == PaymentRail.CHIA_CAT else None)
    if row['atomic']:
        outputs = json.loads(row['outputs_json'])
        fee = row['fee']
        if (row['bundle_id'] != tx or not isinstance(outputs, list) or len(outputs) != len(items)
                or not all(isinstance(o, str) and HASH.fullmatch(o) for o in outputs)
                or len(set(outputs)) != len(outputs) or type(fee) is not int or fee < 0):
            raise ValueError('Missing atomic settlement evidence')
        receipt.update(deliveryCoinIds=outputs, buyerNetworkFeeMojos=str(fee))
    return receipt


def native_order_page(path, generation, network, vault, binding, before=None):
    if network != 'testnet11' or not HASH.fullmatch(generation or ''):
        raise ValueError('Unavailable journal generation')
    database = Path(generation_path(str(path), generation)).resolve(strict=True)
    with closing(sqlite3.connect(database.as_uri() + '?mode=ro', uri=True, timeout=2)) as db:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA query_only=ON')
        db.execute('BEGIN')
        marker = [tuple(r) for r in db.execute('SELECT generation_id,network FROM deployment_generation_binding')]
        if marker != [(generation, network)]:
            raise ValueError('Journal generation mismatch')
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        # The first checkout used a confirmed DELIVERY checkpoint. Buyer-paid carts
        # later added a single atomic settlement. Reservation or release is never delivery.
        sources = []
        if 'current_purchase_executions' in tables:
            sources.append("""SELECT e.intent_id, e.transaction_id, e.confirmed_height, 0 AS atomic,
                NULL AS bundle_id, NULL AS outputs_json, NULL AS fee FROM current_purchase_executions e
                WHERE e.phase='DELIVERY' AND e.stage='CONFIRMED'""")
        if 'current_native_carts' in tables:
            sources.append("""SELECT c.intent_id, c.settlement_id AS transaction_id, c.confirmed_height, 1 AS atomic,
                s.bundle_id, s.outputs_json, json_extract(a.approval_json,'$.networkFeeMojos') AS fee
                FROM current_native_carts c LEFT JOIN current_native_settlements s USING(intent_id)
                LEFT JOIN current_native_cart_approvals a USING(intent_id) WHERE c.state='CONFIRMED'""")
        if not sources:
            raise ValueError('Native checkout history unavailable')
        # Filter by the original checkout's stable owner binding for every page and cursor.
        base = (' FROM current_customer_purchase_reviews r JOIN (' + ' UNION ALL '.join(sources)
                + ') t USING(intent_id) WHERE r.generation_id=? AND r.browser_hash=?')
        params = [generation, binding]
        if before:
            cursor = db.execute('SELECT r.rowid' + base + ' AND r.intent_id=?', [*params, before]).fetchone()
            if cursor is None:
                raise UnknownNativeOrderCursor('Unknown order')
            base += ' AND r.rowid<?'
            params.append(cursor[0])
        rows = db.execute('SELECT r.intent_id, r.claim_hash, r.canonical_claim, t.*' + base
                          + ' ORDER BY r.rowid DESC LIMIT ?', [*params, PAGE_SIZE + 1]).fetchall()
        receipts = [_receipt(row, generation, vault) for row in rows[:PAGE_SIZE]]
        return dict(schema='solslot.native-order-index.v1', generationId=generation, network=network,
                    vaultLauncherId=vault, orders=receipts,
                    nextCursor=receipts[-1]['purchaseId'] if len(rows) > PAGE_SIZE else None)
