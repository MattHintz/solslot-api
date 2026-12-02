import json
from pathlib import Path
import sqlite3
from types import SimpleNamespace

from chia_rs.sized_bytes import bytes32
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
import pytest
from solslot_puzzles.payment_artifacts_v2 import PaymentRail
from solslot_puzzles.payment_artifacts_v3 import (PurchaseArtifactV3, build_purchase_batch_v1,
    purchase_artifact_v3_to_json, purchase_batch_to_json)

from solslot_api.config import get_settings
from solslot_api import generation_customer_purchase_routes as routes
from solslot_api.generation_customer_purchase_batch import CurrentReservationBatch, h
from solslot_api.generation_customer_purchase_execution_store import CurrentPurchaseExecutionStore
from solslot_api.generation_customer_purchase_history import native_order_page, UnknownNativeOrderCursor
from solslot_api.generation_customer_purchase_reservation import CurrentReservationClaim
from tests.test_generation_customer_purchase_reservation_claim import body


def tag(n):
    return bytes32(bytes([n]) * 32)


VAULT, GEN, OWNER = h(tag(27)), body()['generationId'], 'ab' * 32


def purchase(*, nonce, cat=False, quantity=1):
    def item(i):
        return PurchaseArtifactV3(network='testnet11', collection_id=tag(20), deed_launcher_id=tag(i),
            metadata_root=tag(22), metadata_anchor_id=tag(23), share_ppm=40000,
            base_amount_minor=300000, technology_fee_bps=100, technology_fee_minor=3000, subtotal_minor=303000,
            protocol_treasury_puzzle_hash=tag(26), zkpassport_root=tag(25),
            rail=PaymentRail.CHIA_CAT if cat else PaymentRail.CHIA_XCH, rail_chain_id=0,
            rail_asset_id=tag(9) if cat else bytes32.zeros, rail_asset_decimals=3 if cat else 12,
            rail_amount=3030000 if cat else 101000000000, vault_launcher_id=tag(27),
            vault_p2_puzzle_hash=tag(24), authorization_nonce=tag(nonce), authorization_expires_at=500,
            quote_expires_at=500, oracle_round_hash=tag(28), oracle_price_usd_minor_per_asset=100 if cat else 3000000,
            source_evidence_root=tag(29))

    def child(a):
        return CurrentReservationClaim.model_validate({**body(), 'availableCoinId': h(a.deed_launcher_id),
            'purchaseArtifact': purchase_artifact_v3_to_json(a)})
    if quantity == 1:
        return child(item(nonce))
    batch = build_purchase_batch_v1(batch_nonce=tag(nonce), artifacts=[item(nonce + i) for i in range(quantity)])
    return CurrentReservationBatch(purchaseBatch=purchase_batch_to_json(batch), children=tuple(child(a) for a in batch.artifacts))


def save(store, n, *, cat=False, quantity=1, owner=OWNER, legacy=False, confirm=True):
    claim = purchase(nonce=n, cat=cat, quantity=quantity)
    identity = store.save_review(claim, browser_hash=owner, request_key=str(n), now=100)
    tx = h(tag(n))
    with store._connect() as db:
        if legacy:
            db.execute("INSERT INTO current_purchase_executions VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (identity,'DELIVERY',b'not returned',tx,claim.digest(),100,500,'CONFIRMED' if confirm else 'MEMPOOL',
                 None,tx,5002696 if confirm else None,None,200))
        else:
            db.execute('INSERT INTO current_native_carts VALUES (?,?,?,?,?,?)',
                (identity,500,'CONFIRMED' if confirm else 'APPROVED',None,tx,5008064 if confirm else None))
            db.execute('INSERT INTO current_native_settlements VALUES (?,?,?,?)',
                (identity,tx,b'never returned',json.dumps([h(tag(n+i)) for i in range(quantity)])))
            db.execute('INSERT INTO current_native_cart_approvals VALUES (?,?,?)',
                (identity,h(tag(n)),json.dumps({'networkFeeMojos':74484127,'buyerOffer':'private offer'})))
    return identity


@pytest.fixture
def store(tmp_path):
    return CurrentPurchaseExecutionStore(tmp_path / 'purchase.db', GEN)


def page(store, owner=OWNER, before=None):
    return native_order_page(store.path,GEN,'testnet11',VAULT,owner,before)


def test_original_atomic_xch_cat_and_earlier_sponsored_delivery_shapes(store):
    old = save(store, 31, legacy=True)
    xch = save(store, 41, quantity=2)
    cat = save(store, 51, cat=True, quantity=2)
    save(store, 61, cat=True, confirm=False)
    save(store, 71, legacy=True, confirm=False)
    rows = page(store)['orders']
    assert [x['purchaseId'] for x in rows] == [cat, xch, old]
    assert (rows[0]['rail'], rows[0]['amountAtomic'], rows[0]['decimals'], rows[0]['assetId']) == (
        'CHIA_CAT', '6060000', 3, h(tag(9)))
    assert len(rows[0]['deliveryCoinIds']) == 2 and rows[0]['buyerNetworkFeeMojos'] == '74484127'
    assert (rows[1]['rail'], rows[1]['amountAtomic'], rows[1]['decimals'], rows[1]['assetId']) == (
        'CHIA_XCH', '202000000000', 12, None)
    assert rows[2]['confirmedHeight'] == 5002696 and len(rows[2]['deedLauncherIds']) == 1
    assert 'buyerNetworkFeeMojos' not in rows[2] and 'deliveryCoinIds' not in rows[2]
    assert 'private offer' not in json.dumps(rows)
    with store._connect() as db:
        db.execute('DROP TABLE current_native_cart_approvals')
        db.execute('DROP TABLE current_native_settlements')
        db.execute('DROP TABLE current_native_carts')
    assert page(store)['orders'][0]['purchaseId'] == old


def test_pagination_cannot_cross_authenticated_owner(store, monkeypatch):
    from solslot_api import generation_customer_purchase_history as history
    monkeypatch.setattr(history, 'PAGE_SIZE', 1)
    first = save(store, 41)
    save(store, 42, owner='cd'*32)
    last = save(store, 43)
    assert page(store)['nextCursor'] == last
    assert page(store, before=last)['orders'][0]['purchaseId'] == first
    assert page(store, owner='ee'*32)['orders'] == []
    with pytest.raises(UnknownNativeOrderCursor):
        page(store, owner='cd'*32, before=last)
    with pytest.raises(ValueError, match='binding'):
        native_order_page(store.path,GEN,'testnet11',h(tag(37)),OWNER)


def test_corrupt_generation_or_confirmed_settlement_is_unavailable(store):
    save(store, 41)
    with store._connect() as db:
        db.execute('UPDATE current_native_settlements SET bundle_id=?',(h(tag(90)),))
    with pytest.raises(ValueError, match='evidence'):
        page(store)
    with sqlite3.connect(store.path) as db:
        db.execute('UPDATE deployment_generation_binding SET generation_id=?',(h(tag(91)),))
    with pytest.raises(ValueError, match='generation'):
        page(store)


def test_authenticated_route_works_with_sales_closed(tmp_path, monkeypatch):
    config = SimpleNamespace(deployment_generation_id=GEN, network='testnet11', vault_session_jwt_secret='test-only'*5,
        payment_purchase_db_path=str(tmp_path/'purchase.db'), generation_customer_purchase_enabled=False)
    app = FastAPI()
    app.include_router(routes.router)
    app.dependency_overrides[get_settings] = lambda: config
    client = TestClient(app)
    path = '/customer/purchases/' + VAULT + '/native-orders'
    assert client.get(path).status_code == 401
    owner = SimpleNamespace(auth_type='chia_bls',owner_key='0x'+'07'*48)
    def authenticate(request, settings, vault):
        if vault != VAULT:
            raise HTTPException(403)
        return owner
    monkeypatch.setattr(routes, 'owner', authenticate)
    unavailable = client.get(path)
    assert unavailable.status_code == 503 and not Path(config.payment_purchase_db_path).exists()
    assert unavailable.headers['cache-control'] == 'private, no-store'
    store = CurrentPurchaseExecutionStore(config.payment_purchase_db_path, GEN)
    identity = save(store, 41, owner=routes.purchase_owner_binding(config, VAULT, owner))
    response = client.get(path)
    assert response.status_code == 200 and response.json()['orders'][0]['purchaseId'] == identity
    assert response.headers['cache-control'] == 'private, no-store'
    assert client.get(path+'?before='+h(tag(9))).status_code == 404
    assert client.get(path.replace(VAULT,h(tag(37)))).status_code == 403
    assert client.post(path).status_code == 405
