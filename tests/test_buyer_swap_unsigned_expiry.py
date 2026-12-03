"""Recover the disposition of an expired, never-sealed swap through its authenticated HTTP route."""
import secrets
import time
from types import SimpleNamespace as NS

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from solslot_api import credential_auth, generation_customer_portfolio_routes as routes
from solslot_api import generation_deed_swap_wallet, sols_swap_store
from solslot_api.generation_deed_swap_scope import NativeDeedSwapGate, NativeDeedSwapScope
from solslot_api.sols_swap_store import SolsSwapStore


def identity(byte):
    return "0x" + byte * 32


@pytest.fixture
def buyer(tmp_path, monkeypatch):
    gen, vault, deed, coin, op = [identity(b) for b in ("11", "22", "33", "44", "55")]
    settings = NS(network="testnet11", deployment_generation_id=gen, vault_session_ttl_seconds=900,
                  vault_session_jwt_secret=secrets.token_hex(32))
    owner = "0x" + "66" * 48
    record = NS(launcher_id=bytes.fromhex(vault[2:]), owner_evm_address=None,
                owner_pubkey=bytes.fromhex(owner[2:]), auth_type=0)
    monkeypatch.setattr(credential_auth, "require_vault_record", lambda _: record)
    now = int(time.time())
    state = NS(now=now)
    monkeypatch.setattr(sols_swap_store, "time", lambda: state.now)
    monkeypatch.setattr(generation_deed_swap_wallet, "time", lambda: state.now)
    snapshot = dict(network="testnet11", generationId=gen, owner=owner, authType="chia_bls",
                    vault=dict(vaultLauncherId=vault, currentCoinId=coin))
    runtime = NS(current_vault_snapshot=lambda _: snapshot)
    monkeypatch.setattr(routes, "_runtime", lambda *_: runtime)
    app = FastAPI()
    app.include_router(routes.router)
    app.dependency_overrides[routes.get_settings] = lambda: settings
    store = SolsSwapStore(str(tmp_path / "swaps.sqlite"))
    app.state.sols_swap_store = store
    grant = NativeDeedSwapScope(gen, vault, deed, coin, now-30, now+900, allow_wallet=True)
    client = TestClient(NativeDeedSwapGate(app, app, grant))
    def login(owner_id=owner):
        token, session = credential_auth.issue_vault_session(settings,
            credential_auth.VerifiedOwner(owner_id, "chia_bls", record))
        return {"Authorization": "Bearer " + token}, session.sessionFingerprint
    original, fingerprint = login()
    fresh, _ = login()
    expires = now + 400
    review = dict(network="testnet11", generationId=gen, owner=owner, authType="chia_bls", operationHash=op,
                  vaultLauncherId=vault, vaultCoinId=coin, deedLauncherId=deed, expiresAt=expires)
    url = f"/customer/vaults/{vault}/deed-swaps/{deed}/operations/{op}/wallet-review"
    return NS(**locals())


def test_only_authenticated_current_holder_can_check_exact_expired_review(buyer):
    b = buyer
    b.store.save_buyer_wallet_review(b.op, b.fingerprint, b.review)
    assert b.client.get(b.url).status_code == 401
    assert b.client.get(b.url, headers=b.original).json()["stage"] == "AWAITING_WALLET"
    assert b.client.get(b.url, headers=b.fresh).json()["detail"]["code"] == "BUYER_SWAP_WALLET_REVIEW_CHANGED"
    b.state.now = b.expires
    for headers in (b.original, b.fresh):
        got = b.client.get(b.url, headers=headers)
        assert got.status_code == 409 and got.headers["cache-control"] == "no-store"
        assert got.json() == {"detail": {"code": "BUYER_SWAP_EXPIRED_UNSIGNED"}}
    wrong, _ = b.login("0x" + "99" * 48)
    assert b.client.get(b.url, headers=wrong).status_code == 403
    assert b.client.get(b.url.replace(b.deed, identity("77")), headers=b.fresh).status_code == 404
    assert b.client.get(b.url.replace(b.vault, identity("77")), headers=b.fresh).status_code == 404
    assert b.store.execution(b.op) is None and not b.store.reserved_input_coin_ids()


@pytest.mark.parametrize(("key", "value"), [
    ("owner", "0x" + "aa" * 48), ("vaultLauncherId", identity("aa")), ("deedLauncherId", identity("aa")),
    ("generationId", identity("aa")), ("network", "mainnet"), ("authType", "evm"),
    ("fundingMode", "SOL_SLOT_SPONSORED"), ("expiresAt", 0),
])
def test_other_binding_or_invalid_scope_never_releases_a_disposition(buyer, key, value):
    b = buyer
    b.store.save_buyer_wallet_review(b.op, b.fingerprint, {**b.review, key: value})
    b.state.now = b.expires + 1
    assert b.client.get(b.url, headers=b.fresh).json() == {"detail": {"code": "BUYER_SWAP_WALLET_REVIEW_CHANGED"}}


def test_even_a_partial_promotion_or_changed_receipt_stays_unknown(buyer):
    b = buyer
    b.store.save_buyer_wallet_review(b.op, b.fingerprint, b.review)
    b.store.record_prepared(operation_hash=b.op, direction="DEED_TO_SOLS", vault_launcher_id=b.vault,
                            deed_launcher_id=b.deed, quote_expires_at=b.expires, pool_input_coin_id=identity("77"),
                            expected_pool_output_coin_id=identity("88"), destination_puzzle_hash=identity("99"))
    b.state.now = b.expires + 1
    assert b.client.get(b.url, headers=b.fresh).json() == {"detail": {"code": "BUYER_SWAP_WALLET_REVIEW_CHANGED"}}
    other = identity("ab")
    b.store.save_buyer_wallet_review(other, b.fingerprint, {**b.review, "operationHash": other})
    with b.store._transaction() as db:
        db.execute("UPDATE sols_swap_buyer_wallet_reviews SET review_digest=? WHERE operation_hash=?", ("invalid", other))
    assert b.client.get(b.url.replace(b.op, other), headers=b.fresh).json() == {
        "detail": {"code": "BUYER_SWAP_WALLET_REVIEW_CHANGED"}}
