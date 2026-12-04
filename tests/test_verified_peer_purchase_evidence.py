"""A receipt tracks a payment, and cannot by itself release a deed for resale."""

import json
import sqlite3
from contextlib import closing
from types import SimpleNamespace as NS

import pytest

from solslot_api.generation_storage import connect_generation_sqlite
from solslot_api.vault_card_store import VaultCardStore
from solslot_api.verified_peer_purchase_evidence import (
    configured_journals,
    restricted_deeds,
    require_native_deed,
    FiatDeedRestricted,
    PurchaseEvidenceUnavailable,
)


def hx(i):
    return "0x" + format(i, "064x")


def make_journals(tmp_path, gen):
    directory = tmp_path / "generations" / gen[2:]
    directory.mkdir(parents=True, exist_ok=True)
    paths = tuple(directory / x for x in ("primary.db", "recovery.db"))
    for path in paths:
        with closing(connect_generation_sqlite(path, generation_id=gen)):
            pass
        VaultCardStore(path)
    return paths


def purchase(
    path, deed, *, state="processing", key="synthetic", method="us_bank_account"
):
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            "INSERT INTO vault_card_orders(purchase_id,release_id,document) VALUES(?,?,?)",
            (
                key,
                key,
                json.dumps(
                    dict(deed_launcher_ids=[deed], state=state, payment_method=method)
                ),
            ),
        )


def clear_synthetic_row(path, key="synthetic"):
    assert key.startswith("synthetic")
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("DELETE FROM vault_card_orders WHERE purchase_id=?", (key,))


@pytest.mark.parametrize(
    "method,state",
    [
        ("card", "paid"),
        ("card", "delivered"),
        ("card", "refunded"),
        ("card", "expired"),
        ("us_bank_account", "processing"),
        ("us_bank_account", "settled"),
        ("us_bank_account", "returned"),
        ("us_bank_account", "disputed"),
    ],
)
def test_each_purchase_rail_and_state_is_excluded_from_both_holder_actions(
    tmp_path, method, state
):
    gen, deed, alt = hx(41), hx(42), hx(43)
    paths = make_journals(tmp_path, gen)
    cfg = NS(
        verified_holder_gift_purchase_journals=list(map(str, paths)),
        payment_purchase_db_path=str(paths[0]),
    )
    assert configured_journals(cfg) == paths
    purchase(paths[0 if method == "card" else 1], deed, state=state, method=method)
    assert restricted_deeds(paths, (deed, alt), gen) == {deed}
    require_native_deed(paths, alt, gen)
    with pytest.raises(FiatDeedRestricted):
        require_native_deed(paths, deed, gen)
    cfg.verified_holder_gift_purchase_journals = [str(paths[1])]
    assert not configured_journals(cfg)


@pytest.mark.parametrize(
    "bad",
    [
        "absent",
        "repeated",
        "wrong_generation",
        "wrong_network",
        "wrong_document_network",
        "wrong_document_generation",
        "duplicate_source",
        "missing_table",
        "missing_ids",
        "wrong_type",
        "bad_id",
        "empty",
        "corrupt",
    ],
)
def test_no_config_or_invalid_evidence_can_never_permit_listing(tmp_path, bad):
    gen, deed = hx(41), hx(42)
    a, b = make_journals(tmp_path, gen)
    paths = a, b
    if bad == "absent":
        paths = ()
    elif bad == "repeated":
        paths = a, a
    elif bad == "duplicate_source":
        import os

        b.unlink()
        os.link(a, b)
    elif bad == "corrupt":
        b.write_bytes(b"not a database")
    else:
        with closing(sqlite3.connect(b)) as con, con:
            if bad == "wrong_generation":
                con.execute(
                    "UPDATE deployment_generation_binding SET generation_id=?",
                    (hx(43),),
                )
            elif bad == "wrong_network":
                con.execute(
                    "UPDATE deployment_generation_binding SET network='mainnet'"
                )
            elif bad == "missing_table":
                con.execute("DROP TABLE vault_card_orders")
            else:
                val = {
                    "wrong_document_network": {
                        "network": "mainnet",
                        "deed_launcher_ids": [deed],
                    },
                    "wrong_document_generation": {
                        "generation_id": hx(99),
                        "deed_launcher_ids": [deed],
                    },
                    "missing_ids": {},
                    "wrong_type": {"deed_launcher_ids": deed},
                    "bad_id": {"deed_launcher_ids": ["0xno"]},
                    "empty": {"deed_launcher_ids": []},
                }[bad]
                con.execute(
                    "INSERT INTO vault_card_orders(purchase_id,release_id,document) VALUES('test','test',?)",
                    (json.dumps(val),),
                )
    with pytest.raises(PurchaseEvidenceUnavailable):
        require_native_deed(paths, deed, gen)
    with pytest.raises(PurchaseEvidenceUnavailable):
        require_native_deed(paths, None, gen)
