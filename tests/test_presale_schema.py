"""Offline tests for schema startup. Only synthetic, in-memory records are used."""

import sqlite3
import unittest

from solslot_api.presale_schema import create_presale_schema


def connection() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:", isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db


def snapshot(db):
    return tuple(db.iterdump())


def populate(db, rail="CHIA_XCH"):
    db.execute(
        """INSERT INTO presale_series_v2
           (terms_hash, series_singleton_id, collection_id, terms_json, state, created_at, updated_at)
           VALUES ('sample', 'serial', 'property', '{}', 'PRESALE', 1, 1)"""
    )
    values = {}
    for column in db.execute("PRAGMA table_info(voucher_records_v2)"):
        if column["notnull"] and column["dflt_value"] is None:
            values[column["name"]] = 1 if column["type"] == "INTEGER" else "sample"
    values.update(terms_hash="sample", serial=1, payment_rail=rail, state="ESCROWED")
    db.execute(
        f"INSERT INTO voucher_records_v2 ({', '.join(values)}) VALUES ({', '.join('?' for _ in values)})",
        tuple(values.values()),
    )


def historical(db, extra=False):
    """Reproduce the old payment-rail constraint on an otherwise current synthetic table."""
    create_presale_schema(db)
    ddl = db.execute("SELECT sql FROM sqlite_master WHERE name='voucher_records_v2'").fetchone()[0]
    old = ddl.replace(",'STRIPE_USD'", "")
    if old == ddl:
        raise AssertionError("Expected a Stripe-capable table")
    db.execute("DROP TABLE voucher_records_v2")
    db.execute(old)
    if extra:
        db.execute("ALTER TABLE voucher_records_v2 ADD COLUMN unrecognized TEXT")
    populate(db)


class PresaleSchemaTests(unittest.TestCase):
    def setUp(self):
        self.db = connection()
        self.addCleanup(self.db.close)

    def assert_clean(self):
        self.assertEqual(self.db.execute("PRAGMA foreign_keys").fetchone()[0], 1)
        self.assertEqual(self.db.execute("PRAGMA foreign_key_check").fetchall(), [])
        self.assertEqual(self.db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        self.assertFalse(self.db.in_transaction)

    def test_reopen_current(self):
        create_presale_schema(self.db)
        populate(self.db, "STRIPE_USD")
        before = snapshot(self.db)
        create_presale_schema(self.db)
        self.assertEqual(snapshot(self.db), before)
        self.assert_clean()

    def test_existing_voucher_and_authorization_survive_upgrade(self):
        historical(self.db)
        self.db.execute(
            """INSERT INTO stripe_refund_authorizations_v3
               (authorization_id, terms_hash, serial, purchase_id, authorization_json, state, created_at)
               VALUES ('refund', 'sample', 1, 'sale', '{}', 'PENDING', 1)"""
        )
        row = self.db.execute("SELECT * FROM voucher_records_v2").fetchone()
        create_presale_schema(self.db)
        self.assertEqual(dict(row), dict(self.db.execute("SELECT * FROM voucher_records_v2").fetchone()))
        self.assertEqual(self.db.execute("SELECT state FROM stripe_refund_authorizations_v3").fetchone()[0], "PENDING")
        self.db.execute("UPDATE voucher_records_v2 SET payment_rail='STRIPE_USD'")
        before = snapshot(self.db)
        create_presale_schema(self.db)
        self.assertEqual(snapshot(self.db), before)
        self.assert_clean()

    def test_unrecognized_column_rolls_back(self):
        historical(self.db, extra=True)
        self.db.execute("UPDATE voucher_records_v2 SET unrecognized='retain'")
        with self.assertRaisesRegex(RuntimeError, "without data loss"):
            create_presale_schema(self.db)
        self.assertEqual(self.db.execute("SELECT unrecognized FROM voucher_records_v2").fetchone()[0], "retain")
        self.assertIsNone(self.db.execute("SELECT name FROM sqlite_master WHERE name='voucher_records_v2_rc27'").fetchone())
        self.assert_clean()

    def test_older_optional_columns_reappear(self):
        create_presale_schema(self.db)
        self.db.execute("ALTER TABLE presale_series_v2 DROP COLUMN chain_collection_id")
        create_presale_schema(self.db)
        self.assertIn("chain_collection_id", {r[1] for r in self.db.execute("PRAGMA table_info(presale_series_v2)")})
        self.assert_clean()

    def test_missing_parent_rejected(self):
        create_presale_schema(self.db)
        populate(self.db)
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("DELETE FROM presale_series_v2")
        self.assert_clean()
