"""SQLite schema for the existing V2 presale store."""

from __future__ import annotations

import sqlite3


def create_presale_schema(connection: sqlite3.Connection) -> None:
    """Initialize the series, voucher and settlement tables on an admitted connection.

    The store owns the connection, row factory, generation checks and subsequent
    campaign and work tables. Preserve the historical SQL and transaction order.
    """
    connection.executescript(
        """
            CREATE TABLE IF NOT EXISTS presale_series_v2 (
              terms_hash TEXT PRIMARY KEY NOT NULL,
              series_singleton_id TEXT NOT NULL UNIQUE,
              collection_id TEXT NOT NULL UNIQUE,
              chain_collection_id TEXT,
              terms_json TEXT NOT NULL,
              state TEXT NOT NULL CHECK (state IN ('PRESALE','LIVE','CANCELED')),
              launched_at INTEGER,
              launch_evidence_id TEXT,
              governance_execution_id TEXT,
              cancel_reason TEXT,
              phase_target_state TEXT,
              phase_bundle_id TEXT,
              phase_input_coin_id TEXT,
              phase_output_coin_id TEXT,
              phase_output_inner_puzzle_hash TEXT,
              phase_launch_anchor INTEGER,
              phase_governance_execution_ids_json TEXT,
              phase_submitted_at INTEGER,
              phase_confirmed_height INTEGER,
              singleton_parent_coin_id TEXT,
              singleton_full_puzzle_hash TEXT,
              singleton_launch_bundle_id TEXT,
              current_coin_id TEXT,
              current_inner_puzzle_hash TEXT,
              lineage_parent_name TEXT,
              lineage_inner_puzzle_hash TEXT,
              sold_count INTEGER NOT NULL DEFAULT 0,
              redeemed_count INTEGER NOT NULL DEFAULT 0,
              refunded_count INTEGER NOT NULL DEFAULT 0,
              created_at INTEGER NOT NULL,
              updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS presale_payment_events_v2 (
              global_payment_id TEXT PRIMARY KEY NOT NULL,
              terms_hash TEXT NOT NULL REFERENCES presale_series_v2(terms_hash),
              order_key TEXT NOT NULL,
              evidence_id TEXT NOT NULL UNIQUE,
              outcome TEXT NOT NULL CHECK (outcome IN ('PAYMENT_CONFIRMED','REFUND_REQUIRED')),
              serial INTEGER,
              created_at INTEGER NOT NULL,
              UNIQUE (terms_hash, order_key)
            );
            CREATE TABLE IF NOT EXISTS voucher_records_v2 (
              terms_hash TEXT NOT NULL REFERENCES presale_series_v2(terms_hash),
              serial INTEGER NOT NULL,
              deed_launcher_id TEXT NOT NULL,
              payment_rail TEXT NOT NULL CHECK (payment_rail IN ('BASE_SEPOLIA_USDC','CHIA_XCH','STRIPE_USD')),
              payment_principal INTEGER NOT NULL,
              base_price_minor INTEGER NOT NULL,
              technology_fee_bps INTEGER NOT NULL,
              technology_fee_minor INTEGER NOT NULL,
              gross_price_minor INTEGER NOT NULL,
              original_payer TEXT NOT NULL,
              vault_launcher_id TEXT NOT NULL,
              vault_p2_puzzle_hash TEXT NOT NULL,
              purchase_id TEXT NOT NULL UNIQUE,
              global_payment_id TEXT NOT NULL UNIQUE,
              commitment_hash TEXT NOT NULL UNIQUE,
              commitment_json TEXT NOT NULL,
              purchase_artifact_json TEXT,
              settlement_receipt_json TEXT,
              processing_charge_minor INTEGER NOT NULL DEFAULT 0,
              state TEXT NOT NULL CHECK (state IN ('PENDING_ISSUANCE','ISSUANCE_SUBMITTED','ESCROWED','REFUNDING','REFUNDED','REDEEMING','REDEEMED')),
              payment_evidence_id TEXT NOT NULL,
              issuance_evidence_id TEXT,
              issuance_bundle_id TEXT,
              issuance_signer_indices_json TEXT,
              funding_bundle_id TEXT,
              purchase_launcher_coin_id TEXT,
              purchase_launcher_puzzle_hash TEXT,
              voucher_launcher_id TEXT,
              voucher_output_coin_id TEXT,
              payment_commitment_coin_id TEXT,
              series_input_coin_id TEXT,
              series_output_coin_id TEXT,
              issuance_confirmed_height INTEGER,
              refund_evidence_id TEXT,
              refund_action INTEGER,
              refund_bundle_id TEXT,
              refund_output_coin_id TEXT,
              terminal_voucher_coin_id TEXT,
              refund_series_input_coin_id TEXT,
              refund_series_output_coin_id TEXT,
              refund_vault_input_coin_id TEXT,
              refund_vault_output_coin_id TEXT,
              refund_submitted_at INTEGER,
              refund_confirmed_height INTEGER,
              redemption_bundle_id TEXT,
              redemption_treasury_output_coin_id TEXT,
              redemption_deed_output_coin_id TEXT,
              redemption_terminal_voucher_coin_id TEXT,
              redemption_series_input_coin_id TEXT,
              redemption_series_output_coin_id TEXT,
              redemption_deed_input_coin_id TEXT,
              external_settlement_evidence_hash TEXT,
              terminal_exact_execution_json TEXT,
              terminal_fee_coin_id TEXT,
              terminal_fee_mojos INTEGER,
              terminal_execution_observed_at INTEGER,
              redemption_submitted_at INTEGER,
              redemption_confirmed_height INTEGER,
              delivery_evidence_id TEXT,
              delivery_output_coin_id TEXT,
              created_at INTEGER NOT NULL,
              updated_at INTEGER NOT NULL,
              PRIMARY KEY (terms_hash, serial),
              UNIQUE (terms_hash, deed_launcher_id)
            );
            CREATE INDEX IF NOT EXISTS idx_presale_v2_state
              ON voucher_records_v2(terms_hash, state, serial);
            CREATE TABLE IF NOT EXISTS base_settlement_authorizations_v2 (
              authorization_id TEXT PRIMARY KEY NOT NULL,
              global_payment_id TEXT NOT NULL UNIQUE,
              terms_hash TEXT NOT NULL,
              serial INTEGER NOT NULL,
              outcome TEXT NOT NULL CHECK (outcome IN ('DELIVERED','REFUND')),
              authorization_hash TEXT NOT NULL UNIQUE,
              authorization_json TEXT NOT NULL,
              state TEXT NOT NULL CHECK (state IN ('PENDING','RELAYED')),
              created_at INTEGER NOT NULL,
              relayed_at INTEGER,
              relay_evidence_json TEXT,
              FOREIGN KEY (terms_hash, serial)
                REFERENCES voucher_records_v2(terms_hash, serial)
            );
            CREATE INDEX IF NOT EXISTS idx_base_settlement_v2_state
              ON base_settlement_authorizations_v2(state, created_at);
            CREATE TABLE IF NOT EXISTS stripe_refund_authorizations_v3 (
              authorization_id TEXT PRIMARY KEY NOT NULL,
              terms_hash TEXT NOT NULL,
              serial INTEGER NOT NULL,
              purchase_id TEXT NOT NULL UNIQUE,
              authorization_json TEXT NOT NULL,
              state TEXT NOT NULL CHECK (state IN ('PENDING','COMPLETED')),
              created_at INTEGER NOT NULL,
              completed_at INTEGER,
              completion_json TEXT,
              FOREIGN KEY (terms_hash, serial)
                REFERENCES voucher_records_v2(terms_hash, serial)
            );
            CREATE INDEX IF NOT EXISTS idx_stripe_refund_v3_state
              ON stripe_refund_authorizations_v3(state, created_at);
            """
    )
    columns = {
        row[1]
        for row in connection.execute(
            "PRAGMA table_info(presale_series_v2)"
        ).fetchall()
    }
    for name in (
        "singleton_parent_coin_id",
        "singleton_full_puzzle_hash",
        "singleton_launch_bundle_id",
        "chain_collection_id",
        "current_coin_id",
        "current_inner_puzzle_hash",
        "lineage_parent_name",
        "lineage_inner_puzzle_hash",
        "phase_target_state",
        "phase_bundle_id",
        "phase_input_coin_id",
        "phase_output_coin_id",
        "phase_output_inner_puzzle_hash",
        "phase_governance_execution_ids_json",
    ):
        if name not in columns:
            connection.execute(
                f"ALTER TABLE presale_series_v2 ADD COLUMN {name} TEXT"
            )
    for name in (
        "phase_launch_anchor",
        "phase_submitted_at",
        "phase_confirmed_height",
    ):
        if name not in columns:
            connection.execute(
                f"ALTER TABLE presale_series_v2 ADD COLUMN {name} INTEGER"
            )
    voucher_columns = {
        row[1]
        for row in connection.execute(
            "PRAGMA table_info(voucher_records_v2)"
        ).fetchall()
    }
    voucher_text_columns = (
        "purchase_artifact_json",
        "settlement_receipt_json",
        "issuance_signer_indices_json",
        "refund_bundle_id",
        "refund_output_coin_id",
        "terminal_voucher_coin_id",
        "refund_series_input_coin_id",
        "refund_series_output_coin_id",
        "refund_vault_input_coin_id",
        "refund_vault_output_coin_id",
        "redemption_bundle_id",
        "redemption_treasury_output_coin_id",
        "redemption_deed_output_coin_id",
        "redemption_terminal_voucher_coin_id",
        "redemption_series_input_coin_id",
        "redemption_series_output_coin_id",
        "redemption_deed_input_coin_id",
        "external_settlement_evidence_hash",
        "terminal_exact_execution_json",
        "terminal_fee_coin_id",
    )
    for name in voucher_text_columns:
        if name not in voucher_columns:
            connection.execute(
                f"ALTER TABLE voucher_records_v2 ADD COLUMN {name} TEXT"
            )
    for name in (
        "processing_charge_minor",
        "refund_action",
        "refund_submitted_at",
        "refund_confirmed_height",
        "redemption_submitted_at",
        "redemption_confirmed_height",
        "terminal_fee_mojos",
        "terminal_execution_observed_at",
    ):
        if name not in voucher_columns:
            connection.execute(
                f"ALTER TABLE voucher_records_v2 ADD COLUMN {name} INTEGER"
            )
    _upgrade_voucher_payment_rail_constraint(connection)


def _upgrade_voucher_payment_rail_constraint(connection: sqlite3.Connection) -> None:
    """Rebuild an initialized pre-Stripe table without changing its rows."""

    row = connection.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name=?",
        ("voucher_records_v2",),
    ).fetchone()
    if row is None or "STRIPE_USD" in str(row["sql"] or ""):
        return
    connection.execute(
        "UPDATE voucher_records_v2 SET processing_charge_minor=0 "
        "WHERE processing_charge_minor IS NULL"
    )
    connection.execute("PRAGMA foreign_keys=OFF")
    try:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(
            """
                CREATE TABLE voucher_records_v2_rc27 (
                  terms_hash TEXT NOT NULL REFERENCES presale_series_v2(terms_hash),
                  serial INTEGER NOT NULL,
                  deed_launcher_id TEXT NOT NULL,
                  payment_rail TEXT NOT NULL CHECK (payment_rail IN ('BASE_SEPOLIA_USDC','CHIA_XCH','STRIPE_USD')),
                  payment_principal INTEGER NOT NULL,
                  base_price_minor INTEGER NOT NULL,
                  technology_fee_bps INTEGER NOT NULL,
                  technology_fee_minor INTEGER NOT NULL,
                  gross_price_minor INTEGER NOT NULL,
                  original_payer TEXT NOT NULL,
                  vault_launcher_id TEXT NOT NULL,
                  vault_p2_puzzle_hash TEXT NOT NULL,
                  purchase_id TEXT NOT NULL UNIQUE,
                  global_payment_id TEXT NOT NULL UNIQUE,
                  commitment_hash TEXT NOT NULL UNIQUE,
                  commitment_json TEXT NOT NULL,
                  purchase_artifact_json TEXT,
                  settlement_receipt_json TEXT,
                  processing_charge_minor INTEGER NOT NULL DEFAULT 0,
                  state TEXT NOT NULL CHECK (state IN ('PENDING_ISSUANCE','ISSUANCE_SUBMITTED','ESCROWED','REFUNDING','REFUNDED','REDEEMING','REDEEMED')),
                  payment_evidence_id TEXT NOT NULL,
                  issuance_evidence_id TEXT,
                  issuance_bundle_id TEXT,
                  issuance_signer_indices_json TEXT,
                  funding_bundle_id TEXT,
                  purchase_launcher_coin_id TEXT,
                  purchase_launcher_puzzle_hash TEXT,
                  voucher_launcher_id TEXT,
                  voucher_output_coin_id TEXT,
                  payment_commitment_coin_id TEXT,
                  series_input_coin_id TEXT,
                  series_output_coin_id TEXT,
                  issuance_confirmed_height INTEGER,
                  refund_evidence_id TEXT,
                  refund_action INTEGER,
                  refund_bundle_id TEXT,
                  refund_output_coin_id TEXT,
                  terminal_voucher_coin_id TEXT,
                  refund_series_input_coin_id TEXT,
                  refund_series_output_coin_id TEXT,
                  refund_vault_input_coin_id TEXT,
                  refund_vault_output_coin_id TEXT,
                  refund_submitted_at INTEGER,
                  refund_confirmed_height INTEGER,
                  redemption_bundle_id TEXT,
                  redemption_treasury_output_coin_id TEXT,
                  redemption_deed_output_coin_id TEXT,
                  redemption_terminal_voucher_coin_id TEXT,
                  redemption_series_input_coin_id TEXT,
                  redemption_series_output_coin_id TEXT,
                  redemption_deed_input_coin_id TEXT,
                  external_settlement_evidence_hash TEXT,
                  terminal_exact_execution_json TEXT,
                  terminal_fee_coin_id TEXT,
                  terminal_fee_mojos INTEGER,
                  terminal_execution_observed_at INTEGER,
                  redemption_submitted_at INTEGER,
                  redemption_confirmed_height INTEGER,
                  delivery_evidence_id TEXT,
                  delivery_output_coin_id TEXT,
                  created_at INTEGER NOT NULL,
                  updated_at INTEGER NOT NULL,
                  PRIMARY KEY (terms_hash, serial),
                  UNIQUE (terms_hash, deed_launcher_id)
                )
                """
        )
        old_columns = {
            str(info[1])
            for info in connection.execute(
                "PRAGMA table_info(voucher_records_v2)"
            ).fetchall()
        }
        new_columns = [
            str(info[1])
            for info in connection.execute(
                "PRAGMA table_info(voucher_records_v2_rc27)"
            ).fetchall()
        ]
        if old_columns != set(new_columns):
            raise RuntimeError(
                "pre-Stripe voucher table cannot be migrated without data loss"
            )
        columns_sql = ", ".join(f'"{name}"' for name in new_columns)
        connection.execute(
            f"INSERT INTO voucher_records_v2_rc27 ({columns_sql}) "
            f"SELECT {columns_sql} FROM voucher_records_v2"
        )
        connection.execute("DROP TABLE voucher_records_v2")
        connection.execute(
            "ALTER TABLE voucher_records_v2_rc27 RENAME TO voucher_records_v2"
        )
        connection.execute(
            "CREATE INDEX idx_presale_v2_state "
            "ON voucher_records_v2(terms_hash, state, serial)"
        )
        connection.execute("COMMIT")
    except Exception:
        connection.execute("ROLLBACK")
        raise
    finally:
        connection.execute("PRAGMA foreign_keys=ON")
    violations = connection.execute("PRAGMA foreign_key_check").fetchall()
    if violations:
        raise RuntimeError("voucher payment-rail migration broke foreign keys")
