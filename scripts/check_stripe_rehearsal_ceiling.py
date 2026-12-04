#!/usr/bin/env python3
"""Fail-closed checks for the production Stripe rehearsal ceiling.

This script reads the chain-coordination SQLite stores without migrating or
mutating them. Infrastructure may arm the static Stripe workers only while the
signed customer windows are closed. It may disarm those workers only after the
same windows are closed and every accepted Stripe operation is terminal.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sqlite3
import sys
from typing import Any


_GATE_NAMES = ("minting", "presale", "purchases")
_DIRECT_TERMINAL_STATES = frozenset({"FINALIZED"})
_VOUCHER_TERMINAL_STATES = frozenset({"REFUNDED", "REDEEMED"})
_REFUND_TERMINAL_STATES = frozenset({"COMPLETED"})


class CeilingCheckError(RuntimeError):
    """The requested ceiling transition is not currently safe."""


def _read_only_connection(path: str) -> sqlite3.Connection:
    database = Path(path).expanduser().resolve()
    if not database.is_file():
        raise CeilingCheckError(f"required SQLite store does not exist: {database}")
    connection = sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA query_only = ON")
    return connection


def _require_table(connection: sqlite3.Connection, table: str) -> None:
    row = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (table,),
    ).fetchone()
    if row is None:
        raise CeilingCheckError(f"required SQLite table is missing: {table}")


def _closed_launch_gates(genesis_db: str) -> dict[str, Any]:
    with _read_only_connection(genesis_db) as connection:
        _require_table(connection, "ceremonies")
        _require_table(connection, "launch_gates")
        active_count = int(
            connection.execute(
                "SELECT COUNT(*) FROM ceremonies "
                "WHERE state NOT IN ('locked', 'abandoned')"
            ).fetchone()[0]
        )
        if active_count:
            raise CeilingCheckError(
                "Stripe rehearsal requires a locked genesis; "
                f"found {active_count} nonterminal ceremony record(s)"
            )
        ceremony = connection.execute(
            "SELECT ceremony_id,state FROM ceremonies "
            "WHERE state='locked' ORDER BY created_at DESC LIMIT 1"
        ).fetchone()
        if ceremony is None:
            raise CeilingCheckError("Stripe rehearsal requires a locked genesis")
        ceremony_id = str(ceremony["ceremony_id"])
        rows = connection.execute(
            "SELECT gate_name,state FROM launch_gates "
            "WHERE ceremony_id=? "
            "AND gate_name IN ('minting','presale','purchases')",
            (ceremony_id,),
        ).fetchall()

    configured = {str(row["gate_name"]): str(row["state"]) for row in rows}
    unsafe = {
        name: configured[name]
        for name in _GATE_NAMES
        if name in configured and configured[name] not in {"closed", "cancelled"}
    }
    if unsafe:
        states = ", ".join(f"{name}={state}" for name, state in sorted(unsafe.items()))
        raise CeilingCheckError(
            "signed write windows must be explicitly closed before changing "
            f"the Stripe ceiling: {states}"
        )
    return {
        "ceremonyId": ceremony_id,
        "gates": {name: configured.get(name, "not-configured") for name in _GATE_NAMES},
    }


def _stripe_operation_summary(delivery_db: str) -> dict[str, Any]:
    with _read_only_connection(delivery_db) as connection:
        _require_table(connection, "stripe_delivery_operations")
        rows = connection.execute(
            "SELECT state,COUNT(*) AS operation_count "
            "FROM stripe_delivery_operations "
            "WHERE LOWER(payment_rail)='stripe' "
            "GROUP BY state ORDER BY state"
        ).fetchall()
    counts = {str(row["state"]): int(row["operation_count"]) for row in rows}
    nonterminal = {
        state: count
        for state, count in counts.items()
        if state not in _DIRECT_TERMINAL_STATES and count > 0
    }
    return {
        "counts": counts,
        "nonterminal": nonterminal,
        "nonterminalCount": sum(nonterminal.values()),
    }


def _stripe_voucher_summary(admin_db: str) -> dict[str, Any]:
    with _read_only_connection(admin_db) as connection:
        _require_table(connection, "voucher_records_v2")
        _require_table(connection, "stripe_refund_authorizations_v3")
        voucher_rows = connection.execute(
            "SELECT state,COUNT(*) AS operation_count "
            "FROM voucher_records_v2 WHERE payment_rail='STRIPE_USD' "
            "GROUP BY state ORDER BY state"
        ).fetchall()
        refund_rows = connection.execute(
            "SELECT state,COUNT(*) AS operation_count "
            "FROM stripe_refund_authorizations_v3 "
            "GROUP BY state ORDER BY state"
        ).fetchall()
    voucher_counts = {
        str(row["state"]): int(row["operation_count"]) for row in voucher_rows
    }
    refund_counts = {
        str(row["state"]): int(row["operation_count"]) for row in refund_rows
    }
    nonterminal_vouchers = {
        state: count
        for state, count in voucher_counts.items()
        if state not in _VOUCHER_TERMINAL_STATES and count > 0
    }
    nonterminal_refunds = {
        state: count
        for state, count in refund_counts.items()
        if state not in _REFUND_TERMINAL_STATES and count > 0
    }
    return {
        "voucherCounts": voucher_counts,
        "refundAuthorizationCounts": refund_counts,
        "nonterminalVouchers": nonterminal_vouchers,
        "nonterminalRefundAuthorizations": nonterminal_refunds,
        "nonterminalCount": (
            sum(nonterminal_vouchers.values())
            + sum(nonterminal_refunds.values())
        ),
    }


def check_transition(
    *,
    mode: str,
    genesis_db: str,
    delivery_db: str,
    admin_db: str,
) -> dict[str, Any]:
    gates = _closed_launch_gates(genesis_db)
    operations = _stripe_operation_summary(delivery_db)
    vouchers = _stripe_voucher_summary(admin_db)
    if mode == "disarm" and (
        operations["nonterminalCount"] or vouchers["nonterminalCount"]
    ):
        states = [
            *(
                f"direct:{state}={count}"
                for state, count in sorted(operations["nonterminal"].items())
            ),
            *(
                f"voucher:{state}={count}"
                for state, count in sorted(
                    vouchers["nonterminalVouchers"].items()
                )
            ),
            *(
                f"refund:{state}={count}"
                for state, count in sorted(
                    vouchers["nonterminalRefundAuthorizations"].items()
                )
            ),
        ]
        raise CeilingCheckError(
            "Stripe workers must remain armed until every accepted operation is "
            f"terminal: {', '.join(states)}"
        )
    return {
        "ok": True,
        "mode": mode,
        "launch": gates,
        "stripeOperations": operations,
        "stripeVouchers": vouchers,
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("arm", "disarm"), required=True)
    parser.add_argument("--genesis-db", required=True)
    parser.add_argument("--delivery-db", required=True)
    parser.add_argument("--admin-db", required=True)
    return parser


async def observe_saved_mainnet_card(args, *, now, transport=None):
    """Use the existing operator journal reader. Do not migrate, create or sign anything."""
    from contextlib import closing
    from solslot_api.mainnet_card_validator_reader import MainnetCardReaderProfile, read_mainnet_paid_card
    from solslot_api.vault_card_store import VaultCardStore
    profile = MainnetCardReaderProfile(args.account, args.generation, args.anchor, Path(args.credential_file))
    with closing(_read_only_connection(args.order_db)) as db:
        db.execute("BEGIN")
        for table in ("vault_card_orders", "vault_card_events", "deployment_generation_binding"):
            _require_table(db, table)
        bindings = db.execute("SELECT generation_id,network FROM deployment_generation_binding").fetchall()
        if len(bindings) != 1 or tuple(bindings[0]) != (profile.generation_id, "mainnet"):
            raise CeilingCheckError("Order journal has a different production generation")
        row = db.execute("SELECT * FROM vault_card_orders WHERE purchase_id=?", (args.purchase,)).fetchone()
        ev = db.execute("SELECT kind,object_id,payment_id,purchase_id FROM vault_card_events WHERE event_id=?",
                        (args.event,)).fetchone()
        if row is None or ev is None:
            raise CeilingCheckError("Original saved card order and received event are required")
        order = VaultCardStore._doc(row)
        if (order.purchase_id != args.purchase or row["release_id"] != order.release_id or
                tuple(ev) != ("payment_intent.succeeded",order.payment_intent_id,order.payment_intent_id,args.purchase)):
            raise CeilingCheckError("Recorded event differs from its original card order")
    paid = await read_mainnet_paid_card(profile, order, args.event, now=now, transport=transport)
    return dict(schema="solslot.stripe-card-readback.v1", network="mainnet", mode="live", accountId=order.account_id,
                purchaseId=order.purchase_id,generationId=order.generation_id,generationAnchor=order.generation_anchor_hash,
                verifiedAmountMinor=paid.amount_minor,currency=order.currency,deedCount=len(order.deed_launcher_ids),
                evidenceHash="0x"+paid.evidence_hash.hex(),paymentObserved=True,signatureIssued=False,
                deedDeliveryChecked=False)


def _observation(argv):
    import asyncio
    import time
    from httpx import HTTPError
    from solslot_api.protocol_artifacts import PaymentArtifactError
    parser = argparse.ArgumentParser(prog="check_stripe_rehearsal_ceiling.py observe-mainnet-card",
                                     description="Read an existing production Stripe card payment. No signing or delivery.")
    for flag in ("account","generation","anchor","credential-file","order-db","purchase","event"):
        parser.add_argument("--" + flag, required=True)
    args = parser.parse_args(argv)
    try:
        result = asyncio.run(observe_saved_mainnet_card(args, now=int(time.time())))
    except (CeilingCheckError, PaymentArtifactError, ValueError, OSError, sqlite3.Error, HTTPError, KeyError, TypeError):
        print("Mainnet card observation failed. Check the order, account, provider and credential permissions.",
              file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


def _delivery_backlog(argv: list[str]) -> int:
    """Report paid Stripe deeds awaiting delivery. This probe never changes an order."""
    from contextlib import closing
    import time

    parser = argparse.ArgumentParser(description="Check the age of paid mainnet Stripe deed deliveries.")
    parser.add_argument("--delivery-db", required=True)
    parser.add_argument("--generation", required=True)
    parser.add_argument("--alert-after-seconds", type=int, required=True)
    args = parser.parse_args(argv)
    if args.alert_after_seconds < 1 or not args.generation.strip():
        parser.error("a positive alert age and a nonempty generation are required")
    now = int(time.time())
    try:
        with closing(_read_only_connection(args.delivery_db)) as db:
            db.execute("BEGIN")
            _require_table(db, "deployment_generation_binding")
            bindings = list(map(tuple, db.execute("SELECT generation_id,network FROM deployment_generation_binding")))
            if bindings != [(args.generation, "mainnet")]:
                raise CeilingCheckError("Wrong delivery journal")
            _require_table(db, "stripe_delivery_operations")
            # Retries update updated_at. The age belongs to the original recorded payment.
            row = db.execute(
                "SELECT COUNT(*), MIN(created_at), MAX(created_at), "
                "COUNT(CASE WHEN state='MANUAL_REVIEW' THEN 1 END) "
                "FROM stripe_delivery_operations WHERE payment_rail='stripe' "
                "AND delivery_kind='smartdeed' AND state<>'FINALIZED'"
            ).fetchone()
        count, oldest, newest, manual = row
        if count and (not isinstance(oldest, int) or not isinstance(newest, int)
                      or oldest <= 0 or newest > now):
            raise CeilingCheckError("Invalid payment timestamp")
        age = now - oldest if count else 0
        result = dict(scope="journaled-stripe-deed-deliveries", checkedAt=now, pending=count,
                      oldestSeconds=age, manualReview=manual,
                      needsAttention=bool(manual or age >= args.alert_after_seconds))
    except (CeilingCheckError, sqlite3.Error, OSError):
        print("Could not verify the production Stripe delivery journal.", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 1 if result["needsAttention"] else 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["delivery-backlog"]:
        return _delivery_backlog(argv[1:])
    if argv[:1] == ["observe-mainnet-card"]:
        return _observation(argv[1:])
    args = _parser().parse_args(argv)
    try:
        result = check_transition(
            mode=args.mode,
            genesis_db=args.genesis_db,
            delivery_db=args.delivery_db,
            admin_db=args.admin_db,
        )
    except (CeilingCheckError, sqlite3.Error) as exc:
        print(f"Stripe rehearsal ceiling check failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
