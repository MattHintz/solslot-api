"""Owner-scoped, restart-safe records of exact Testnet token transfers.

A read never broadcasts. The signed bytes and their input reservations survive
an ambiguous submission. SQLite serializes preparation across worker processes.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import sqlite3
import stat

from chia_rs import G2Element

from .holder_cash_journal import CashJournal, canonical, hx


class TokensJournal:
    db = CashJournal.db

    def __init__(self, path):
        self.path = Path(path)
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            s = os.fstat(fd)
            if not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid() or s.st_mode & 0o077:
                raise ValueError("The token transfer history must be a private file.")
        finally:
            os.close(fd)
        with self.db() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS transfers(
                    id TEXT PRIMARY KEY, vault TEXT NOT NULL, generation TEXT NOT NULL,
                    owner TEXT NOT NULL, intent TEXT NOT NULL, terms TEXT NOT NULL,
                    expires INTEGER NOT NULL, state TEXT NOT NULL, height INTEGER,
                    unsigned BLOB NOT NULL, signed BLOB, request TEXT,
                    UNIQUE(vault,generation,owner,request));
                CREATE TABLE IF NOT EXISTS request_aliases(vault TEXT NOT NULL, generation TEXT NOT NULL,
                    owner TEXT NOT NULL, request TEXT NOT NULL, tx TEXT NOT NULL REFERENCES transfers(id),
                    PRIMARY KEY(vault,generation,owner,request));
                CREATE INDEX IF NOT EXISTS tx_vault ON transfers(vault,generation,owner);
                CREATE TABLE IF NOT EXISTS inputs(coin TEXT PRIMARY KEY, tx TEXT NOT NULL REFERENCES transfers(id));
            """)

    @staticmethod
    def operation(scope, ident, db):
        r = db.execute(
            "SELECT * FROM transfers WHERE vault=? AND generation=? AND owner=? AND id=?",
            (*scope, ident),
        ).fetchone()
        if not r:
            raise LookupError("There is no such transfer for this vault.")
        return dict(r)

    def get(self, scope, ident):
        with self.db() as db:
            return self.operation(scope, ident, db)

    def recent(self, scope):
        with self.db() as db:
            return [
                dict(r)
                for r in db.execute(
                    "SELECT * FROM transfers WHERE vault=? AND generation=? AND owner=? ORDER BY rowid DESC LIMIT 32",
                    scope,
                )
            ]

    @staticmethod
    def _match(db, scope, intent, request_id, now):
        if request_id:
            # Keep every explicitly acknowledged idempotency key, including one
            # attached to an already-open identical transfer.
            row = db.execute(
                "SELECT t.* FROM transfers t LEFT JOIN request_aliases a ON a.tx=t.id "
                "WHERE t.vault=? AND t.generation=? AND t.owner=? AND (t.request=? OR a.request=?)",
                (*scope, request_id, request_id),
            ).fetchone()
            if row and row["intent"] != intent:
                raise ValueError("This request was already used for a different payment.")
            if row:
                return dict(row)
        row = db.execute(
            "SELECT * FROM transfers WHERE vault=? AND generation=? AND owner=? AND intent=? "
            "AND state IN ('prepared','signed','submission_pending','submitted') AND expires>? "
            "ORDER BY rowid DESC LIMIT 1",
            (*scope, intent, now),
        ).fetchone()
        if row and request_id:
            db.execute(
                "INSERT INTO request_aliases VALUES(?,?,?,?,?)", (*scope, request_id, row["id"])
            )
        return dict(row) if row else None

    def match(self, scope, intent, request_id, now):
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            return self._match(db, scope, intent, request_id, now)

    def save(self, scope, intent, request_id, terms, bundle, now):
        if bundle.aggregated_signature != G2Element() or not bundle.coin_spends:
            raise ValueError("Expected an unsigned transfer.")
        raw = bytes(bundle)
        ident = hx(hashlib.sha256(raw).digest())
        ids = {hx(s.coin.name()) for s in bundle.coin_spends}
        if len(ids) != len(bundle.coin_spends):
            raise ValueError("The same input appeared twice.")
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            # The timestamp is also an upper bound inside the coin spends. Only
            # unsigned expired drafts can give up their reservation automatically.
            db.execute(
                "DELETE FROM inputs WHERE tx IN (SELECT id FROM transfers "
                "WHERE state='prepared' AND expires<=?)",
                (now,),
            )
            db.execute(
                "UPDATE transfers SET state='expired' WHERE state='prepared' AND expires<=?", (now,)
            )
            prior = self._match(db, scope, intent, request_id, now)
            if prior:
                return prior
            if (
                db.execute(
                    "SELECT COUNT(*) FROM transfers WHERE vault=? AND generation=? AND owner=? "
                    "AND state IN ('prepared','signed','submission_pending','submitted')",
                    scope,
                ).fetchone()[0]
                >= 24
            ):
                raise ValueError(
                    "This vault already has several open transfers. Review them before sending."
                )
            try:
                db.execute(
                    "INSERT INTO transfers(id,vault,generation,owner,intent,terms,expires,state,unsigned,request) "
                    "VALUES(?,?,?,?,?,?,?,'prepared',?,?)",
                    (ident, *scope, intent, canonical(terms), terms["expiresAt"], raw, request_id),
                )
                db.executemany("INSERT INTO inputs VALUES (?,?)", [(coin, ident) for coin in ids])
            except sqlite3.IntegrityError as exc:
                raise ValueError(
                    "One of these coins is already reserved. Check the existing transfer."
                ) from exc
            return self.operation(scope, ident, db)

    def accept(self, scope, ident, signed):
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            r = self.operation(scope, ident, db)
            raw = bytes(signed)
            if r["signed"] is not None:
                if r["signed"] != raw:
                    raise ValueError("A different wallet reply was already saved.")
                return r
            if r["state"] != "prepared":
                raise ValueError("The wallet review is no longer open.")
            db.execute("UPDATE transfers SET state='signed',signed=? WHERE id=?", (raw, ident))
            return self.operation(scope, ident, db)

    def state(self, scope, ident, state, height=None, *, unsigned_only=False):
        if state not in {
            "confirmed",
            "submission_pending",
            "submitted",
            "expired",
            "conflict",
            "signed",
        }:
            raise ValueError("Invalid transfer state")
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            previous = self.operation(scope, ident, db)
            if unsigned_only and previous["signed"] is not None:
                return previous
            if previous["state"] == "confirmed" and state != "confirmed":
                return previous
            if previous["state"] in {"expired", "conflict"} and state != "confirmed":
                return previous
            if previous["state"] == "submitted" and state == "submission_pending":
                return previous
            if state in {"submitted", "submission_pending", "signed"} and not previous["signed"]:
                return previous
            db.execute("UPDATE transfers SET state=?,height=? WHERE id=?", (state, height, ident))
            if state in {"confirmed", "expired", "conflict"}:
                db.execute("DELETE FROM inputs WHERE tx=?", (ident,))
            return self.operation(scope, ident, db)

    def reservations(self, now):
        with self.db() as db:
            # A disconnected browser should never prevent this vault from making
            # a future payment after its *unsigned* proposal has expired.
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "DELETE FROM inputs WHERE tx IN (SELECT id FROM transfers WHERE state='prepared' AND expires<=?)",
                (now,),
            )
            db.execute(
                "UPDATE transfers SET state='expired' WHERE state='prepared' AND expires<=?", (now,)
            )
            return {r[0] for r in db.execute("SELECT coin FROM inputs")}
