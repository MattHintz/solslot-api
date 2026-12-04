"""Immutable customer quotes and signed executions. Never reconstruct a signed offer on retry."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import stat
from contextlib import contextmanager
from pathlib import Path


def hx(value):
    return "0x" + value.hex()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


class CashJournal:
    def __init__(self, path):
        self.path = Path(path)
        # Create privately from the outset, including SQLite journals created next to the file.
        descriptor = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            mode = os.fstat(descriptor)
            if not stat.S_ISREG(mode.st_mode) or mode.st_uid != os.geteuid() or stat.S_IMODE(mode.st_mode) & 0o077:
                raise ValueError("The checkout journal must be a private file owned by the service account.")
        finally:
            os.close(descriptor)
        with self.db() as conn:
            conn.executescript("""
            CREATE TABLE IF NOT EXISTS holder_cash_quotes (
                id TEXT PRIMARY KEY, vault TEXT NOT NULL, generation TEXT NOT NULL, expires INTEGER NOT NULL,
                terms TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS holder_cash_owner ON holder_cash_quotes(vault,generation,expires);
            CREATE TABLE IF NOT EXISTS holder_cash_execution (
                id TEXT PRIMARY KEY, quote_id TEXT NOT NULL UNIQUE REFERENCES holder_cash_quotes(id),
                offer_hash TEXT NOT NULL, bundle BLOB NOT NULL, payout TEXT NOT NULL,
                state TEXT NOT NULL CHECK(state in ('prepared','submitted','confirmed','expired','conflict')),
                height INTEGER, attempted INTEGER NOT NULL DEFAULT 0, mempool_observed INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS holder_cash_portable (id TEXT PRIMARY KEY REFERENCES holder_cash_execution(id), matched_offer TEXT NOT NULL);
            """)

    @contextmanager
    def db(self):
        conn = sqlite3.connect(self.path, timeout=5)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def quote(self, terms, now):
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            # Unused quotations have no signed material. Retain all reviewed orders.
            db.execute("DELETE FROM holder_cash_quotes WHERE expires < ? AND NOT EXISTS "
                       "(SELECT 1 FROM holder_cash_execution e WHERE e.quote_id=holder_cash_quotes.id)", (now-86400,))
            n=db.execute("SELECT COUNT(*) FROM holder_cash_quotes WHERE vault=? AND generation=? AND expires>?",
                         (terms["vaultLauncherId"],terms["generationId"],now)).fetchone()[0]
            if n>=40:
                raise ValueError("Too many active quotes. Review an existing quote or wait for one to expire.")
            ident=hx(secrets.token_bytes(32))
            terms={**terms,"quoteId":ident}
            db.execute("INSERT INTO holder_cash_quotes VALUES (?,?,?,?,?)",(ident,terms["vaultLauncherId"],
                       terms["generationId"],terms["expiresAt"],canonical(terms)))
        return terms

    def terms(self,vault,generation,identity):
        with self.db() as db:
            row=db.execute("SELECT terms FROM holder_cash_quotes WHERE vault=? AND generation=? AND id=?",
                           (vault,generation,identity)).fetchone()
        if not row: raise LookupError("Quote unavailable for this vault.")
        return json.loads(row[0])

    def execution(self,vault,generation,identity,*,by_quote=False):
        key="q.id" if by_quote else "e.id"
        with self.db() as db:
            row=db.execute("SELECT e.*,q.terms FROM holder_cash_execution e JOIN holder_cash_quotes q "
                f"ON e.quote_id=q.id WHERE q.vault=? AND q.generation=? AND {key}=?",
                (vault,generation,identity)).fetchone()
        if row is None: raise LookupError("Review unavailable for this vault.")
        return dict(row)

    def prepare(self,terms,offer_bytes,bundle,payout_coin,matched_offer=None):
        qid=terms["quoteId"]
        digest=hashlib.sha256(offer_bytes).hexdigest()
        ident=hx(hashlib.sha256(b"solslot.holder-cash.v1"+bytes.fromhex(qid[2:])+bytes(bundle.name())).digest())
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            found=db.execute("SELECT id,offer_hash FROM holder_cash_execution WHERE quote_id=?",(qid,)).fetchone()
            if found:
                if found["id"]!=ident or found["offer_hash"]!=digest:
                    raise ValueError("A different signed offer is already saved for this quote.")
            else:
                db.execute("INSERT INTO holder_cash_execution(id,quote_id,offer_hash,bundle,payout,state) "
                    "VALUES (?,?,?,?,?,'prepared')",(ident,qid,digest,bytes(bundle),hx(payout_coin.name())))
            if matched_offer:db.execute("INSERT OR IGNORE INTO holder_cash_portable VALUES (?,?)",(ident,matched_offer))
        return self.execution(terms["vaultLauncherId"],terms["generationId"],ident)

    def portable(self,vault,generation,ident):
        from chia_rs import SpendBundle
        r=self.execution(vault,generation,ident)
        b=SpendBundle.from_bytes(r["bundle"])
        with self.db() as db:
            matched=db.execute("SELECT matched_offer FROM holder_cash_portable WHERE id=?",(r["id"],)).fetchone()
        out={"schema":"solslot.cash-offer-export.v1","network":"testnet11","generationId":generation,
             "vaultLauncherId":vault,"operationId":r["id"],"originalOfferSha256":r["offer_hash"],
             "payoutCoinId":r["payout"],"spendBundleId":hx(b.name()),"spendBundle":b.to_json_dict()}
        if matched:out.update(matchedOffer=matched[0],matchedOfferSha256=hashlib.sha256(matched[0].encode('ascii')).hexdigest())
        return out

    def record(self,ident,state,height=None):
        with self.db() as db:
            db.execute("UPDATE holder_cash_execution SET state=?,height=?,mempool_observed=0 WHERE id=?",(state,height,ident))

    def attempting(self,ident):
        with self.db() as db:
            db.execute("UPDATE holder_cash_execution SET attempted=1,state='submitted',height=NULL WHERE id=?",(ident,))

    def observed(self,ident):
        with self.db() as db:
            db.execute("UPDATE holder_cash_execution SET mempool_observed=1 WHERE id=?",(ident,))

    def recent(self,vault,generation):
        with self.db() as db:
            return [r[0] for r in db.execute("SELECT e.id FROM holder_cash_execution e JOIN holder_cash_quotes q "
                "ON q.id=e.quote_id WHERE q.vault=? AND q.generation=? ORDER BY q.expires DESC,e.rowid DESC LIMIT 20",
                (vault,generation))]
