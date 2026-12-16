"""A single durable Chia fee campaign shared by all vaults, routes and workers.

Provision once, separately from registration and identity. Never create a new
database on service startup. The caller must establish canonical chain evidence,
unique input identities and ownership before reserving. A journal entry alone
does not confer spending authority.
"""
from contextlib import contextmanager
import os
from pathlib import Path
import sqlite3
import stat

from .warp_network_fees import (
    MAX_ACTIONS, MAX_TOTAL_MOJOS, NetworkQuote, Transfer,
    commitment, ensure, hex_id, positive,
)


class NetworkJournal:
    @classmethod
    def provision(cls, path, *, generation, reserve):
        """Exclusive initialization in a private, operator-owned directory."""
        ensure(hex_id(generation) and hex_id(reserve))
        path = Path(path)
        cls._directory(path)
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        db = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)
        try:
            db.executescript("""
                PRAGMA synchronous=FULL;
                BEGIN IMMEDIATE;
                CREATE TABLE program(
                    id INTEGER PRIMARY KEY CHECK(id=1), generation TEXT NOT NULL,
                    reserve TEXT NOT NULL, version INTEGER NOT NULL);
                CREATE TABLE actions(
                    source TEXT PRIMARY KEY NOT NULL, digest TEXT UNIQUE NOT NULL,
                    amount INTEGER NOT NULL CHECK(amount>0), expires INTEGER NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('held','pending','confirmed','cancelled')),
                    plan TEXT UNIQUE, receipt TEXT UNIQUE);
                CREATE TABLE locks(
                    coin TEXT PRIMARY KEY NOT NULL, source TEXT NOT NULL REFERENCES actions(source));
            """)
            db.execute("INSERT INTO program VALUES(1,?,?,1)", (generation, reserve))
            db.commit()
        finally:
            db.close()
        return cls(path, generation=generation, reserve=reserve)

    @staticmethod
    def _directory(path):
        ensure(path.is_absolute() and path.resolve() == path, "Expected an absolute, private journal path")
        directory = path.parent.stat()
        ensure(directory.st_uid == os.geteuid() and not directory.st_mode & 0o077,
               "Expected a private journal directory")

    def __init__(self, path, *, generation, reserve):
        self.path = Path(path)
        self._directory(self.path)
        ensure(hex_id(generation) and hex_id(reserve))
        self.generation, self.reserve = generation, reserve
        self.identity = self._file()
        with self._session():
            pass

    def _file(self):
        info = self.path.lstat()
        ensure(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
               and info.st_nlink == 1 and not info.st_mode & 0o077, "Unsafe campaign journal")
        return info.st_dev, info.st_ino

    @contextmanager
    def _session(self):
        self._directory(self.path)
        ensure(self._file() == self.identity, "Campaign journal replaced")
        db = sqlite3.connect(self.path.as_uri() + "?mode=rw", timeout=10, uri=True)
        try:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT generation,reserve,version FROM program WHERE id=1").fetchone()
            ensure(row == (self.generation, self.reserve, 1), "Campaign binding mismatch")
            yield db
            db.commit()
        finally:
            db.close()

    @staticmethod
    def _used(db):
        return db.execute(
            "SELECT count(*),coalesce(sum(amount),0) FROM actions WHERE state!='cancelled'"
        ).fetchone()

    def usage(self):
        with self._session() as db:
            return self._used(db)

    def reserve_action(self, tx: Transfer, terms: NetworkQuote, *, inputs, now):
        """Lock verified transfer inputs and sponsor coins in one transaction."""
        ensure(tx.generation == self.generation and positive(now))
        ensure(terms.sponsor_network_mojos > 0, "No network subsidy needed")
        ensure(isinstance(inputs, tuple) and 1 <= len(inputs) <= 64
               and all(hex_id(c) for c in inputs) and len(set(inputs)) == len(inputs))
        key = commitment(tx, terms)
        with self._session() as db:
            prior = db.execute("SELECT digest,state FROM actions WHERE source=?", (tx.source,)).fetchone()
            if prior:
                ensure(prior[0] == key, "Source already assigned")
                if prior[1] != "cancelled":
                    ids = db.execute("SELECT coin FROM locks WHERE source=?", (tx.source,))
                    ensure(set(inputs) == {row[0] for row in ids}, "Reserved inputs changed")
                return prior[1]
            ensure(now < tx.expires_at, "Quote expired")
            count, total = self._used(db)
            ensure(count < MAX_ACTIONS and total + terms.sponsor_network_mojos <= MAX_TOTAL_MOJOS,
                   "Campaign limit reached")
            db.execute("INSERT INTO actions VALUES(?,?,?,?,'held',NULL,NULL)",
                       (tx.source, key, terms.sponsor_network_mojos, tx.expires_at))
            try:
                db.executemany("INSERT INTO locks VALUES(?,?)", [(c, tx.source) for c in inputs])
            except sqlite3.IntegrityError as exc:
                raise ValueError("Input already reserved") from exc
            return "held"

    def expire_unused(self, *, now):
        """Return only unattempted expired slots. Keep their records for audit."""
        ensure(positive(now))
        with self._session() as db:
            db.execute("""DELETE FROM locks WHERE source IN
                (SELECT source FROM actions WHERE state='held' AND expires<=?)""", (now,))
            return db.execute(
                "UPDATE actions SET state='cancelled' WHERE state='held' AND expires<=?", (now,)
            ).rowcount

    def cancel(self, key):
        """Only an unused reservation can release its slot and inputs."""
        ensure(hex_id(key))
        with self._session() as db:
            changed = db.execute("UPDATE actions SET state='cancelled' WHERE digest=? AND state='held'", (key,))
            ensure(changed.rowcount == 1, "Already attempted or missing")
            db.execute("DELETE FROM locks WHERE source=(SELECT source FROM actions WHERE digest=?)", (key,))

    def start_once(self, key, plan, *, now):
        """Persist the verified exact unsigned plan before invoking any signer.

        The only caller allowed to take the next step is the one returning
        successfully. An interrupted attempt stays pending across restarts.
        """
        ensure(hex_id(key) and hex_id(plan) and positive(now))
        with self._session() as db:
            row = db.execute("""UPDATE actions SET state='pending',plan=?
                WHERE digest=? AND expires>? AND state='held'""", (plan, key, now))
            ensure(row.rowcount == 1, "Expired, missing or already attempted")

    def confirm(self, key, plan, receipt):
        """Record an independently verified final receipt, including after expiry."""
        ensure(all(hex_id(x) for x in (key, plan, receipt)))
        with self._session() as db:
            row = db.execute("""UPDATE actions SET state='confirmed',receipt=?
                WHERE digest=? AND plan=? AND state='pending'""", (receipt, key, plan))
            ensure(row.rowcount == 1, "Pending transfer does not match")
