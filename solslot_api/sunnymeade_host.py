"""Bind the SOLS coordinator and validator to the same existing custody records."""
import asyncio
from contextlib import closing
from dataclasses import dataclass
import json
import os
from pathlib import Path
import sqlite3
import stat
import time
from threading import Event

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from solslot_api.sunnymeade_close import SourceAuthority, GENERATION, COLL, SCOPE, checked, intake_open, digest
from solslot_api.sunnymeade_joint import canonical
from solslot_api.sunnymeade_reserve_admission import ReserveAdmission, ReserveClearance
from solslot_api.sunnymeade_roster import read_pin, require_roster
from solslot_api.hosted_admission import validate_intake


# Writer names in the placement journal. These are separate from the five
# joint launch decisions. A bridge payment never stands in for a Chia slot.
RAILS = ("CARD", "BANK", "BASE", "ETHEREUM", "CHIA", "LEGACY")


def need(ok):
    if not ok:
        raise ValueError('SOLS_HOST_UNAVAILABLE')


def identity(path):
    need(path.is_absolute() and path.resolve(strict=True) == path)
    meta = path.stat()
    need(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and not meta.st_mode & 0o022
         and not path.parent.stat().st_mode & 0o022)
    return [str(path), meta.st_dev, meta.st_ino]


def read_signed(path, verifier):
    expected = identity(path)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), 'rb') as stream:
        meta = os.fstat(stream.fileno())
        need(expected[1:] == [meta.st_dev, meta.st_ino] and 0 < meta.st_size <= 8192)
        raw = stream.read(8193)
    body = json.loads(raw)
    need(len(raw) <= 8192 and raw == canonical(body) and set(body) == {'record', 'signature'})
    verifier.verify(bytes.fromhex(body['signature']), canonical(body['record']))
    return body['record']


@dataclass(frozen=True)
class Host:
    sunnymeade_sources: SourceAuthority
    sunnymeade_reserve_admission: ReserveAdmission


class ExistingPlacement:
    """Reserve one existing original source. Never initialize or migrate a missing journal."""
    def __init__(self, path, gate):
        self._path, self._gate, self.scope = path, gate, SCOPE

    @property
    def path(self):
        self._gate()
        return self._path

    def verify_snapshot(self, db):
        """Use the caller's transaction for prior payments, paired records and references."""
        need(db.in_transaction)
        validate_intake(db, SCOPE)
        need(db.execute("SELECT phase,proof FROM intake WHERE scope=?", (SCOPE,)).fetchall()
             == [('OPEN', None)])
        slots = db.execute("SELECT launcher,coin,rail,purchase,receipt FROM slots WHERE scope=?", (SCOPE,)).fetchall()
        baskets = db.execute("SELECT purchase,shape,receipt FROM baskets WHERE scope=?", (SCOPE,)).fetchall()
        need(len(slots) <= 100 and len(baskets) <= 100)
        need(len(slots) == len({s[0] for s in slots}) == len({s[1] for s in slots}))
        need(len(baskets) == len({b[0] for b in baskets}))
        need({s[3] for s in slots} == {b[0] for b in baskets})
        references = []
        for purchase, shape, receipt in baskets:
            checked('0x' + purchase)
            checked('0x' + shape)
            references.append(purchase)
            if receipt is not None:
                checked('0x' + receipt)
                references.append(receipt)
            rows = [s for s in slots if s[3] == purchase]
            rail = rows[0][2]
            need(rail in RAILS and all(s[2] == rail and s[4] == receipt for s in rows))
            if rail == 'CHIA':
                need(len(rows) == 1 and shape == digest([rail, purchase, [rows[0][:2]]]))
        need(len(set(references)) == len(references))
        # The installment register uses the same reference regardless of rail.
        db.execute('SELECT alias,source FROM payment_aliases LIMIT 0')
        if references:
            keys = [digest(['payment', ref]) for ref in references]
            query = 'SELECT 1 FROM payment_aliases WHERE alias IN (' + ','.join('?' for _ in keys) + ')'
            need(not db.execute(query, keys).fetchone())
        self._gate()

    def claim(self, db, rail, purchase, pairs):
        need(db.in_transaction and rail == 'CHIA' and len(pairs) == 1)
        checked('0x' + purchase)
        launcher, coin = pairs[0]
        checked('0x' + launcher)
        checked('0x' + coin)
        self.verify_snapshot(db)
        require_roster(db, SCOPE, incoming=pairs)
        # Retain the same digest as the installment ledger. A lost alias
        # table is an unavailable writer, never an empty reservation list.
        need(not db.execute('SELECT 1 FROM payment_aliases WHERE alias=?',
                            (digest(['payment', purchase]),)).fetchone())
        need(not db.execute('SELECT 1 FROM baskets WHERE receipt=?', (purchase,)).fetchone())
        shape = digest([rail, purchase, pairs])
        basket = purchase, SCOPE, shape, None
        slot = launcher, coin, SCOPE, rail, purchase, None
        current = db.execute('SELECT purchase,scope,shape,receipt FROM baskets WHERE purchase=?',
                             (purchase,)).fetchall()
        existing = db.execute('SELECT launcher,coin,scope,rail,purchase,receipt FROM slots '
                              'WHERE launcher=? OR coin=? OR purchase=?', (launcher, coin, purchase)).fetchall()
        if current or existing:
            # A partial replay must never reconstruct an orphaned reservation.
            need(current == [basket] and existing == [slot])
        else:
            db.execute('INSERT INTO baskets(purchase,scope,shape,receipt) VALUES(?,?,?,?)', basket)
            db.execute('INSERT INTO slots(launcher,coin,scope,rail,purchase,receipt) VALUES(?,?,?,?,?,?)', slot)
        return shape

    def reserve(self, rail, purchase, pairs, *, guard=None):
        need(rail == 'CHIA' and self.scope == SCOPE)
        uri = self.path.as_uri() + '?mode=rw'
        # Only this writer waits. Status reads retain their short timeout.
        # There is no transaction replay after a lock timeout.
        with closing(sqlite3.connect(uri, uri=True, timeout=5)) as db, db:
            db.execute('BEGIN IMMEDIATE')
            if guard is not None:
                guard()
            self._gate()
            need(db.execute('SELECT phase,proof FROM intake WHERE scope=?',
                            (SCOPE,)).fetchall() == [('OPEN', None)])
            result = self.claim(db, rail, purchase, pairs)
            self.verify_snapshot(db)
            if guard is not None:
                guard()
            return result


async def reserve_for_review(state, prepared, *, deadline):
    """Keep Chia objects on the event loop. Pass only the immutable claim to SQLite."""
    try:
        authority = state.sunnymeade_sources
        need(type(authority) is SourceAuthority and type(authority.placement) is ExistingPlacement)
        purchase, pair = authority.reservation(prepared)
        cancelled = Event()

        def check_active():
            need(not cancelled.is_set() and type(deadline) is int and int(time.time()) < deadline)

        check_active()
        try:
            await asyncio.to_thread(authority.placement.reserve, 'CHIA', purchase, [pair], guard=check_active)
        finally:
            # If cancellation overlaps a completed commit, the exact same
            # purchase reuses the existing slot. No worker signs or sends.
            cancelled.set()
        need(state.sunnymeade_sources is authority and int(time.time()) < deadline)
        return purchase
    except Exception as exc:
        raise ValueError('SOLS_COLLECTION_UNAVAILABLE') from exc


def open_host(*, writers, journal, evidence, verifier_hex, binding, roster_sha256):
    """Use verified server configuration only. Returns dependencies without installing them."""
    try:
        for value in (binding, verifier_hex, roster_sha256):
            checked('0x' + value)
        verifier = Ed25519PublicKey.from_public_bytes(bytes.fromhex(verifier_hex))
        need(set(writers) == set(RAILS))
        writer = Path(writers['CHIA'])
        journal, evidence = Path(journal), Path(evidence)
        store, collector = identity(writer), identity(journal)
        need(writer != journal and evidence not in (writer, journal))
        fixed = dict(scope='solslot.mainnet.sunnymeade.host.v1', generation=GENERATION,
                     collection=COLL, writer=store, journal=collector, rails=sorted(RAILS),
                     rosterSha256=roster_sha256, binding=binding, allWritersCurrent=True,
                     balancesReconciled=True, pricingFinal=True, liabilitiesCovered=True)

        def observe():
            try:
                need(set(writers) == set(RAILS) and all(Path(writers[r]) == writer for r in RAILS))
                need(identity(writer) == store and identity(journal) == collector)
                need(read_pin()[0] == roster_sha256)
                data = read_signed(evidence, verifier)
                start, end = data['observedAt'], data['expiresAt']
                need(canonical(data) == canonical(dict(fixed, observedAt=start, expiresAt=end)))
                decision = ReserveClearance(binding, start, end, True, True, True, True)
                decision.deadline(binding, int(time.time()))
                return decision
            except Exception as exc:
                raise ValueError('SOLS_HOST_UNAVAILABLE') from exc

        admission = ReserveAdmission(journal, observe)
        placement = ExistingPlacement(writer, lambda: admission(binding, int(time.time())))
        intake_open(placement)
        return Host(SourceAuthority(placement), admission)
    except Exception as exc:
        raise ValueError('SOLS_HOST_UNAVAILABLE') from exc
