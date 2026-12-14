"""Local host adapters. No client-supplied proofs, funds, keys or signing.
An independent host binds the current placement, original verified register
and custody evidence. Absence or an unrelated deployment cannot admit work.
"""
from contextlib import closing
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import sqlite3

from .sunnymeade_sols import COLLECTION, GENERATION

DENY = 'SOLS_COLLECTION_UNAVAILABLE'
COLL = '0x' + COLLECTION.hex()


def digest(body):
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(',', ':'),
                                     allow_nan=False).encode()).hexdigest()


SCOPE = digest([GENERATION[2:], COLL[2:]])


def checked(value):
    if type(value) is not str or len(value) != 66 or not value.startswith('0x'):
        raise ValueError(DENY)
    raw = bytes.fromhex(value[2:])
    if len(raw) != 32 or not any(raw) or raw.hex() != value[2:]:
        raise ValueError(DENY)
    return raw.hex()


def check_history(history):
    for step in history.transitions:
        if step.statute_kind == 'COLLECTION' and any(
                record.collection_id == COLLECTION and record.status == 3
                for record in step.statute_records):
            raise ValueError(DENY)


def source_id(commitment, coin):
    return digest(['primary-sols-v1', SCOPE, checked(commitment), checked(coin)])


def read_db(path):
    return sqlite3.connect(Path(path).resolve(strict=True).as_uri()+'?mode=ro', uri=True, timeout=0.2)


@dataclass(frozen=True)
class SourceAuthority:
    placement: object

    def reservation(self, result):
        if self.placement.scope != SCOPE or '0x'+result.generation.hex() != GENERATION:
            raise ValueError(DENY)
        spend, = result.primary_spends
        receipt, = result.receipts
        if receipt.record.collection_id != COLLECTION:
            raise ValueError(DENY)
        coin = spend.coin.name().hex()
        launcher = receipt.record.deed_launcher_id.hex()
        purchase = source_id('0x'+result.batch.commitment.hex(), '0x'+coin)
        return purchase, (launcher, coin)

    def reserve(self, result):
        purchase, pair = self.reservation(result)
        self.placement.reserve('CHIA', purchase, [pair])
        return purchase

    def verify(self, commitment, source):
        if self.placement.scope != SCOPE:
            raise ValueError(DENY)
        purchase = source_id(commitment, source)
        with closing(read_db(self.placement.path)) as db:
            db.execute('BEGIN')
            from .hosted_admission import validate_intake
            validate_intake(db,SCOPE)
            if db.execute('SELECT phase,proof FROM intake WHERE scope=?',(SCOPE,)).fetchone() != ('OPEN',None):
                raise ValueError(DENY)
            slots = db.execute('SELECT launcher,coin,scope,rail,receipt FROM slots WHERE purchase=?',
                               (purchase,)).fetchall()
            if len(slots)!=1 or slots[0][1:] != (checked(source), SCOPE, 'CHIA', None):
                raise ValueError(DENY)
            pair = (checked('0x'+slots[0][0]), checked(source))
            if db.execute('SELECT scope,shape,receipt FROM baskets WHERE purchase=?',(purchase,)).fetchone() != (
                    SCOPE, digest(['CHIA',purchase,[pair]]), None):
                raise ValueError(DENY)
            if hasattr(self.placement, 'verify_snapshot'):
                self.placement.verify_snapshot(db)
        return True


def reserve_source(state, prepared):
    try:
        service = state.sunnymeade_sources
        if type(service) is SourceAuthority:
            return service.reserve(prepared)
    except Exception as exc:
        raise ValueError(DENY) from exc
    raise ValueError(DENY)


def assigned(host, commitment, source):
    try:
        authority = host.sunnymeade_sources
        if type(authority) is SourceAuthority and authority.verify(commitment,source) is True:
            return
    except Exception as exc:
        raise ValueError(DENY) from exc
    raise ValueError(DENY)


def assigned_result(host, result):
    spend, = result.primary_spends
    assigned(host, '0x'+result.batch.commitment.hex(), '0x'+spend.coin.name().hex())


def intake_open(placement,inventory=None):
    if placement.scope != SCOPE:
        raise ValueError(DENY)
    with closing(read_db(placement.path)) as db:
        from .hosted_admission import validate_intake
        from .sunnymeade_roster import require_roster
        db.execute('BEGIN')
        if hasattr(placement, 'verify_snapshot'):
            placement.verify_snapshot(db)
        else:
            validate_intake(db,SCOPE)
        if inventory is not None:
            pairs=[(checked(row['deedLauncherId']),checked(row['inventoryId'])) for row in inventory]
            if not pairs or len(set(pairs))!=len(pairs):raise ValueError(DENY)
            require_roster(db,SCOPE,incoming=pairs)
        if db.execute('SELECT phase,proof FROM intake WHERE scope=?',(SCOPE,)).fetchone()!=('OPEN',None):
            raise ValueError(DENY)
