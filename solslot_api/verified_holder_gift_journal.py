"""Private generation-bound gift requests, signatures and exact input reservations."""
import json
import os
from pathlib import Path
import re
import stat

from .vault_token_support import canonical, private_database


class GiftJournal:
    db = private_database

    def __init__(self, path, *, generation, network='mainnet'):
        if network != 'mainnet' or not isinstance(generation, str) or not re.fullmatch(r'0x[0-9a-f]{64}', generation) or not int(generation, 16):
            raise ValueError('The gift journal requires an exact nonzero Mainnet generation.')
        self.path, self.network, self.generation = Path(path), network, generation
        descriptor = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise ValueError('Gift history must be a private file owned by this service.')
        finally:
            os.close(descriptor)
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if tables and 'gift_scope' not in tables:
                raise ValueError('An existing unbound journal cannot become Mainnet gift history.')
            db.execute('CREATE TABLE IF NOT EXISTS gift_scope(id INTEGER PRIMARY KEY CHECK(id=1), network TEXT NOT NULL, generation TEXT NOT NULL)')
            prior = db.execute('SELECT network,generation FROM gift_scope WHERE id=1').fetchone()
            if prior is not None and tuple(prior) != (network, generation):
                raise ValueError('The gift journal belongs to another network or generation.')
            db.execute('INSERT OR IGNORE INTO gift_scope VALUES(1,?,?)', (network, generation))
            db.execute('''CREATE TABLE IF NOT EXISTS gifts(id TEXT PRIMARY KEY, quote TEXT NOT NULL,
                state TEXT NOT NULL, unsigned BLOB NOT NULL, sender_sig TEXT, recipient_sig TEXT,
                signed BLOB, outputs TEXT, height INTEGER)''')
            db.execute('''CREATE TABLE IF NOT EXISTS gift_requests(vault TEXT NOT NULL, owner TEXT NOT NULL,
                request_key TEXT NOT NULL, operation TEXT NOT NULL REFERENCES gifts(id),
                PRIMARY KEY(vault,owner,request_key))''')
            db.execute('''CREATE TABLE IF NOT EXISTS gift_inputs(coin TEXT PRIMARY KEY,
                operation TEXT NOT NULL REFERENCES gifts(id))''')

    def checked(self, row):
        if row is None:
            raise LookupError('The gift request is unavailable.')
        result = dict(row)
        quote = json.loads(result['quote'])
        if (quote.get('network') != self.network or quote.get('generationId') != self.generation
                or quote.get('operationHash') != result['id'] or quote.get('action') != 'VERIFIED_DEED_GIFT'
                or quote.get('priceMojos') != '0' or quote.get('networkFeeMojos') != '0'):
            raise ValueError('The retained gift belongs to another action or scope.')
        return result

    def read(self, identity):
        with self.db() as db:
            return self.checked(db.execute('SELECT * FROM gifts WHERE id=?', (identity,)).fetchone())

    def request(self, actor, key):
        with self.db() as db:
            row = db.execute('''SELECT g.* FROM gift_requests r JOIN gifts g ON g.id=r.operation
                WHERE r.vault=? AND r.owner=? AND r.request_key=?''', (*actor, key)).fetchone()
            return self.checked(row) if row else None

    def history(self, actor):
        with self.db() as db:
            rows = db.execute('''SELECT * FROM gifts WHERE
                (json_extract(quote,'$.senderVaultId')=? AND json_extract(quote,'$.senderOwner')=?) OR
                (json_extract(quote,'$.recipientVaultId')=? AND json_extract(quote,'$.recipientOwner')=?)
                ORDER BY rowid DESC LIMIT 100''', (*actor, *actor)).fetchall()
            return [self.checked(row) for row in rows]

    @staticmethod
    def reserve(db, operation, coins):
        for coin in coins:
            row = db.execute('SELECT operation FROM gift_inputs WHERE coin=?', (coin,)).fetchone()
            if row is not None and row[0] != operation:
                raise ValueError('Another saved gift reserves this exact vault or deed input.')
            db.execute('INSERT OR IGNORE INTO gift_inputs VALUES(?,?)', (coin, operation))

    def create(self, actor, key, quote, unsigned, now):
        if quote['network'] != self.network or quote['generationId'] != self.generation:
            raise ValueError('The gift generation changed.')
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute("""UPDATE gifts SET state='expired' WHERE state='awaiting_signatures' AND signed IS NULL
                AND CAST(json_extract(quote,'$.expiresAt') AS INTEGER)<=?""", (now,))
            db.execute("DELETE FROM gift_inputs WHERE operation IN (SELECT id FROM gifts WHERE state IN ('expired','declined'))")
            previous = db.execute('SELECT operation FROM gift_requests WHERE vault=? AND owner=? AND request_key=?', (*actor, key)).fetchone()
            if previous:
                row = self.checked(db.execute('SELECT * FROM gifts WHERE id=?', (previous[0],)).fetchone())
                old = json.loads(row['quote'])
                if any(old[name] != quote[name] for name in ('senderVaultId', 'senderOwner', 'recipientVaultId', 'deedId')):
                    raise ValueError('This request key already belongs to another gift intent.')
                return row['id']
            identity = quote['operationHash']
            row = db.execute('SELECT quote,unsigned,state FROM gifts WHERE id=?', (identity,)).fetchone()
            if row and (row[0] != canonical(quote) or row[1] != unsigned):
                raise ValueError('The retained gift bytes differ from this request.')
            if row and row[2] in ('declined', 'expired', 'conflict'):
                raise ValueError('This exact review is closed. Wait for a new transaction block before reviewing again.')
            db.execute("INSERT OR IGNORE INTO gifts(id,quote,state,unsigned) VALUES(?,?,'awaiting_signatures',?)", (identity, canonical(quote), unsigned))
            # The recipient's vault is reserved only after that recipient consents.
            self.reserve(db, identity, (quote['senderVaultCoinId'], quote['deedCoinId']))
            db.execute('INSERT INTO gift_requests VALUES(?,?,?,?)', (*actor, key, identity))
            return identity

    def observe(self, identity, state, height=None, *, expired_signed=None):
        if state not in ('submitted', 'confirmed', 'conflict', 'expired'):
            raise ValueError('Unsupported gift observation.')
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            row = self.checked(db.execute('SELECT * FROM gifts WHERE id=?', (identity,)).fetchone())
            if state == 'submitted' and row['state'] not in ('ready_to_submit', 'submitted'):
                return
            if state == 'expired':
                # Another worker may seal the second signature after an unsigned
                # status read. A wall-clock expiry must never release that bundle.
                if row['signed']:
                    if expired_signed != row['signed'] or row['state'] == 'confirmed':
                        return
                elif row['state'] not in ('awaiting_signatures', 'expired'):
                    return
            if state == 'confirmed' and (not row['signed'] or type(height) is not int or height <= 0):
                raise ValueError('Exact native confirmation is required.')
            db.execute('UPDATE gifts SET state=?,height=? WHERE id=?', (state, height, identity))
            if state == 'expired':
                db.execute('DELETE FROM gift_inputs WHERE operation=?', (identity,))

    def held(self, identity):
        with self.db() as db:
            return {row[0] for row in db.execute('SELECT coin FROM gift_inputs WHERE operation=?', (identity,))}
