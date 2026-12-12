"""Private journal identity indirection. Never put a raw wallet in a database parameter."""
from __future__ import annotations

from hashlib import scrypt, sha256
import hmac
import json
import secrets
import threading


_DERIVATIONS = threading.BoundedSemaphore(2)


class Aliases:
    """Key-file mode preserves existing aliases. Journal mode is for new deployments.

    In journal mode, protect the database and its backups as private identity
    mappings. A database copy permits offline checking of candidate public IDs.
    The random per-actor records cannot authenticate sessions or sign actions.
    A single worker holds the ephemeral action key. Reloading renews that key.
    """
    def __init__(self, store, key, mode, generation):
        if mode == 'key-file':
            if not isinstance(key, bytes) or len(key) < 32:
                raise ValueError('Missing project alias key')
        elif mode == 'journal':
            if key is not None or not generation:
                raise ValueError('A new journal identity requires a pinned generation and no key file')
        else:
            raise ValueError('Unknown alias mode')
        self.store = store
        self.key = key
        self.action_key = secrets.token_bytes(32) if key is None else key
        with store.tx(True) as c:
            tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if mode == 'journal' and tables and 'private_aliases' not in tables:
                raise ValueError('Cannot enable journal aliases for a pre-existing or incomplete database')
            if 'alias_binding' not in tables:
                if tables and mode == 'journal':
                    raise ValueError('Cannot enable journal aliases for a pre-existing database')
                c.execute('''CREATE TABLE alias_binding(
                    id INTEGER PRIMARY KEY CHECK(id=1), mode TEXT NOT NULL,
                    generation TEXT, salt BLOB NOT NULL, key_check BLOB)''')
                salt = secrets.token_bytes(32)
                check = hmac.digest(key, b'solslot.community.binding\0'+salt, 'sha256') if key else None
                c.execute('INSERT INTO alias_binding VALUES(1,?,?,?,?)', (mode, generation, salt, check))
                if mode == 'journal':
                    c.execute('''CREATE TABLE private_aliases(
                        lookup BLOB PRIMARY KEY, opaque BLOB UNIQUE NOT NULL)''')
            row = c.execute('SELECT * FROM alias_binding WHERE id=1').fetchone()
            if (not row or row['mode'] != mode or
                    (generation and row['generation'] and generation != row['generation'])):
                raise ValueError('Community journal identity mode or deployment mismatch')
            self.salt = row['salt']
            if key and not hmac.compare_digest(
                    row['key_check'], hmac.digest(key, b'solslot.community.binding\0'+self.salt, 'sha256')):
                raise ValueError('The configured key does not match the community journal')

    def actor(self, role, subject):
        if self.key is not None or not subject:
            return subject
        # Salted, memory-hard, role-separated lookup. The lookup value never
        # appears in the public alias and is not used to sign requests.
        with _DERIVATIONS:
            lookup = scrypt(json.dumps([role, subject]).encode(), salt=self.salt,
                            n=16384, r=8, p=1, maxmem=32*1024*1024, dklen=32)
        with self.store.tx() as c:
            row = c.execute('SELECT opaque FROM private_aliases WHERE lookup=?', (lookup,)).fetchone()
        if row:
            return row[0].hex()
        with self.store.tx(True) as c:
            c.execute('INSERT OR IGNORE INTO private_aliases VALUES(?,?)', (lookup, secrets.token_bytes(32)))
            return c.execute('SELECT opaque FROM private_aliases WHERE lookup=?', (lookup,)).fetchone()[0].hex()

    def digest(self, *args):
        if args[0] == 'action':
            key = self.action_key
        elif self.key is not None:
            key = self.key
        else:
            # Distinct pseudonyms for each use and property, keyed by the
            # random actor record. No common alias is exposed to readers.
            key = bytes.fromhex(args[-1])
            args = args[:-1]
        return hmac.new(key, json.dumps(args).encode(), sha256).hexdigest()
