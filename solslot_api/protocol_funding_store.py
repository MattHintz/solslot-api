"""Write-once fee reservations for ordinary protocol submissions.

This runtime journal is separate from signed launch evidence. A timeout, process
restart or changed quote never authorizes a second funded transaction. Retained
input reservations are conservative: even rejected attempts need reconciliation
before their coins can be reused. No private transaction bytes enter log output.
"""
from __future__ import annotations

from .generation_storage import connect_generation_sqlite

import json
import os
from pathlib import Path
import sqlite3
import threading
import time

from chia_rs import SpendBundle


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def valid_expired_input_evidence(bundle, proof):
    if proof.get('allInputsKnownAndNoPendingSpends') is not True: return False
    rows = proof.get('externalInputEvidence')
    height = proof.get('peakHeight')
    if not isinstance(rows, list) or type(height) is not int or height <= 0: return False
    ephemeral = {coin.name() for coin in bundle.additions()}
    expected = sorted('0x' + coin.name().hex() for coin in bundle.removals() if coin.name() not in ephemeral)
    if [r.get('coinId') for r in rows if isinstance(r, dict)] != expected: return False
    return all(type(r.get('confirmedHeight')) is int and 0 < r['confirmedHeight'] <= height
        and type(r.get('spentHeight')) is int and (r['spentHeight'] == 0 or r['confirmedHeight'] <= r['spentHeight'] <= height)
        for r in rows)


class ProtocolFundingStore:
    def __init__(self, path: str, *, generation_id=None, network=None, mainnet_sols_generation=None):
        if mainnet_sols_generation is not None:
            if generation_id is not None or network is not None:
                raise ValueError('SOLS funding requires its own generation binding')
            generation_id, network = mainnet_sols_generation, 'mainnet'
        if network is None:
            network = 'testnet11'
        if network not in ('testnet11', 'mainnet'):
            raise ValueError('unsupported funding network')
        self.mainnet_sols_generation = mainnet_sols_generation
        self.generation_id = generation_id
        self.network = network
        if network == 'mainnet' and generation_id is None:
            raise ValueError('a Mainnet funding store requires its generation')
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            # Refuse a symlink and create with private permissions before SQLite
            # opens it, so a new journal never has a world-readable interval.
            fd = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            os.fchmod(fd, 0o600)
            os.close(fd)
        self.lock = threading.RLock()
        self.db = connect_generation_sqlite(self.path, isolation_level=None, check_same_thread=False,
            generation_id=generation_id, generation_network=network,
            allow_mainnet=network == 'mainnet' and mainnet_sols_generation is None,
            sols_batch_role='funding' if mainnet_sols_generation is not None else None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript('''
            CREATE TABLE IF NOT EXISTS funded_protocol_bundles (
                network TEXT NOT NULL, original_id TEXT NOT NULL,
                context TEXT NOT NULL, document TEXT NOT NULL, created_at INTEGER NOT NULL,
                PRIMARY KEY(network, original_id));
            CREATE TABLE IF NOT EXISTS funded_protocol_inputs (
                network TEXT NOT NULL, coin_id TEXT NOT NULL, original_id TEXT NOT NULL,
                PRIMARY KEY(network, coin_id));
            CREATE TABLE IF NOT EXISTS funded_protocol_input_history (
                network TEXT NOT NULL, coin_id TEXT NOT NULL, original_id TEXT NOT NULL,
                PRIMARY KEY(network, coin_id, original_id));
            INSERT OR IGNORE INTO funded_protocol_input_history SELECT * FROM funded_protocol_inputs;
            CREATE TABLE IF NOT EXISTS funded_protocol_releases (
                network TEXT NOT NULL, original_id TEXT NOT NULL, proof TEXT NOT NULL,
                released_at INTEGER NOT NULL, PRIMARY KEY(network, original_id));
            CREATE TABLE IF NOT EXISTS funded_protocol_events (
                id INTEGER PRIMARY KEY, network TEXT NOT NULL, original_id TEXT NOT NULL,
                event TEXT NOT NULL, error_code TEXT, recorded_at INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS funded_protocol_completions (
                network TEXT NOT NULL, original_id TEXT NOT NULL,
                payload TEXT NOT NULL, created_at INTEGER NOT NULL,
                completed_at INTEGER,
                PRIMARY KEY(network, original_id));
        ''')

        from .vault_card_funding_store import SCHEMA, CardFundingJournal
        self.db.executescript(SCHEMA)
        self.cards = CardFundingJournal(self)

    def lookup(self, network, original_id, context):
        with self.lock:
            row = self.db.execute(
                "SELECT context,document FROM funded_protocol_bundles WHERE network=? AND original_id=?",
                (network, original_id),
            ).fetchone()
        if row is None:
            return None
        if row["context"] != canonical(context):
            raise ValueError("Saved protocol funding belongs to a different funding context")
        document = json.loads(row["document"])
        bundle = SpendBundle.from_json_dict(document["spendBundle"])
        if document["spendBundleId"] != "0x" + bundle.name().hex():
            raise ValueError("Saved protocol funding bundle does not match its identifier")
        return document

    def reserve(self, network, original_id, context, document):
        bundle = SpendBundle.from_json_dict(document["spendBundle"])
        if document["spendBundleId"] != "0x" + bundle.name().hex():
            raise ValueError("Protocol funding bundle does not match its identifier")
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                prior = self.lookup(network, original_id, context)
                if prior is not None:
                    if canonical(prior) != canonical(document):
                        raise ValueError("Original protocol bundle already has exact funding")
                    self.db.execute("COMMIT")
                    return
                self.db.execute("INSERT INTO funded_protocol_bundles VALUES(?,?,?,?,?)",
                    (network, original_id, canonical(context), canonical(document), int(time.time())))
                # Reserve every input, not only the fee. A second request with
                # changed protocol bytes cannot sponsor the same spend again.
                for coin in bundle.removals():
                    coin_id = "0x" + coin.name().hex()
                    if self.db.execute("SELECT 1 FROM vault_card_inputs WHERE id=? AND locked=1", (coin_id,)).fetchone():
                        raise ValueError("Protocol input reserved by an active card order")
                    active = self.db.execute("""SELECT h.original_id FROM funded_protocol_input_history h
                        LEFT JOIN funded_protocol_releases r ON h.network=r.network AND h.original_id=r.original_id
                        WHERE h.network=? AND h.coin_id=? AND r.original_id IS NULL""", (network, coin_id)).fetchone()
                    if active is not None:
                        raise ValueError("Protocol input belongs to an unreconciled saved transaction")
                    # Keep the original table intact for rollback and evidence.
                    self.db.execute("INSERT OR IGNORE INTO funded_protocol_inputs VALUES(?,?,?)", (network, coin_id, original_id))
                    self.db.execute("INSERT INTO funded_protocol_input_history VALUES(?,?,?)", (network, coin_id, original_id))
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def lookup_by_input(self, network, coin_id, context):
        """Find an exact saved submission before attempting to sign its input again."""
        with self.lock:
            row = self.db.execute(
                """SELECT h.original_id FROM funded_protocol_input_history h
                LEFT JOIN funded_protocol_releases r ON h.network=r.network AND h.original_id=r.original_id
                WHERE h.network=? AND h.coin_id=? AND r.original_id IS NULL""",
                (network, coin_id),
            ).fetchone()
            if row is None:
                return None
            document = self.lookup(network, row[0], context)
            if document is None or "protocolSpendBundle" not in document:
                raise ValueError("Saved protocol funding requires original-bundle reconciliation")
            original = SpendBundle.from_json_dict(document["protocolSpendBundle"])
            if "0x" + original.name().hex() != row[0]:
                raise ValueError("Saved original protocol bundle does not match its identifier")
            if coin_id not in {"0x" + coin.name().hex() for coin in original.removals()}:
                raise ValueError("Reserved input is not part of the original protocol bundle")
            return document

    def reserved_coin_ids(self):
        with self.lock:
            return {row[0] for row in self.db.execute("""SELECT h.coin_id FROM funded_protocol_input_history h
                LEFT JOIN funded_protocol_releases r ON h.network=r.network AND h.original_id=r.original_id
                WHERE r.original_id IS NULL UNION SELECT id FROM vault_card_inputs WHERE locked=1""")}

    def is_released(self, network, original_id):
        with self.lock:
            return self.db.execute("SELECT 1 FROM funded_protocol_releases WHERE network=? AND original_id=?", (network, original_id)).fetchone() is not None

    def expiry_proof(self, network, original_id):
        with self.lock:
            row = self.db.execute('SELECT proof FROM funded_protocol_releases WHERE network=? AND original_id=?',
                (network, original_id)).fetchone()
        return json.loads(row[0]) if row else None

    def release_expired(self, network, original_id, proof):
        """Append verified chain-expiry evidence; preserve all original records."""
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute("SELECT document FROM funded_protocol_bundles WHERE network=? AND original_id=?", (network, original_id)).fetchone()
                if row is None:
                    raise ValueError("Saved transaction is unavailable")
                document = json.loads(row[0])
                bundle = SpendBundle.from_json_dict(document['spendBundle'])
                inputs = sorted('0x' + coin.name().hex() for coin in bundle.removals())
                if (proof.get('bundleId') != document['spendBundleId'] or proof.get('inputIds') != inputs
                        or type(proof.get('absoluteExpiry')) is not int or proof['absoluteExpiry'] <= 0
                        or type(proof.get('peakTimestamp')) is not int or proof['peakTimestamp'] < proof['absoluteExpiry']
                        or (proof.get('allInputsUnspentAndClear') is not True and not valid_expired_input_evidence(bundle, proof))):
                    raise ValueError("Expiry proof does not match the exact saved transaction")
                self.db.execute("INSERT OR IGNORE INTO funded_protocol_releases VALUES(?,?,?,?)", (network, original_id, canonical(proof), int(time.time())))
                self.db.execute("INSERT INTO funded_protocol_events(network,original_id,event,recorded_at) VALUES(?,?,?,?)", (network, original_id, 'expired_inputs_released', int(time.time())))
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def event(self, network, original_id, event, code=None):
        with self.lock:
            self.db.execute("INSERT INTO funded_protocol_events(network,original_id,event,error_code,recorded_at) VALUES(?,?,?,?,?)",
                (network, original_id, event, code, int(time.time())))

    def save_completion(self, network, original_id, payload):
        """Persist validated application recording instructions before RPC.

        Payloads are private runtime records, not release evidence. Only the
        trusted MINT endpoint can create them after semantic authorization.
        """
        encoded = canonical(payload)
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                reservation = self.db.execute(
                    "SELECT document FROM funded_protocol_bundles WHERE network=? AND original_id=?",
                    (network, original_id)).fetchone()
                if reservation is None:
                    raise ValueError("Completion requires a durable funded bundle")
                document = json.loads(reservation[0])
                if payload.get("bundleId") != document["spendBundleId"]:
                    raise ValueError("Completion belongs to a different funded bundle")
                prior = self.db.execute(
                    "SELECT payload FROM funded_protocol_completions WHERE network=? AND original_id=?",
                    (network, original_id)).fetchone()
                if prior is not None and prior[0] != encoded:
                    raise ValueError("Completion instructions are immutable")
                self.db.execute("INSERT OR IGNORE INTO funded_protocol_completions VALUES(?,?,?,?,NULL)",
                    (network, original_id, encoded, int(time.time())))
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def pending_completions(self, network, *, limit=50, after=""):
        with self.lock:
            rows = self.db.execute('''SELECT c.original_id,c.payload,b.document
                FROM funded_protocol_completions c JOIN funded_protocol_bundles b
                ON c.network=b.network AND c.original_id=b.original_id
                WHERE c.network=? AND c.completed_at IS NULL AND c.original_id>?
                ORDER BY c.original_id LIMIT ?''', (network, after, limit)).fetchall()
        return [dict(row) for row in rows]

    def complete(self, network, original_id):
        with self.lock:
            self.db.execute("UPDATE funded_protocol_completions SET completed_at=COALESCE(completed_at,?) WHERE network=? AND original_id=?",
                (int(time.time()), network, original_id))

    def close(self):
        with self.lock:
            self.db.close()
