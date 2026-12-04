"""Order-bound Testnet treasury signing policy and private socket transport."""
from dataclasses import dataclass
import hmac
import json
import os
import socket
import socketserver
import sqlite3
import struct
import time

from chia.types.blockchain_format.program import Program
from chia_rs import Coin, SpendBundle
from solslot_api.protocol_submission import ProtocolBundleSubmitter


ROLES = {'reservation', 'receipt_parent', 'receipt_fee', 'delivery_fee', 'return_0', 'return_1'}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


@dataclass(frozen=True)
class FeeScope:
    network: str
    purchase: str
    release: str
    batch: str
    vault: str
    coins: dict
    original_ids: tuple
    held_ids: tuple
    amount_per_stage: int
    amount_total: int
    intake_from: int
    intake_end: int
    payment_end: int
    native_end: int
    recovery_end: int


@dataclass(frozen=True)
class NativeStage:
    # Instantiated by the signer-side verified journal/native resolver, never from the HTTP request.
    state: str
    purchase: str
    release: str
    batch: str
    vault: str
    protocol: dict | None = None
    receipt_puzzle: bytes | None = None
    receipt_hash: bytes | None = None
    paid_at: int | None = None
    buyer_window_live: bool = False
    receipt_program: bytes | None = None


class FeePolicy:
    """Rebuild an exact spend for an already verified native stage without accessing a key or a journal."""
    def __init__(self, scope, till, resolve, *, clock=time.time):
        self.scope, self.till, self.resolve = scope, till, resolve
        self.clock = clock
        if (scope.network != 'testnet11' or till.network != scope.network or set(scope.coins) != ROLES
                or len({c.name() for c in scope.coins.values()}) != len(ROLES)
                or len(set(scope.original_ids + scope.held_ids)) != 4
                or len(scope.original_ids) != 2 or len(scope.held_ids) != 2
                or any(c.puzzle_hash != till.address_puzzle_hash or c.amount <= scope.amount_per_stage + 2
                       for c in scope.coins.values()) or scope.amount_per_stage <= 0
                or scope.amount_total != scope.amount_per_stage * 5 + 2
                or not scope.intake_from < scope.intake_end < scope.payment_end < scope.native_end < scope.recovery_end):
            raise ValueError('Native signing scope is invalid')

    def prepare(self, request):
        sc = self.scope
        if set(request) != {'release','purchase','role','fee','conditionsHash'}:
            raise ValueError('Unexpected request')
        if (request['purchase'], request['release']) != (sc.purchase, sc.release):
            raise ValueError('Different order')
        role, fee = request['role'], request['fee']
        if role not in ROLES or type(fee) is not int or not 0 <= fee <= sc.amount_per_stage:
            raise ValueError('Invalid fee or stage')
        now = int(self.clock())
        if not sc.intake_from <= now < sc.recovery_end:
            raise ValueError('Order access inactive')
        stage = self.resolve(role)
        if not stage or (stage.purchase,stage.release,stage.batch,stage.vault) != (sc.purchase,sc.release,sc.batch,sc.vault):
            raise ValueError('Missing independently bound original order')
        coin = sc.coins[role]
        if role == 'reservation':
            if not stage.buyer_window_live or stage.state != 'PREPARED' or now >= sc.intake_end:
                raise ValueError('Buyer reservation unavailable')
        elif role.startswith('return_'):
            if stage.state not in ('RETURNING','UNPAID_RETURNING') or now < sc.native_end:
                raise ValueError('Native return is unavailable')
        elif (stage.state != 'PAID' or type(stage.paid_at) is not int
              or not sc.intake_from <= stage.paid_at < sc.payment_end or stage.paid_at > now or now >= sc.native_end):
            raise ValueError('Timely provider payment is unavailable')
        if role == 'receipt_parent':
            if fee != 0 or not stage.receipt_puzzle or len(stage.receipt_puzzle) != 32 or not stage.receipt_hash or len(stage.receipt_hash) != 32:
                raise ValueError('Two-mojo receipt missing')
            conditions = Program.to([[51,stage.receipt_puzzle,2,[stage.receipt_hash]],
                                     [51,coin.puzzle_hash,int(coin.amount)-2]])
            commitment = 'receipt:' + conditions.get_tree_hash().hex()
        else:
            if not stage.protocol or fee == 0:
                raise ValueError('Native protocol or network fee missing')
            protocol = SpendBundle.from_json_dict(stage.protocol)
            ids = {'0x'+c.name().hex() for c in protocol.removals()}
            additions = {'0x'+c.name().hex() for c in protocol.additions()}
            treasury = {'0x'+c.name().hex() for c in sc.coins.values()}
            if not ids or (role != 'receipt_fee' and ids & treasury):
                raise ValueError('Protocol inputs differ')
            if role == 'reservation' and (not set(sc.original_ids) <= ids or not set(sc.held_ids) <= additions):
                raise ValueError('Reservation does not hold both original deeds')
            if role == 'delivery_fee' and not set(sc.held_ids) <= ids:
                raise ValueError('Delivery lacks the two reserved deed inputs')
            if role.startswith('return_') and ids != {sc.held_ids[int(role[-1])]}:
                raise ValueError('Return does not match the approved native hold')
            if role == 'receipt_fee' and protocol.removals() != [sc.coins['receipt_parent']]:
                raise ValueError('Receipt funding parent differs')
            commitments = ProtocolBundleSubmitter._backing_conditions(protocol, require_announcements=False)
            conditions = Program.to([[51,coin.puzzle_hash,int(coin.amount)-fee],[52,fee],*commitments])
            commitment = 'protocol:' + protocol.name().hex()
        digest = conditions.get_tree_hash().hex()
        if not hmac.compare_digest(digest, request['conditionsHash']):
            raise ValueError('Native conditions differ')
        return coin, conditions, commitment


class FeeAuthority(FeePolicy):
    def __init__(self, scope, till, resolve, binding_db, *, clock=time.time):
        super().__init__(scope, till, resolve, clock=clock)
        self.db_path = binding_db
        with sqlite3.connect(binding_db) as db:
            db.execute('CREATE TABLE IF NOT EXISTS signed_shape (coin TEXT PRIMARY KEY, scope TEXT NOT NULL, role TEXT NOT NULL, commitment TEXT NOT NULL)')

    def sign(self, request):
        sc, role = self.scope, request.get('role')
        coin, conditions, commitment = self.prepare(request)
        with sqlite3.connect(self.db_path, isolation_level=None) as db:
            db.execute('BEGIN IMMEDIATE')
            prior = db.execute('SELECT scope,role,commitment FROM signed_shape WHERE coin=?', (coin.name().hex(),)).fetchone()
            bound = sc.release,role,commitment
            if prior and prior != bound:
                raise ValueError('Coin already bound to another operation')
            if not prior:
                db.execute('INSERT INTO signed_shape VALUES(?,?,?,?)',(coin.name().hex(),*bound))
            db.commit()
        return self.till._delegated_signature(coin, conditions).hex()


class SignerSocket(socketserver.UnixStreamServer):
    """A financially scoped, single-operation local endpoint with peer UID and request authentication."""
    def __init__(self, address, authority, client_key, allowed_uid, client_group=None):
        self.authority, self.client_key, self.allowed_uid = authority, client_key, allowed_uid
        super().__init__(address, SignHandler)
        if client_group is None:
            os.chmod(address, 0o600)
        else:
            os.chown(address, -1, client_group)
            os.chmod(address, 0o660)


class SignHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        try:
            _pid, uid, _gid = struct.unpack('3i',self.request.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            if uid != self.server.allowed_uid:
                raise ValueError('Different service identity')
            raw = self.rfile.readline(2049)
            if len(raw) > 2048:
                raise ValueError('Request too large')
            envelope = json.loads(raw)
            if set(envelope) != {'nonce','at','body','mac'} or type(envelope['at']) is not int or abs(time.time()-envelope['at']) > 30:
                raise ValueError('Request expired')
            mac = envelope.pop('mac')
            wanted = hmac.digest(self.server.client_key,canonical(envelope),'sha256').hex()
            if not hmac.compare_digest(wanted,mac):
                raise ValueError('Different client')
            result = {'signature':self.server.authority.sign(envelope['body'])}
        except (ValueError,TypeError,KeyError,OSError,RuntimeError):
            result = {'error':'Denied'}
        self.wfile.write(canonical(result)+b'\n')


def request_signature(address, key, body, *, wait=5):
    envelope = {'nonce':os.urandom(16).hex(),'at':int(time.time()),'body':body}
    envelope['mac']=hmac.digest(key,canonical(envelope),'sha256').hex()
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(wait)
        client.connect(address)
        client.sendall(canonical(envelope)+b'\n')
        return json.loads(client.makefile('rb').readline(2049))


@dataclass(frozen=True)
class SplitObservation:
    coin: Coin
    network: str
    confirmed_height: int
    spent: bool
    pending: bool
    observed_at: int
    base_complete: bool
    base_signer_retired: bool
    other_grants_excluded: bool
    fee_quote: int


class FixedTreasurySplit:
    """One company input, six exact outputs and all remaining change to the same approved puzzle."""
    def __init__(self, *, release, source, child_amounts, key, observe, journal, earliest, latest, fee_cap, clock=time.time):
        self.release, self.coin, self.child_amounts = release, source, tuple(child_amounts)
        self.key, self.observe, self.journal, self.clock = key, observe, journal, clock
        self.earliest, self.latest, self.fee_cap = earliest, latest, fee_cap
        if (key.network != 'testnet11' or source.puzzle_hash != key.address_puzzle_hash or earliest >= latest
                or type(fee_cap) is not int or not 0 < fee_cap <= 200000000
                or len(self.child_amounts) != 6 or len(set(self.child_amounts)) != 6
                or any(type(n) is not int or n <= 0 for n in self.child_amounts)
                or sum(self.child_amounts)+fee_cap >= source.amount):
            raise ValueError('Invalid treasury split')
        with sqlite3.connect(journal) as db:
            db.execute('CREATE TABLE IF NOT EXISTS split_coin (coin TEXT PRIMARY KEY, conditions TEXT NOT NULL)')

    def _qualified_source(self, observation, now):
        return (type(observation) is SplitObservation and observation.base_complete is True
                and observation.base_signer_retired is True and observation.other_grants_excluded is True)

    def prepare(self, request):
        """Validate one proposed split without reading signing material or changing the signer journal."""
        now=int(self.clock())
        if (set(request) != {'release','coin','fee','conditionsHash'} or request['release'] != self.release
                or request['coin'] != '0x'+self.coin.name().hex() or not self.earliest <= now < self.latest):
            raise ValueError('Different treasury split')
        obs=self.observe(self.coin)
        fee=request['fee']
        if (not obs or obs.network != self.key.network or obs.coin != self.coin or obs.confirmed_height <= 0
                or obs.spent is not False or obs.pending is not False or not 0 <= now-obs.observed_at <= 60
                or not self._qualified_source(obs,now)
                or type(fee) is not int or not 0 < fee == obs.fee_quote <= self.fee_cap):
            raise ValueError('Independent source and current split price are required')
        change=int(self.coin.amount)-sum(self.child_amounts)-fee
        if change in self.child_amounts or change <= 0:
            raise ValueError('Change overlaps a reviewed output')
        conditions=Program.to([[51,self.coin.puzzle_hash,amount] for amount in (*self.child_amounts,change)]+[[52,fee]])
        digest=conditions.get_tree_hash().hex()
        if request['conditionsHash'] != digest:
            raise ValueError('Changed split outputs')
        return conditions

    def sign(self, request):
        conditions=self.prepare(request)
        digest=conditions.get_tree_hash().hex()
        with sqlite3.connect(self.journal,isolation_level=None) as db:
            db.execute('BEGIN IMMEDIATE')
            previous=db.execute('SELECT conditions FROM split_coin WHERE coin=?',(request['coin'],)).fetchone()
            if previous and previous[0] != digest:
                raise ValueError('This input already has a different retained split')
            db.execute('INSERT OR IGNORE INTO split_coin VALUES(?,?)',(request['coin'],digest))
            db.commit()
        return self.key._delegated_signature(self.coin,conditions).hex()
