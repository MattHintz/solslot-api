"""Local test-mode registration after exact CHIA assignment and dual observation. No endpoint, charge, signing, submission or new deed allocation."""
import asyncio
from contextlib import closing, contextmanager
from contextvars import ContextVar
from types import SimpleNamespace
import time
from pathlib import Path
import sqlite3
from dataclasses import dataclass
from urllib.parse import urlsplit
from chia_rs import SpendBundle
from chia.wallet.trading.offer import OFFER_MOD_HASH
from solslot_api.chia_provider import ChiaProvider, ChiaProviderConfig, ChiaProviderError
from solslot_api.coinset_client import CoinsetClient
from solslot_api.chia_snapshot import active_snapshot
from solslot_api.sols_delivery_receipt import puzzle
from solslot_api.sols_stripe.orders import _insert_registration
from solslot_api.sunnymeade_host import ExistingPlacement, identity as host_identity
from solslot_api.sunnymeade_lifecycle import admitted
from solslot_api.sunnymeade_reserve_admission import ReserveAdmission
from solslot_api.generation_coin_evidence import primary_network_matches, read_confirmed_coin
from solslot_api.generation_operations import GenerationOperationJournal, bundle_id, prove_mainnet_batch_outputs
from solslot_api.generation_sols_batches import GenerationSolsOrderBook
from solslot_api.hosted_admission import validate_intake
from solslot_api.sols_stripe import StripeOrders
from solslot_api.sols_stripe.contracts import digest, register_rows, ident, hx, SOLS
from solslot_api.sunnymeade_close import GENERATION, SCOPE, SourceAuthority, checked, source_id
from solslot_api.sunnymeade_roster import require_roster


TEST_LINK_SCHEMA = """CREATE TABLE sunny_stripe_links(
    purchase TEXT PRIMARY KEY NOT NULL, tx TEXT UNIQUE NOT NULL, batch TEXT UNIQUE NOT NULL,
    source TEXT UNIQUE NOT NULL, backing TEXT UNIQUE NOT NULL, stamp TEXT NOT NULL)"""


def need(ok):
    if not ok:
        raise ValueError('SOLS_SPONSOR_CONFIRMATION_REQUIRED')


# Bind registration to a capability opened through the signed public lifecycle.
# The target is revoked on exit, including for tasks which inherited a context.
_registration = ContextVar('sunnymeade_private_registration', default=None)


def _reader(node):
    need(type(node) is ChiaProvider and type(node.primary) is CoinsetClient
         and type(node.config) is ChiaProviderConfig and node.config.network == 'mainnet'
         and node.config.primary_required is True and node.config.primary_url
         and node.primary.base_url == node.config.primary_url.rstrip('/'))
    url = urlsplit(node.primary.base_url)
    need(url.scheme == 'https' and url.hostname and url.username is None and not url.query
         and not url.fragment and not url.path)
    return node.primary, node.primary.base_url, url.hostname.lower().rstrip('.')


@dataclass(frozen=True)
class _Inputs:
    settings: object
    journal: GenerationOperationJournal
    book: GenerationSolsOrderBook
    primary: ChiaProvider
    witness: ChiaProvider

    def pin(self):
        need(getattr(self.settings, 'runtime_environment', None) == 'test'
             and getattr(self.settings, 'stripe_mode', None) == 'test' and active_snapshot() is None)
        journal, book = self.journal, self.book
        need(type(journal) is GenerationOperationJournal and type(book) is GenerationSolsOrderBook
             and journal.sols_batch is True and journal.network == book.network == 'mainnet'
             and journal.generation_id == book.generation_id == GENERATION and book.sols_asset == SOLS)
        left, right = _reader(self.primary), _reader(self.witness)
        need(left[0] is not right[0] and left[2] != right[2])
        return host_identity(Path(journal.path)), host_identity(Path(book.path)), left, right


@contextmanager
def registration_host(settings, config, *, journal, book, primary, witness):
    """Trusted local coordinator configuration only. Never take these from an order."""
    need(config is not None and _registration.get() is None)
    inputs = _Inputs(settings, journal, book, primary, witness)
    pins = inputs.pin()
    state = SimpleNamespace()
    with admitted(state, settings, config, role='coordinator'):
        source = state.sunnymeade_sources
        admission = state.sunnymeade_reserve_admission
        need(type(source) is SourceAuthority and type(source.placement) is ExistingPlacement
             and type(admission) is ReserveAdmission)
        placement = source.placement
        token = _registration.set((state, source, placement, placement._gate, admission, config.binding,
                                   host_identity(placement.path), inputs, pins))
        try:
            yield source
        finally:
            _registration.reset(token)


def checked_host(authority, db=None):
    scope = _registration.get()
    need(scope is not None)
    state, source, placement, gate, admission, binding, writer_identity, inputs, pins = scope
    need(inputs.pin() == pins)
    need(authority is source and type(authority) is SourceAuthority
         and authority.placement is placement and type(placement) is ExistingPlacement
         and placement.scope == SCOPE and placement._gate is gate
         and getattr(state, 'sunnymeade_sources', None) is source
         and getattr(state, 'sunnymeade_reserve_admission', None) is admission)
    try:
        if db is not None:
            need(db.in_transaction)
            # Same locked writer as the ownership marker. Recheck every prior
            # reference and the signed storage, roster and reserve identities.
            ExistingPlacement.verify_snapshot(placement, db)
        path = placement.path
        need(host_identity(path) == writer_identity)
        admission(binding, int(time.time()))
        return path
    except (OSError, sqlite3.Error, ValueError, TypeError, AttributeError) as exc:
        raise ValueError('SOLS_SPONSOR_CONFIRMATION_REQUIRED') from exc


async def register_confirmed(orders, entries, *, economy, authority):
    """The caller cannot supply chain observations or a purported receipt."""
    entries = tuple(entries)
    need(type(orders) is StripeOrders and 1 <= len(entries) <= 32)
    writer = checked_host(authority)
    inputs = _registration.get()[-2]
    journal, book = inputs.journal, inputs.book
    path = Path(orders.path)
    target = host_identity(path)
    need(not any(path.samefile(p) for p in (writer, journal.path, book.path)))
    receipts = [book.status(e.terms.budget.order) for e in entries]
    identity = receipts[0]['operationId']
    checked(identity)
    operation = journal.status(identity)
    need(operation['errorCode'] is None)
    rows = register_rows(orders.profile,entries,economy,operation,receipts)
    first = entries[0].terms
    purchase = source_id(first.batch,first.primary)
    funded = journal.saved_funding(identity)
    need(funded and funded['spendBundleId']==operation['transactionId'])
    tx = checked(operation['transactionId'])
    document = funded['spendBundle']
    bundle = SpendBundle.from_json_dict(document)
    original = journal.protocol_bundle(identity)
    spends = {s.coin.name():bytes(s) for s in bundle.coin_spends}
    source = ident(first.primary)
    need(bundle_id(bundle)==operation['transactionId'] and len(spends)==len(bundle.coin_spends)
         and any(s.coin.name()==source for s in original.coin_spends)
         and all(spends.get(s.coin.name())==bytes(s) for s in original.coin_spends))
    # Fee funding cannot supply the backing or an apparent SOLS output.
    original_outputs = [c for c in original.additions() if c.name() not in spends]
    offer_hash = puzzle(SOLS, OFFER_MOD_HASH)
    parents = {c.name() for c in original.removals() if c.puzzle_hash == offer_hash}
    held = {ident(e.terms.held) for e in entries}
    need(ident(first.backing) in {c.name() for c in original_outputs} and len(held) == len(entries)
         and all(ident(e.terms.hold_parent) in parents for e in entries)
         and held == {c.name() for c in original_outputs if c.parent_coin_info in parents})
    height = operation['confirmedHeight']

    async def observe(node):
        async def peak():
            info = await node.get_network_info_primary()
            state = await node.get_blockchain_state_primary()
            chain = state['blockchain_state']
            tip = chain['peak']
            need(info.get('success') is True and primary_network_matches(info, 'mainnet')
                 and state.get('success') is True and chain['sync']['synced'] is True
                 and chain['sync']['sync_mode'] is False and type(tip['height']) is int
                 and tip['height'] >= height)
            return tip['height'], checked(tip['header_hash'])

        before = await peak()
        async def coin(name):
            return read_confirmed_coin(await node.get_coin_record_by_name_primary(hx(name)), name)
        original_coin = await coin(source)
        need(original_coin.spent_height == height and original_coin.confirmed_height < height)
        await prove_mainnet_batch_outputs(node, document, height, review=operation['review'])
        # A missing or unsuccessful RPC is not an empty mempool. Limit the
        # fan-out per reader even for a full 32-order batch.
        limit = asyncio.Semaphore(6)

        async def unspent(name):
            async with limit:
                record = await coin(name)
                pending = await node.primary._post('/get_mempool_items_by_coin_name', {'coin_name': hx(name)})
                need(record.confirmed_height == height and record.spent_height == 0
                     and isinstance(pending, dict) and pending.get('success') is True
                     and pending.get('mempool_items') == [])

        await asyncio.gather(*(unspent(name) for name in held))
        need(await peak() == before)
        return before

    try:
        async with asyncio.timeout(20):
            a, b = await asyncio.gather(observe(inputs.primary), observe(inputs.witness))
        need(a == b)
    except (ChiaProviderError, TimeoutError, KeyError, TypeError) as exc:
        raise ValueError('SOLS_SPONSOR_CONFIRMATION_REQUIRED') from exc
    need(checked_host(authority) == writer)
    lock = digest([rows, operation['review'], receipts, target])
    claim = (purchase,tx,first.batch,first.primary,first.backing,lock)
    def recheck(db):
        need(checked_host(authority, db) == writer)
        need(host_identity(Path(orders.path)) == target)
        need(journal.saved_funding(identity) == funded and journal.protocol_bundle(identity) == original)
        need(register_rows(orders.profile, entries, economy, operation, receipts) == rows)
        need(journal.status(identity)==operation and receipts==[book.status(e.terms.budget.order) for e in entries])
        validate_intake(db,SCOPE)
        need(db.execute('SELECT phase,proof FROM intake WHERE scope=?',(SCOPE,)).fetchone()==('OPEN',None))
        slot, = db.execute('SELECT launcher,coin,scope,rail,receipt FROM slots WHERE purchase=?',(purchase,))
        need(slot[1:]==(checked(first.primary),SCOPE,'CHIA',tx))
        pair = slot[:2]
        require_roster(db,SCOPE,incoming=[pair])
        need(db.execute('SELECT scope,shape,receipt FROM baskets WHERE purchase=?',(purchase,)).fetchone()
             ==(SCOPE,digest(['CHIA',purchase,[pair]]),tx))

        need(checked_host(authority, db) == writer)

    with closing(sqlite3.connect(writer.as_uri()+'?mode=rw',uri=True,timeout=1)) as db:
        with db:
            db.execute('BEGIN IMMEDIATE')
            recheck(db)
            # Commit a durable ownership marker first. A crash permits only exact repair.
            # This test-only table must be provisioned before enrollment. Do
            # not reset missing history or auto-migrate a shared writer.
            need(db.execute("SELECT sql FROM sqlite_master WHERE type='table' "
                            "AND name='sunny_stripe_links'").fetchone() == (TEST_LINK_SCHEMA,))
            db.execute('INSERT OR IGNORE INTO sunny_stripe_links VALUES(?,?,?,?,?,?)',claim)
            need(db.execute('SELECT * FROM sunny_stripe_links WHERE purchase=?',(purchase,)).fetchone()==claim)
            need(checked_host(authority, db) == writer)
        # Keep the durable marker on interruption, then re-acquire and hold the shared
        # lock across the separate order commit. Never admit replacements on retry.
        with db:
            db.execute('BEGIN IMMEDIATE')
            recheck(db)
            need(db.execute('SELECT * FROM sunny_stripe_links WHERE purchase=?',(purchase,)).fetchone()==claim)
            with orders._db() as connection:
                recheck(db)
                body = digest(dict(rows=rows, review=operation['review'], receipts=receipts))
                result = _insert_registration(connection, rows, body)
                recheck(db)
                return result
