"""Fail-closed bindings for generation-local SQLite state.

The old files are never migrated into a new generation. A marker is admitted
only in an empty database, before schema setup or journal-mode changes.
"""
from contextvars import ContextVar
from pathlib import Path
import sqlite3

from .generation_context import generation_bytes


# Set from the verified mainnet card service at its HTTP/worker boundary.
_payment_role = ContextVar('mainnet_payment_journal_role', default=None)


class GenerationStorageError(ValueError):
    pass


class GenerationRetentionFull(RuntimeError):
    """Retained evidence requires an operator archive review; never delete it."""


def admit_retained_bytes(connection, retained: int, additional: int, limit: int) -> None:
    # Admission belongs inside the caller's immediate write transaction so
    # concurrent preparations cannot each claim the same remaining capacity.
    if not connection.in_transaction or any(type(v) is not int or v < 0 for v in (retained, additional, limit)):
        raise GenerationStorageError('retention admission requires a bounded atomic write')
    if retained + additional > limit:
        raise GenerationRetentionFull('retained generation evidence needs an explicit archive review')


def connect_generation_sqlite(database, *args, generation_id=None, generation_network='testnet11',
                              founder_enrollment=False, governance_consent=False,
                              allow_mainnet=False, governance_ballot=False, identity_role=None,
                              sols_batch_role=None, **kwargs) -> sqlite3.Connection:
    """Admit a generation-scoped writable database before any migration.

    Legacy paths and read-only evidence connections keep their existing
    behavior. All owned store constructors use this entry point, so copying
    an old database into a new namespace cannot silently admit its receipts.
    """
    scope = _payment_role.get()
    if scope is not None:
        roles, admission = scope
        # This check also covers new opens in a long-running worker.
        with admission.request_context():
            role = roles.get(str(database))
            if (role is None or founder_enrollment or governance_consent or governance_ballot
                    or allow_mainnet or identity_role is not None or sols_batch_role is not None
                    or (generation_id is not None and generation_id != admission.settings.deployment_generation_id)):
                raise GenerationStorageError('outside the confirmed mainnet payment journals')
        generation_network = 'mainnet'
        generation_id = admission.settings.deployment_generation_id
    else:
        role = None
    con=sqlite3.connect(database,*args,**kwargs)
    try:
        path=Path(str(database))
        if path.parent.parent.name=='generations':
            generation='0x'+path.parent.name
            generation_bytes(generation)
            if generation_id is not None and generation_bytes(generation_id)!=generation_bytes(generation):
                raise GenerationStorageError('state path belongs to another deployment generation')
            generation_id=generation
        bind_generation(con,generation_id,generation_network,founder_enrollment=founder_enrollment,
                        governance_consent=governance_consent, allow_mainnet=allow_mainnet,
                        governance_ballot=governance_ballot, identity_role=identity_role,
                        payment_role=role, sols_batch_role=sols_batch_role)
        return con
    except Exception:
        con.close()
        raise


def generation_path(path: str, generation_id: str | None) -> str:
    if generation_id is None or path == ':memory:':
        return path
    generation = generation_bytes(generation_id).hex()
    original = Path(path)
    if original.parent.name == generation and original.parent.parent.name == 'generations':
        return str(original)
    if original.parent.parent.name == 'generations':
        raise GenerationStorageError('state path belongs to another deployment generation')
    return str(original.parent / 'generations' / generation / original.name)


def bind_generation(connection: sqlite3.Connection, generation_id: str | None, network: str = 'testnet11',
                    *, founder_enrollment: bool = False, governance_consent: bool = False,
                    allow_mainnet: bool = False, governance_ballot: bool = False, identity_role: str | None = None,
                    payment_role: str | None = None, sols_batch_role: str | None = None) -> None:
    """Call before any store migration. Recheck admission under a write lock."""
    if not all(type(value) is bool for value in
               (founder_enrollment, governance_consent, governance_ballot, allow_mainnet)):
        raise GenerationStorageError('invalid Mainnet journal selector')
    customer_role = allow_mainnet and network == 'mainnet'
    if identity_role not in (None, 'validator', 'stamp-fee'):
        raise GenerationStorageError('Unrecognized Mainnet identity journal role')
    if payment_role not in (None, 'orders', 'kos-delivery', 'fee-allocation', 'buyer-session'):
        raise GenerationStorageError('invalid mainnet payment journal role')
    if sols_batch_role not in (None, 'orders', 'index', 'settlements', 'funding', 'validator'):
        raise GenerationStorageError('invalid mainnet SOLS batch journal role')
    mainnet_roles = (founder_enrollment, governance_consent, customer_role, governance_ballot,
                     identity_role is not None, payment_role is not None, sols_batch_role is not None)
    if sum(mainnet_roles) > 1:
        raise GenerationStorageError("Mainnet journals have separate roles")
    if any(mainnet_roles) and (network != "mainnet" or generation_id is None):
        raise GenerationStorageError("Mainnet journals require a distinct generation")
    if generation_id is not None:
        generation_id = '0x' + generation_bytes(generation_id).hex()
        if network != 'testnet11' and not any(mainnet_roles):
            raise GenerationStorageError('replacement generation is restricted to Testnet11')

    def check():
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if 'deployment_generation_binding' in tables:
            if ('mainnet_sols_batch_journal_role' in tables) != bool(sols_batch_role):
                raise GenerationStorageError('database belongs to a different service')
            if sols_batch_role and [tuple(row) for row in connection.execute(
                'SELECT role FROM mainnet_sols_batch_journal_role'
            )] != [(sols_batch_role,)]:
                raise GenerationStorageError('mainnet SOLS batch journals cannot change roles')
            if ('mainnet_card_journal_role' in tables) != bool(payment_role):
                raise GenerationStorageError('database was created for a different service')
            if payment_role and [tuple(r) for r in connection.execute('SELECT role FROM mainnet_card_journal_role')] != [(payment_role,)]:
                raise GenerationStorageError('mainnet payment journals cannot change roles')
            rows = connection.execute('SELECT generation_id,network FROM deployment_generation_binding').fetchall()
            if len(rows) != 1 or tuple(rows[0]) != (generation_id, network):
                raise GenerationStorageError('database belongs to another deployment generation')
            if 'mainnet_identity_journal_role' in tables:
                roles = connection.execute('SELECT role FROM mainnet_identity_journal_role').fetchall()
                if len(roles) != 1 or roles[0][0] != identity_role:
                    raise GenerationStorageError('database was created for a different service')
            elif identity_role is not None:
                raise GenerationStorageError('database was created for a different service')
            if ('mainnet_consent_journal_role' in tables) != bool(governance_consent):
                raise GenerationStorageError('database was created for a different service')
            if ('mainnet_ballot_journal_role' in tables) != governance_ballot:
                raise GenerationStorageError('database was created for a different service')
            if ('mainnet_customer_journal_role' in tables) != customer_role:
                raise GenerationStorageError('database was created for a different service')
            return True
        if generation_id is not None and tables - {'sqlite_sequence'}:
            raise GenerationStorageError('existing database cannot be rebound to a replacement generation')
        return False

    # Wrong-generation opens remain read-only, including their SQLite bytes.
    if check() or generation_id is None:
        return
    connection.execute('BEGIN IMMEDIATE')
    try:
        if not check():
            connection.execute('CREATE TABLE deployment_generation_binding '
                '(singleton INTEGER PRIMARY KEY CHECK(singleton=1), generation_id TEXT NOT NULL, network TEXT NOT NULL)')
            connection.execute('INSERT INTO deployment_generation_binding VALUES (1,?,?)', (generation_id, network))
            if identity_role is not None:
                connection.execute('CREATE TABLE mainnet_identity_journal_role (singleton INTEGER PRIMARY KEY CHECK(singleton=1), role TEXT NOT NULL)')
                connection.execute('INSERT INTO mainnet_identity_journal_role VALUES (1,?)', (identity_role,))
            if sols_batch_role:
                connection.execute('CREATE TABLE mainnet_sols_batch_journal_role '
                    '(singleton INTEGER PRIMARY KEY CHECK(singleton=1), role TEXT NOT NULL)')
                connection.execute('INSERT INTO mainnet_sols_batch_journal_role VALUES (1,?)', (sols_batch_role,))
            if payment_role:
                connection.execute('CREATE TABLE mainnet_card_journal_role (singleton INTEGER PRIMARY KEY CHECK(singleton=1), role TEXT NOT NULL)')
                connection.execute('INSERT INTO mainnet_card_journal_role VALUES (1,?)', (payment_role,))
            if governance_consent:
                connection.execute('CREATE TABLE mainnet_consent_journal_role (singleton INTEGER PRIMARY KEY CHECK(singleton=1))')
                connection.execute('INSERT INTO mainnet_consent_journal_role VALUES (1)')
            if governance_ballot:
                connection.execute('CREATE TABLE mainnet_ballot_journal_role (singleton INTEGER PRIMARY KEY CHECK(singleton=1))')
                connection.execute('INSERT INTO mainnet_ballot_journal_role VALUES (1)')
            if customer_role:
                connection.execute('CREATE TABLE mainnet_customer_journal_role (singleton INTEGER PRIMARY KEY CHECK(singleton=1))')
                connection.execute('INSERT INTO mainnet_customer_journal_role VALUES (1)')
        connection.execute('COMMIT')
    except Exception:
        connection.execute('ROLLBACK')
        raise
