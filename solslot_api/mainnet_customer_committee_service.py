"""Separate, opt-in ASGI app for holders. Never run a registration, signing or minting worker here."""
from contextlib import asynccontextmanager, contextmanager
import asyncio
import sqlite3
from pathlib import Path

from .config import get_settings
from .customer_committee import application, Committee, HolderJournal
from .generation_customer_runtime import GenerationCustomerRuntime
from .generation_customer_store import GenerationCustomerStore
from .generation_index import GenerationIndexReconciler, GenerationIndexStore, load_generation_read_anchor
from .generation_operations import GenerationOperationJournal
from .generation_preparation import read_generation_preparation
from .generation_storage import bind_generation
from .genesis_customer_vaults import GenesisCustomerVaults
from .mainnet_customer_identity_service import identity_node
from .mainnet_registration_provider import verify_node
from .state import VaultRecord
from .vault_db import AUTH_TYPE_BLS, SCHEMA_VERSION, _row_to_record


def validate_profile(s):
    if (not s.mainnet_committee_only or s.network != 'mainnet' or not s.vault_session_cookie_secure
            or not s.generation_customer_enabled or not s.deployment_generation_id or s.eip712_chain_id != 1
            or any((s.alpha_writes_enabled, s.generation_customer_identity_enabled, s.generation_customer_purchase_enabled,
                    s.mainnet_confirmed_admin_only, s.mainnet_customer_registration_only, s.mainnet_customer_identity_only,
                    s.mainnet_founder_enrollment_only, getattr(s, 'mainnet_customer_tokens_only', False),
                    s.generation_launch_enabled, s.generation_execution_enabled, s.minting_enabled,
                    s.protocol_fee_funding_enabled, s.mainnet_valuation_holder_reviews_enabled))):
        raise ValueError('Dedicated holder-only Mainnet process required')


class Existing:
    """Read-only connection to an existing, generation-bound registration journal."""
    def __init__(self, path, generation):
        self.network, self.generation_id = 'mainnet', generation
        self.path = Path(path)
        self.inode = self._identity()

    def _identity(self):
        if (not self.path.is_absolute() or not self.path.is_file() or self.path.resolve() != self.path or
                self.path.parent.name != self.generation_id[2:] or self.path.parent.parent.name != 'generations'):
            raise ValueError('Expected an existing registration journal for this generation')
        stat = self.path.stat()
        return stat.st_dev, stat.st_ino

    @contextmanager
    def _db(self, write=False):
        if write or self._identity() != self.inode:
            raise ValueError('Registration records unavailable for this action')
        con = sqlite3.connect(self.path.as_uri()+'?mode=ro', uri=True, timeout=5, isolation_level=None)
        try:
            con.row_factory = sqlite3.Row
            con.execute('PRAGMA query_only=ON')
            con.execute('BEGIN')
            bind_generation(con, self.generation_id, self.network, allow_mainnet=True)
            if self._identity() != self.inode:
                raise ValueError('Registration records changed')
            yield con
        finally:
            con.close()


class ReadRegistry(Existing):
    """Only the three genesis custody lookups. Opening a VaultStore would run migrations."""
    def __init__(self, path, generation):
        super().__init__(path, generation)
        with self._db() as db:
            self._check(db)
            db.execute('SELECT launcher_id, owner_evm_address, owner_pubkey, auth_type FROM vaults LIMIT 0')

    @staticmethod
    def _check(db):
        if db.execute('PRAGMA user_version').fetchone()[0] != SCHEMA_VERSION:
            raise ValueError('The registered vault schema must be reviewed separately')

    def _lookup(self, sql, args):
        with self._db() as db:
            self._check(db)
            row = db.execute(sql, args).fetchone()
            return VaultRecord.from_stored(_row_to_record(row)) if row else None

    def get(self, launcher):
        return self._lookup('SELECT * FROM vaults WHERE launcher_id = ?', (bytes(launcher),))

    def get_by_bls(self, public):
        return self._lookup('SELECT * FROM vaults WHERE auth_type = ? AND owner_pubkey = ?',
                            (AUTH_TYPE_BLS, bytes(public)))

    def get_by_evm(self, address):
        return self._lookup('SELECT * FROM vaults WHERE owner_evm_address = ? COLLATE NOCASE', (address,))


class Registration(Existing, GenerationCustomerStore):
    def __init__(self, path, generation):
        super().__init__(path, generation)
        self.projections = {}

    def observe_vault(self, identity, evidence, *, now):
        if evidence.public()['generationId'] != self.generation_id:
            raise ValueError('Custody belongs to another generation')
        # Never write to the registration service. A restart requires new evidence.
        self.projections = {k: v for k, v in self.projections.items() if now-v['checkedAt'] <= 60}
        self.projections[identity] = dict(checkedAt=now, vault=evidence.public())

    def vault_observation(self, identity):
        return self.projections.get(identity)


class Operations(Existing, GenerationOperationJournal):
    """Existing opens only the customer journal, without running writer initialization."""
    sols_batch = False


def create_app():
    settings = get_settings()
    validate_profile(settings)

    @asynccontextmanager
    async def lifespan(app):
        generation = settings.deployment_generation_id
        shared = (settings.generation_customer_db_path, settings.generation_operations_db_path, settings.vault_registry_path)
        owned = (settings.generation_index_db_path, settings.committee_ballots_db_path)
        paths = tuple(Path(p) for p in shared+owned)
        if (not all(p.is_absolute() and p.resolve() == p for p in paths)
                or len(set(paths)) != len(paths) or not all(Path(p).is_file() for p in shared)
                or Path(owned[1]).name != 'committee-holder.sqlite3'):
            raise ValueError('Dedicated committee journals and existing customer records required')
        identities = [(p.stat().st_dev, p.stat().st_ino) for p in paths if p.exists()]
        if len(identities) != len(set(identities)):
            raise ValueError('Committee journals must not alias any existing database')
        anchor = load_generation_read_anchor(settings, include_mainnet=True)
        prep = read_generation_preparation(settings, include_mainnet=True)
        if (prep.generation_id != generation or anchor.network != 'mainnet' or
                bytes.fromhex(prep.manifest_hash[2:]) != bytes(anchor.issuance.preparation_manifest_hash)):
            raise ValueError('Committee generation changed')
        provider = identity_node(settings)
        tasks = []
        try:
            await verify_node(provider.primary, require_routes=True)
            await provider.start()
            index = GenerationIndexReconciler(anchor, GenerationIndexStore(owned[0], generation,
                settings.generation_chain_anchor_hash, network='mainnet'), provider)
            await index.run_once()
            if not index.verified:
                raise ValueError('No confirmed generation')
            app.state.generation_customers = GenerationCustomerRuntime(settings=settings, index=index, provider=provider,
                store=Registration(shared[0], generation), journal=Operations(shared[1], generation),
                registry=ReadRegistry(shared[2], generation), genesis_vaults=GenesisCustomerVaults(prep))
            app.state.committee = Committee(prep, HolderJournal(owned[1], generation), settings.committee_votes_enabled)
            tasks.append(asyncio.create_task(index.run()))
            if settings.committee_votes_enabled:
                from .committee_delivery import Delivery
                board = app.state.committee
                board.delivery = Delivery(board.journal)
                tasks.append(asyncio.create_task(board.delivery.run(board, app.state.generation_customers)))
            yield
        finally:
            app.state.committee = app.state.generation_customers = None
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await provider.primary.close()
    return application(settings, lifespan=lifespan)
