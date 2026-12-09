"""The customer ID lifecycle, using its own Mainnet issuer and the registered owner's existing session."""
import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI

from .chia_provider import ChiaProvider, ChiaProviderConfig, _primary_ssl_context
from .coinset_client import CoinsetClient
from .config import get_settings
from .generation_customer_identity_factory import configured_current_customer_identity
from .generation_customer_identity_routes import router
from .generation_customer_runtime import GenerationCustomerRuntime
from .generation_customer_store import GenerationCustomerStore
from .generation_index import GenerationIndexReconciler, GenerationIndexStore, load_generation_read_anchor
from .generation_operations import GenerationOperationJournal
from .generation_preparation import read_generation_preparation
from .genesis_customer_vaults import GenesisCustomerVaults
from .mainnet_registration_csrf import MainnetRegistrationCsrf
from .mainnet_registration_provider import verify_node
from .state import get_registry


def identity_node(settings):
    url = settings.chia_primary_url or ''
    host = urlsplit(url)
    if (not settings.chia_primary_required or host.scheme != 'https' or not host.hostname
            or host.username or host.password or host.query or host.fragment
            or not all((settings.chia_primary_ca_cert_path, settings.chia_primary_client_cert_path,
                        settings.chia_primary_client_key_path))):
        raise ValueError('CURRENT_ID_PRIVATE_PRIMARY_REQUIRED')
    config = ChiaProviderConfig(network='mainnet', primary_url=url, fallback_url=url, primary_required=True,
        primary_ca_cert_path=settings.chia_primary_ca_cert_path, primary_client_cert_path=settings.chia_primary_client_cert_path,
        primary_client_key_path=settings.chia_primary_client_key_path, primary_retry_count=0, submission_retry_count=0)
    node = CoinsetClient(url, timeout=10, ssl_context=_primary_ssl_context(config), provider_label='local-full-node')
    return ChiaProvider(node, node, config)


def admitted_paths(settings):
    paths = (settings.generation_customer_db_path, settings.generation_operations_db_path,
             settings.vault_registry_path)
    if any(not Path(p).is_absolute() or not Path(p).is_file() for p in paths):
        raise ValueError('CURRENT_ID_EXISTING_CUSTOMER_RECORDS_REQUIRED')
    owned = (settings.generation_index_db_path, settings.zkpassport_ledger_db_path,
             settings.generation_customer_identity_funding_db_path)
    if (any(not Path(p).is_absolute() for p in owned)
            or len({Path(p).resolve() for p in paths+owned}) != len(paths+owned)):
        raise ValueError('CURRENT_ID_JOURNALS_REQUIRE_SEPARATE_PATHS')


def create_app():
    settings = get_settings()
    if (not settings.mainnet_customer_identity_only or settings.network != 'mainnet'
            or settings.vault_session_cookie_path != '/protocol-api/mainnet/customer'
            or len(settings.vault_session_jwt_secret or '') < 32
            or settings.generation_customer_public_origin != 'https://solslot.com'):
        raise ValueError('CURRENT_ID_DEDICATED_MAINNET_CONFIGURATION_REQUIRED')

    @asynccontextmanager
    async def lifespan(app):
        app.state.generation_customer_identity = app.state.generation_customers = None
        pins=(settings.generation_customer_identity_profile_path,settings.generation_customer_identity_profile_hash)
        if not settings.generation_customer_identity_enabled or not all(pins):
            yield
            return
        admitted_paths(settings)
        provider = identity_node(settings)
        tasks = []
        identity = None
        try:
            await verify_node(provider.primary, require_routes=bool(settings.generation_customer_identity_authority_hash))
            await provider.start()
            anchor = load_generation_read_anchor(settings, include_mainnet=True)
            preparation = read_generation_preparation(settings, include_mainnet=True)
            generation = settings.deployment_generation_id
            if bytes.fromhex(preparation.manifest_hash[2:]) != bytes(anchor.issuance.preparation_manifest_hash):
                raise ValueError('CURRENT_ID_NATIVE_GENERATION_CHANGED')
            index_store = GenerationIndexStore(settings.generation_index_db_path, generation,
                                               settings.generation_chain_anchor_hash, network='mainnet')
            index = GenerationIndexReconciler(anchor, index_store, provider)
            await index.run_once()
            store = GenerationCustomerStore(settings.generation_customer_db_path, generation, network='mainnet')
            journal = GenerationOperationJournal(settings.generation_operations_db_path, generation, network='mainnet')
            customers = GenerationCustomerRuntime(settings=settings, index=index, provider=provider, store=store,
                journal=journal, registry=get_registry(), genesis_vaults=GenesisCustomerVaults(preparation))
            identity = configured_current_customer_identity(settings, customers)
            app.state.coinset = provider
            app.state.generation_customers = customers
            app.state.generation_customer_identity = identity
            tasks = [asyncio.create_task(index.run()), asyncio.create_task(identity.run())]
            yield
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            app.state.generation_customer_identity = app.state.generation_customers = None
            if identity is not None:
                identity.close()
            await provider.primary.close()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(MainnetRegistrationCsrf, secret=settings.vault_session_jwt_secret)
    app.include_router(router)
    return app
