"""Loopback-only ASGI entry point for the Mainnet customer registration process."""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import os
import stat
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, Request

from .chia_provider import ChiaProviderConfig
from .config import Settings, get_settings
from .faucet import Faucet
from .generation_customer_factory import configured_generation_customers
from .generation_customer_portfolio_routes import holdings_router
from .generation_customer_routes import registration_sessions, router, session_router
from .generation_index import GenerationIndexReconciler, GenerationIndexStore, load_generation_read_anchor
from .generation_operations import GenerationOperationJournal, GenerationOperationReconciler
from .mainnet_registration_csrf import MainnetRegistrationCsrf
from .mainnet_registration_provider import COINSET_URL, create_registration_provider, registration_chain_scope
from .state import get_registry

REGISTRATION_PATH = '/protocol-api/mainnet/customer'
FUNDING_CREDENTIAL = 'mainnet-id-registration'


def provider_config(settings: Settings) -> ChiaProviderConfig:
    if not settings.mainnet_customer_registration_only or settings.network != 'mainnet':
        raise ValueError('A separate Mainnet customer registration profile is required')
    primary = settings.chia_primary_url or ''
    host = urlsplit(primary)
    if (host.scheme != 'https' or not host.hostname or not settings.chia_primary_required
            or host.username or host.password or host.query or host.fragment
            or not all((settings.chia_primary_ca_cert_path, settings.chia_primary_client_cert_path,
                        settings.chia_primary_client_key_path))):
        raise ValueError('Mainnet registration requires the approved certificate-authenticated primary node')
    if (settings.vault_session_cookie_path != REGISTRATION_PATH
            or len(settings.vault_session_jwt_secret) < 32
            or settings.generation_customer_public_origin != 'https://solslot.com'):
        raise ValueError('Mainnet registration requires its own customer session and public origin')
    if any((settings.alpha_writes_enabled, settings.minting_enabled, settings.protocol_fee_funding_enabled,
            settings.generation_customer_identity_enabled, settings.generation_customer_purchase_enabled,
            settings.generation_execution_enabled, settings.generation_launch_enabled)):
        raise ValueError('The registration process may only create or reopen customer vaults')
    # The registration provider verifies and pins either source for each operation.
    return ChiaProviderConfig(
        network='mainnet', primary_url=primary, fallback_url=COINSET_URL, primary_required=True,
        primary_ca_cert_path=settings.chia_primary_ca_cert_path,
        primary_client_cert_path=settings.chia_primary_client_cert_path,
        primary_client_key_path=settings.chia_primary_client_key_path,
    )


def registration_signer() -> Faucet:
    # systemd decrypts this credential exclusively for the registration unit.
    directory = Path(os.environ['CREDENTIALS_DIRECTORY'])
    if not directory.is_absolute():
        raise ValueError('Mainnet registration requires a protected credential directory')
    descriptor = os.open(directory / FUNDING_CREDENTIAL, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, encoding='ascii') as file:
        metadata = os.fstat(file.fileno())
        if (not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid not in (0, os.geteuid())
                or stat.S_IMODE(metadata.st_mode) & 0o077
                or metadata.st_size not in (64, 65)):
            raise ValueError('Mainnet registration credential permissions are invalid')
        secret = file.read(66).strip()
    if len(secret) != 64 or any(letter not in '0123456789abcdefABCDEF' for letter in secret):
        raise ValueError('Invalid Mainnet registration credential')
    return Faucet.from_master_private_key_hex(secret, 'mainnet')


def create_app() -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        settings = get_settings()
        config = provider_config(settings)
        anchor = load_generation_read_anchor(settings, include_mainnet=True)
        provider = create_registration_provider(config)
        app.state.registration_provider = provider
        runtime = None
        tasks = []
        try:
            registry = get_registry()
            generation = settings.deployment_generation_id
            index_store = GenerationIndexStore(settings.generation_index_db_path, generation,
                settings.generation_chain_anchor_hash, network='mainnet')
            index = GenerationIndexReconciler(anchor, index_store, provider)
            journal = GenerationOperationJournal(settings.generation_operations_db_path, generation, network='mainnet')
            runtime = configured_generation_customers(settings, index=index, provider=provider, journal=journal,
                registry=registry, mainnet_registration_signer=registration_signer)
            if runtime is None:
                raise ValueError('Mainnet registration has no active or recoverable customer journal')
            app.state.generation_customers = runtime
            observer = GenerationOperationReconciler(journal, provider)
            for worker in (index, observer, runtime):
                tasks.append(asyncio.create_task(worker.run()))
            yield
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            app.state.generation_customers = None
            app.state.registration_provider = None
            if runtime is not None:
                runtime.close()
            await provider.close()

    async def chain_scope(request: Request):
        async with registration_chain_scope(request.app.state.registration_provider):
            yield

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None,
                  dependencies=[Depends(chain_scope)])
    app.add_middleware(MainnetRegistrationCsrf, secret=get_settings().vault_session_jwt_secret)
    app.include_router(router)
    app.include_router(registration_sessions, prefix=router.prefix)
    app.include_router(session_router)
    app.include_router(holdings_router)
    return app
