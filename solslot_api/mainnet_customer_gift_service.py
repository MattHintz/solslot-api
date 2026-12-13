"""Dedicated Mainnet two-owner SmartDeed gifts, without issuer or funding authority."""
import asyncio
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.responses import JSONResponse

from .config import get_settings
from .generation_customer_runtime import GenerationCustomerRuntime
from .generation_customer_store import GenerationCustomerStore
from .generation_index import GenerationIndexReconciler, GenerationIndexStore, load_generation_read_anchor
from .generation_operations import GenerationOperationJournal
from .generation_preparation import read_generation_preparation
from .genesis_customer_vaults import GenesisCustomerVaults
from .mainnet_customer_identity_service import identity_node
from .mainnet_registration_csrf import MainnetRegistrationCsrf
from .mainnet_registration_provider import verify_node
from .state import get_registry
from .verified_holder_gift import GiftDesk
from .verified_holder_gift_chain import GiftChain
from .verified_holder_gift_evidence import configured_journals, require_native_deed
from .verified_holder_gift_journal import GiftJournal
from .verified_holder_gift_routes import router

GIFT_REQUEST_TIMEOUT_SECONDS = 105


class GiftRequestDeadline:
    def __init__(self, app, *, timeout_seconds=GIFT_REQUEST_TIMEOUT_SECONDS):
        self.app, self.timeout_seconds = app, timeout_seconds

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)
        started = False
        async def track(message):
            nonlocal started
            if message['type'] == 'http.response.start':
                started = True
            await send(message)
        try:
            async with asyncio.timeout(self.timeout_seconds):
                await self.app(scope, receive, track)
        except TimeoutError:
            if started:
                raise
            await JSONResponse(status_code=503, content={'detail':{'code':'GIFT_REQUEST_DEADLINE',
                'message':'The network check did not finish. Check your original gift before retrying.'}},
                headers={'Cache-Control':'private, no-store', 'Retry-After':'10'})(scope, receive, send)


def validate_profile(settings):
    if (not settings.mainnet_customer_gifts_only or settings.network != 'mainnet'
            or not settings.generation_customer_enabled or not settings.deployment_generation_id
            or settings.vault_session_cookie_path != '/protocol-api/mainnet/customer'
            or not settings.vault_session_cookie_secure or len(settings.vault_session_jwt_secret or '') < 32
            or settings.generation_customer_public_origin != 'https://solslot.com'
            or any((settings.mainnet_customer_registration_only, settings.mainnet_customer_identity_only,
                    settings.mainnet_customer_tokens_only, settings.mainnet_confirmed_admin_only,
                    settings.mainnet_founder_enrollment_only, settings.alpha_writes_enabled,
                    settings.generation_customer_identity_enabled, settings.generation_customer_purchase_enabled,
                    settings.generation_execution_enabled, settings.generation_launch_enabled,
                    settings.minting_enabled, settings.protocol_fee_funding_enabled, settings.vault_token_sends_enabled))):
        raise ValueError('GIFT_DEDICATED_MAINNET_CONFIGURATION_REQUIRED')


def admitted_paths(settings):
    shared = (settings.generation_customer_db_path, settings.generation_operations_db_path, settings.vault_registry_path)
    owned = (settings.generation_index_db_path, settings.verified_holder_gift_db_path)
    journals = configured_journals(settings)
    paths = tuple(Path(p) for p in shared + owned) + journals
    identities = [(p.stat().st_dev, p.stat().st_ino) for p in paths if p.exists()]
    if (any(not p.is_absolute() for p in paths) or any(not Path(p).is_file() for p in (*shared, *journals))
            or len({p.resolve() for p in paths}) != len(paths) or len(set(identities)) != len(identities)):
        raise ValueError('GIFT_EXISTING_REGISTRATION_AND_SEPARATE_JOURNALS_REQUIRED')
    require_native_deed(journals, None, settings.deployment_generation_id)
    return journals


def create_app():
    settings = get_settings()
    validate_profile(settings)

    @asynccontextmanager
    async def lifespan(app):
        app.state.generation_customers = app.state.verified_holder_gifts = None
        purchase_journals = admitted_paths(settings)
        provider = identity_node(settings)
        tasks = []
        try:
            await verify_node(provider.primary, require_routes=True)
            await provider.start()
            anchor = load_generation_read_anchor(settings, include_mainnet=True)
            preparation = read_generation_preparation(settings, include_mainnet=True)
            generation = settings.deployment_generation_id
            if (preparation.network != 'mainnet' or anchor.network != 'mainnet' or preparation.generation_id != generation
                    or bytes.fromhex(preparation.manifest_hash[2:]) != bytes(anchor.issuance.preparation_manifest_hash)):
                raise ValueError('GIFT_NATIVE_GENERATION_CHANGED')
            index = GenerationIndexReconciler(anchor, GenerationIndexStore(settings.generation_index_db_path,
                generation, settings.generation_chain_anchor_hash, network='mainnet'), provider)
            await index.run_once()
            runtime = GenerationCustomerRuntime(settings=settings, index=index, provider=provider,
                store=GenerationCustomerStore(settings.generation_customer_db_path, generation, network='mainnet'),
                journal=GenerationOperationJournal(settings.generation_operations_db_path, generation, network='mainnet'),
                registry=get_registry(), genesis_vaults=GenesisCustomerVaults(preparation))
            app.state.generation_customers = runtime
            app.state.verified_holder_gifts = GiftDesk(GiftJournal(settings.verified_holder_gift_db_path,
                generation=generation), GiftChain(runtime, purchase_journals))
            tasks.append(asyncio.create_task(index.run()))
            yield
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            app.state.generation_customers = app.state.verified_holder_gifts = None
            await provider.primary.close()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(MainnetRegistrationCsrf, secret=settings.vault_session_jwt_secret)
    app.add_middleware(GiftRequestDeadline)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=['solslot.com', 'localhost', '127.0.0.1'])
    app.include_router(router)
    return app
