"""Isolated owner-funded Mainnet token account; no funding or issuer credentials."""
import asyncio
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.responses import JSONResponse

from .config import get_settings
from .generation_customer_runtime import GenerationCustomerRuntime
from .token_journals import Registration, Operations
from .generation_index import GenerationIndexReconciler, GenerationIndexStore, load_generation_read_anchor
from .generation_preparation import read_generation_preparation
from .genesis_customer_vaults import GenesisCustomerVaults
from .mainnet_customer_identity_service import identity_node
from .mainnet_registration_csrf import MainnetRegistrationCsrf
from .mainnet_registration_provider import verify_node
from .state import get_registry
from .vault_token_journal import TokensJournal
from .vault_token_routes import router
from .vault_tokens import TokenDesk

TOKEN_REQUEST_TIMEOUT_SECONDS = 105


class TokenRequestDeadline:
    """One bounded request includes owner reconstruction and the native operation."""

    def __init__(self, app, *, timeout_seconds=TOKEN_REQUEST_TIMEOUT_SECONDS):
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
            response = JSONResponse(status_code=503, content={'detail': {
                'code': 'TOKEN_REQUEST_DEADLINE',
                'message': 'The network check did not finish. Check your saved transfer before retrying.',
            }}, headers={'Cache-Control': 'private, no-store', 'Retry-After': '10'})
            await response(scope, receive, send)


# Additional CAT receivers use the three exact Mainnet Warp assets. Native XCH
# and the generation's SOLS remain independently derived by the token service.
WARP_DEPOSIT_ASSETS = {
    "0xbbb51b246fbec1da1305be31dcf17151ccd0b8231a1ec306d7ce9f5b8c742b9e": "wUSDC",
    "0xfa4a180ac326e67ea289b869e3448256f6af05721f7cf934cb9901baa6b7a99d": "wUSDC.b",
    "0x634f9f0de1a6c39a2189948b8e61b6852fbf774f73b0e36e143e841c49a0798c": "wUSDT"
}


def validate_profile(settings):
    cats = settings.vault_token_cats
    if type(cats) is not dict or any(
        type(tail) is not str or type(symbol) is not str or WARP_DEPOSIT_ASSETS.get(tail) != symbol
        for tail, symbol in cats.items()
    ):
        raise ValueError('TOKEN_UNKNOWN_MAINNET_WARP_ASSET')

    if (not settings.mainnet_customer_tokens_only or settings.network != 'mainnet'
            or not settings.generation_customer_enabled or not settings.deployment_generation_id
            or settings.vault_session_cookie_path != '/protocol-api/mainnet/customer'
            or not settings.vault_session_cookie_secure
            or len(settings.vault_session_jwt_secret or '') < 32
            or settings.generation_customer_public_origin != 'https://solslot.com'
            or getattr(settings, 'mainnet_customer_gifts_only', False)
            or getattr(settings, 'verified_holder_gifts_enabled', False)
            or any((settings.mainnet_customer_registration_only, settings.mainnet_customer_identity_only,
                    settings.mainnet_confirmed_admin_only, settings.mainnet_founder_enrollment_only,
                    settings.alpha_writes_enabled, settings.generation_customer_identity_enabled,
                    settings.generation_customer_purchase_enabled, settings.generation_execution_enabled,
                    settings.generation_launch_enabled, settings.minting_enabled,
                    settings.protocol_fee_funding_enabled))):
        raise ValueError('TOKEN_DEDICATED_MAINNET_CONFIGURATION_REQUIRED')


def admitted_paths(settings):
    shared = (settings.generation_customer_db_path, settings.generation_operations_db_path,
              settings.vault_registry_path)
    owned = (settings.generation_index_db_path, settings.vault_token_db_path)
    paths = tuple(Path(path) for path in shared + owned)
    identities = [(path.stat().st_dev, path.stat().st_ino) for path in paths if path.exists()]
    if (any(not path.is_absolute() for path in paths)
            or any(not Path(path).is_file() for path in shared)
            or len({path.resolve() for path in paths}) != len(paths)
            or len(set(identities)) != len(identities)):
        raise ValueError('TOKEN_EXISTING_REGISTRATION_AND_SEPARATE_JOURNALS_REQUIRED')


def create_app():
    settings = get_settings()
    validate_profile(settings)

    @asynccontextmanager
    async def lifespan(app):
        app.state.generation_customers = app.state.vault_token_desk = None
        admitted_paths(settings)
        store, journal = Registration(settings), Operations(settings)
        provider = identity_node(settings)
        tasks = []
        try:
            await verify_node(provider.primary, require_routes=True)
            await provider.start()
            anchor = load_generation_read_anchor(settings, include_mainnet=True)
            preparation = read_generation_preparation(settings, include_mainnet=True)
            if (preparation.network != 'mainnet' or anchor.network != 'mainnet'
                    or preparation.generation_id != settings.deployment_generation_id
                    or bytes.fromhex(preparation.manifest_hash[2:]) != bytes(anchor.issuance.preparation_manifest_hash)):
                raise ValueError('TOKEN_NATIVE_GENERATION_CHANGED')
            generation = settings.deployment_generation_id
            index = GenerationIndexReconciler(anchor, GenerationIndexStore(
                settings.generation_index_db_path, generation,
                settings.generation_chain_anchor_hash, network='mainnet'), provider)
            await index.run_once()
            customers = GenerationCustomerRuntime(
                settings=settings, index=index, provider=provider,
                store=store, journal=journal,
                registry=get_registry(), genesis_vaults=GenesisCustomerVaults(preparation),
            )
            # This process reconstructs registered custody but cannot create a new vault,
            # load a funding key, enroll an identity, or submit a server-signed operation.
            app.state.generation_customers = customers
            app.state.vault_token_desk = TokenDesk(TokensJournal(
                settings.vault_token_db_path, network='mainnet', generation=generation))
            tasks.append(asyncio.create_task(index.run()))
            yield
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            app.state.generation_customers = app.state.vault_token_desk = None
            await provider.primary.close()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(MainnetRegistrationCsrf, secret=settings.vault_session_jwt_secret)
    app.add_middleware(TokenRequestDeadline)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=['solslot.com', 'localhost', '127.0.0.1'])
    app.include_router(router)
    return app
