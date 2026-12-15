"""Isolated Mainnet approval desk while the existing Azure node catches up."""
from contextlib import asynccontextmanager

from fastapi import FastAPI
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .admin_auth import router as authentication
from .admin_auth import validate_admin_config_at_startup
from .chia_provider import ChiaProvider, ChiaProviderConfig, ChiaProviderError
from .config import get_settings
from .generation_admission import GenerationAdmissionMiddleware
from .generation_consent_routes import router as consents
from .mainnet_valuation_status import router as opening_status
from .mainnet_confirmed_admin import ConfirmedRoutes, activate, validate_profile
from .mainnet_registration_provider import COINSET_URL, RegistrationCoinset, verify_node


class ChainReader(RegistrationCoinset):
    """Read Mainnet evidence through the existing verified fallback client."""

    reads = frozenset({
        '/get_network_info', '/get_aggsig_additional_data', '/get_blockchain_state',
        '/get_block_record_by_height', '/get_block_record', '/get_puzzle_and_solution',
        '/get_coin_record_by_name', '/get_coin_records_by_parent_ids',
        '/get_coin_records_by_puzzle_hash', '/get_fee_estimate', '/get_mempool_items_by_coin_name',
    })

    async def _post(self, path, body):
        if path not in self.reads:
            raise ChiaProviderError('The valuation desk can only read confirmed chain records')
        return await super()._post(path, body)


def create_app(*, publication_factory=None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app):
        settings = get_settings()
        validate_profile(settings)
        if (settings.runtime_environment != 'production'
                or not settings.mainnet_confirmed_admin_only
                or not settings.generation_valuation_request_digest
                or settings.chia_primary_url != COINSET_URL
                or settings.effective_chia_fallback_url() != COINSET_URL):
            raise ValueError('Select the dedicated Mainnet collection valuation scope')
        validate_admin_config_at_startup(settings)
        reader = ChainReader(COINSET_URL, timeout=9, provider_label='coinset-fallback')
        provider = ChiaProvider(reader, reader, ChiaProviderConfig(
            'mainnet', COINSET_URL, COINSET_URL, primary_required=True, primary_retry_count=0,
        ))
        app.state.settings = settings
        app.state.coinset = provider
        try:
            await verify_node(reader, require_routes=False)
            await provider.start()
            async with activate(app, settings, provider):
                if publication_factory is not None:
                    from .sunnymeade_issuance.voter_delivery import start_publication
                    anchor = app.state.generation_index.anchor
                    app.state.sunnymeade_publication = start_publication(
                        publication_factory(anchor, provider), anchor, provider
                    )
                try:
                    yield
                finally:
                    app.state.sunnymeade_publication = None
        finally:
            await reader.close()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(GenerationAdmissionMiddleware)
    app.add_middleware(ConfirmedRoutes, publication=publication_factory is not None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=['solslot.com', '127.0.0.1', 'localhost'])
    app.include_router(authentication)
    app.include_router(consents)
    from .mainnet_valuation_holder_routes import router as holder_reviews
    app.include_router(holder_reviews)
    app.include_router(opening_status)
    from .sunnymeade_readiness import router as sunnymeade_readiness
    app.include_router(sunnymeade_readiness)
    if publication_factory is not None:
        from .sunnymeade_seats import router
        app.include_router(router)
    return app
