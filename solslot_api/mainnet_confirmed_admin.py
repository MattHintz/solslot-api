"""Post-genesis mainnet administrator sessions and exact saved consent reviews only."""
import asyncio
from contextlib import asynccontextmanager, suppress
from pathlib import Path
import re
from types import SimpleNamespace

from starlette.responses import JSONResponse


def validate_profile(s):
    from .generation_storage import generation_path
    public_paths = (s.generation_preparation_path, s.generation_chain_anchor_path, s.public_artifact_path, s.bootstrap_manifest_path)
    journals = (s.generation_consents_db_path, s.challenge_store_path)
    if (s.network!='mainnet' or s.eip712_chain_id!=8453 or s.mainnet_founder_enrollment_only
            or s.runtime_environment not in ('production','test') or not s.deployment_generation_id
            or len(s.admin_jwt_secret or '')<32 or not s.chia_primary_required or not s.chia_primary_url
            or not all((s.generation_preparation_path,s.generation_preparation_hash,s.generation_chain_anchor_path,s.generation_chain_anchor_hash))
            or not all(p and Path(p).is_absolute() for p in (*public_paths, *journals))
            or len({Path(p).resolve() for p in (*public_paths, *journals)}) != 6
            or Path(generation_path(journals[0],s.deployment_generation_id)).resolve() in
                {Path(p).resolve() for p in (*public_paths,journals[1])}
            or s.allowed_origins() or s.api_docs_enabled or not s.security_headers_enabled or not s.hsts_enabled
            or any((s.faucet_master_sk_hex,s.faucet_mnemonic,s.faucet_seed_hex,s.vault_card_fee_seed_file,
                    s.launch_owner_claim_token,s.generation_customer_purchase_fee_signer_key_path))):
        raise ValueError('Confirmed mainnet desk requires authenticated primary reads, reviewed files and separate journal paths')
    if getattr(s, 'mainnet_valuation_holder_reviews_enabled', False):
        protected = {Path(p).resolve() for p in (*public_paths, *journals)}
        protected.add(Path(generation_path(journals[0], s.deployment_generation_id)).resolve())
        ballot = Path(s.generation_ballots_db_path)
        derived = Path(generation_path(str(ballot), s.deployment_generation_id))
        if (not s.generation_valuation_request_digest or not ballot.is_absolute()
                or ballot.resolve() in protected or derived.resolve() in protected):
            raise ValueError('Mainnet holder reviews require a separate, generation-bound ballot journal')
    permitted={'mainnet_valuation_holder_reviews_enabled','security_headers_enabled','hsts_enabled','protocol_fee_native_admission_enabled','admin_operation_approvals_enabled'}
    if any(k.endswith('_enabled') and getattr(s,k) for k in type(s).model_fields if k not in permitted):
        raise ValueError('Confirmed mainnet desk cannot enable another capability')


def allowed(method,path):
    ballot = r'/admin/generation/consents/0x[0-9a-f]{64}/holder-ballots/'
    if '/holder-ballots/' in path:
        suffix = {'GET': r'(?:holdings|0x[0-9a-f]{64})',
                  'POST': r'(?:prepare|0x[0-9a-f]{64}/(?:sign|check-inputs))'}.get(method)
        return suffix is not None and re.fullmatch(ballot + suffix, path) is not None
    if method=='POST':
        return path in {'/admin/auth/challenge','/admin/auth/login','/admin/auth/refresh','/admin/generation/consents/prepare',
            '/admin/generation/consents/collection-valuation/prepare'} or bool(
            re.fullmatch(r'/admin/generation/consents/0x[0-9a-f]{64}/sign',path))
    return method=='GET' and (path in {'/admin/generation/sunnymeade/readiness','/admin/auth/session','/admin/generation/consents'} or bool(
        re.fullmatch(r'/admin/generation/consents/0x[0-9a-f]{64}(?:/opening-status)?',path)))


class ConfirmedRoutes:
    def __init__(self,app): self.app=app
    async def __call__(self,scope,receive,send):
        if scope['type']=='websocket':return await send({'type':'websocket.close','code':1008})
        if scope['type']=='http' and not allowed(scope['method'],scope['path']):
            return await JSONResponse({'detail':'This service only handles confirmed administrator reviews.'},status_code=404)(scope,receive,send)
        await self.app(scope,receive,send)


@asynccontextmanager
async def activate(app,s,provider):
    from .generation_admission import initialize_handoff
    from .generation_consents import GenerationConsentStore
    validate_profile(s)
    admission=await initialize_handoff(s,provider)
    store=GenerationConsentStore(s.generation_consents_db_path,s.deployment_generation_id,network='mainnet')
    app.state.generation_admission=admission
    app.state.generation_index=SimpleNamespace(anchor=admission.anchor)
    app.state.generation_consents=store
    if getattr(s, 'mainnet_valuation_holder_reviews_enabled', False):
        from .generation_holder_ballots import GenerationBallotStore
        from .generation_preparation import read_generation_preparation
        preparation = read_generation_preparation(s, include_mainnet=True)
        if bytes.fromhex(preparation.manifest_hash[2:]) != bytes(admission.anchor.issuance.preparation_manifest_hash):
            raise ValueError('Holder roster differs from the confirmed issuance')
        app.state.holder_preparation = preparation
        app.state.generation_ballots = GenerationBallotStore(s.generation_ballots_db_path, s.deployment_generation_id, network='mainnet')

    worker=asyncio.create_task(admission.run())
    try: yield
    finally:
        worker.cancel()
        with suppress(asyncio.CancelledError): await worker
        app.state.generation_admission=None
        app.state.generation_ballots=None
        app.state.holder_preparation=None
