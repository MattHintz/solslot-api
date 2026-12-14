"""Private mTLS-only FastAPI application for one validator signer."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

from .base_inventory_hold import BaseHoldClaim
from .validator_base_inventory_hold import sign_base_inventory_hold
from .inventory_extension_claims import InventoryExtensionClaim
from .base_lifecycle_claims import BaseInventoryExtensionClaim, BasePaymentStartClaim, BaseTerminalClaim
from .validator_base_terminal import sign_base_terminal
from .validator_base_lifecycle import sign_base_extension, sign_base_payment_start
from .payment_start import PaymentStartClaim, sign_payment_start
from .inventory_payment_hold_claims import InventoryPaymentHoldClaim, InventoryPaymentHoldReleaseClaim, InventoryPaymentHoldAbortClaim
from .validator_inventory_payment_hold import sign_inventory_payment_hold, sign_inventory_payment_hold_release, sign_inventory_payment_hold_abort
from .validator_inventory_extension import sign_inventory_extension_claim
from .release_metadata import load_release_metadata
from .validator_ledger import ValidatorLedger
from .validator_quorum import (
    InventoryReservationClaim,
    PrimaryPurchaseClaim,
    StripeSettlementClaim,
    ValidatorClaim,
    CurrentIdentityClaim,
    PermitValidatorClaim,
    ValidatorSignatureResponse,
    ValidatorHealthResponse,
    VoucherIssuanceClaim,
    VoucherSeriesPhaseClaim,
    VoucherTransitionClaim,
)
from .validator_service import (
    ValidatorEvidenceError,
    load_stripe_restricted_key,
    load_validator_artifact,
    load_validator_private_key,
    _coordinator_settings,
    sign_validator_claim,
    sign_inventory_reservation_claim,
    sign_primary_purchase_claim,
    sign_stripe_settlement_claim,
    sign_voucher_issuance_claim,
    sign_voucher_series_phase_claim,
    sign_voucher_transition_claim,
)
from .validator_settings import ValidatorSettings, get_validator_settings


class ValidatorSignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claim: PermitValidatorClaim | ValidatorClaim
    claimHash: str


class CurrentIdentitySignRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    claim: CurrentIdentityClaim
    claimHash: str = Field(pattern=r'^0x[0-9a-f]{64}$')


class CurrentIdentityRecoveryRequest(CurrentIdentitySignRequest):
    originalClaimHash:str=Field(pattern=r'^0x[0-9a-f]{64}$')


def _identity_recovery_window_open(settings):
    import time
    deadline=getattr(settings,'generation_customer_identity_recovery_expires_at',0)
    return type(deadline) is int and 0 < int(time.time()) < deadline


from .generation_sols_batch_execution import PrimaryBatchClaim

class PrimaryBatchSignRequest(BaseModel):
    model_config=ConfigDict(extra='forbid')
    claim:PrimaryBatchClaim
    claimHash:str


from .vault_card_reservations import ReservationRequest as VaultCardReservationRequest
from .generation_customer_purchase_reservation import CurrentReservationClaim
from .generation_customer_purchase_delivery import CurrentDeliveryClaim
from .generation_customer_purchase_batch import CurrentReservationBatch,CurrentDeliveryBatch
from .generation_customer_purchase_issuer import CurrentIssuerRequest
from .generation_customer_purchase_atomic_signing import AtomicBuyerApproval

class AtomicSignRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    claim: AtomicBuyerApproval
    claimHash: str = Field(pattern=r'^0x[0-9a-f]{64}$')


class AtomicIssuerRequest(AtomicSignRequest):
    quorumSignature: str = Field(pattern=r'^0x[0-9a-f]{192}$')


class CurrentReservationSignRequest(BaseModel):
    model_config=ConfigDict(extra='forbid')
    claim:CurrentReservationClaim|CurrentReservationBatch
    claimHash:str=Field(pattern=r'^0x[0-9a-f]{64}$')

class CurrentDeliverySignRequest(BaseModel):
    model_config=ConfigDict(extra='forbid')
    claim:CurrentDeliveryClaim|CurrentDeliveryBatch
    claimHash:str=Field(pattern=r'^0x[0-9a-f]{64}$')

class PrimaryPurchaseSignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claim: PrimaryPurchaseClaim
    claimHash: str


class InventoryReservationSignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claim: InventoryReservationClaim
    claimHash: str


class BaseInventoryHoldSignRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    claim: BaseHoldClaim
    claimHash: str


class PaymentStartSignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    claim: PaymentStartClaim
    claimHash: str


class InventoryExtensionSignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    claim: InventoryExtensionClaim | BaseInventoryExtensionClaim
    claimHash: str


class BasePaymentStartSignRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    claim: BasePaymentStartClaim
    claimHash: str


class BaseTerminalSignRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    claim: BaseTerminalClaim
    claimHash: str


class InventoryPaymentHoldSignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    claim: InventoryPaymentHoldClaim
    claimHash: str


class InventoryPaymentHoldReleaseSignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    claim: InventoryPaymentHoldReleaseClaim
    claimHash: str

class InventoryPaymentHoldAbortSignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    claim: InventoryPaymentHoldAbortClaim
    claimHash: str



class StripeSettlementSignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claim: StripeSettlementClaim
    claimHash: str


class VoucherIssuanceSignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claim: VoucherIssuanceClaim
    claimHash: str


class VoucherTransitionSignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claim: VoucherTransitionClaim
    claimHash: str


class VoucherSeriesPhaseSignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claim: VoucherSeriesPhaseClaim
    claimHash: str


def _open_validator_ledger(settings):
    if settings.network != 'mainnet':
        return ValidatorLedger(settings.ledger_db_path)
    from .generation_storage import connect_generation_sqlite, generation_path
    generation = settings.deployment_generation_id
    if settings.generation_sols_batch_enabled:
        from functools import partial
        # Preserve the batch signer's exact anti-replay ledger path.
        connector = partial(connect_generation_sqlite, generation_id=generation,
                            generation_network='mainnet', sols_batch_role='validator')
        return ValidatorLedger(settings.ledger_db_path, _connector=connector)
    return ValidatorLedger(generation_path(settings.ledger_db_path, generation),
                           generation_id=generation, network='mainnet')


def _mainnet_validator_actions(settings):
    permitted = {('GET', '/health')}
    batch = getattr(settings, 'generation_sols_batch_enabled', False)
    identity = getattr(settings, 'generation_customer_identity_enabled', False)
    recovery = getattr(settings, 'generation_customer_identity_recovery_enabled', False)
    if batch is True and identity is False and recovery is False:
        permitted.add(('POST', '/v1/generation/primary-sols/sign'))
    elif identity is True and batch is False:
        permitted.add(('POST', '/v1/generation/identity/sign'))
        if recovery is True:
            permitted.add(('POST', '/v1/generation/identity/recover'))
    return permitted


def create_validator_app(
    *,
    settings: ValidatorSettings | None = None,
    ledger: ValidatorLedger | None = None,
    sunnymeade_bootstrap=None,
) -> FastAPI:
    configured = settings
    configured_ledger = ledger

    def current_settings() -> ValidatorSettings:
        return configured or get_validator_settings()

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        signer_settings = current_settings()
        load_validator_private_key(signer_settings)
        if signer_settings.stripe_settlement_enabled:
            load_stripe_restricted_key(signer_settings)
        if getattr(signer_settings,"vault_card_settlement_enabled",False):
            load_stripe_restricted_key(signer_settings,current_card=True)
        batch_mainnet = signer_settings.network == 'mainnet' and signer_settings.generation_sols_batch_enabled
        active_ledger = configured_ledger or _open_validator_ledger(signer_settings)
        if not active_ledger.healthcheck():
            raise RuntimeError("validator signature ledger failed SQLite quick_check")
        application.state.validator_ledger = active_ledger
        from .chia_provider import ChiaProviderConfig, create_chia_provider
        from .identity_deployment import (
            load_effective_identity_deployment,
            require_runtime_identity_bindings,
        )
        identity_provider = None
        application.state.identity_deployment = None
        application.state.identity_provider = None
        if (signer_settings.network != 'mainnet' and Path(signer_settings.public_artifact_path).is_file()
                and not signer_settings.generation_customer_identity_enabled):
            artifact, _release = load_validator_artifact(signer_settings)
            identity_provider = create_chia_provider(
                ChiaProviderConfig(
                    network=signer_settings.network,
                    primary_url=None,
                    fallback_url=signer_settings.coinset_base_url,
                )
            )
            await identity_provider.start()
            application.state.identity_provider = identity_provider
            coordinator = _coordinator_settings(signer_settings, artifact)
            application.state.identity_deployment = (
                await load_effective_identity_deployment(
                    coordinator, provider=identity_provider
                )
            )
            require_runtime_identity_bindings(
                coordinator, application.state.identity_deployment
            )
        application.state.generation_provider=None
        generation_provider=None
        if (signer_settings.generation_sols_batch_enabled or signer_settings.generation_customer_identity_enabled
                or getattr(signer_settings,'vault_card_reservations_enabled',False) or getattr(signer_settings,'vault_card_settlement_enabled',False)):
            from .generation_sols_batch_validators import generation_settings
            from .generation_index import load_generation_read_anchor
            load_generation_read_anchor(generation_settings(signer_settings), include_mainnet=signer_settings.network == 'mainnet')
            if not signer_settings.generation_primary_url:
                raise RuntimeError('generation delivery requires an independent primary node')
            if signer_settings.generation_primary_readonly_gateway:
                from .generation_primary_reader import private_primary_reader
                generation_provider = private_primary_reader(signer_settings)
            else:
                generation_provider=create_chia_provider(ChiaProviderConfig(network=signer_settings.network,
                primary_url=signer_settings.generation_primary_url,fallback_url=signer_settings.coinset_base_url,primary_required=True,
                primary_ca_cert_path=signer_settings.generation_primary_ca_cert_path,
                primary_client_cert_path=signer_settings.generation_primary_client_cert_path,
                primary_client_key_path=signer_settings.generation_primary_client_key_path))
            await generation_provider.start();application.state.generation_provider=generation_provider
            from .generation_coin_evidence import primary_network_matches
            if batch_mainnet and not primary_network_matches(await generation_provider.get_network_info_primary(), 'mainnet'):
                await generation_provider.close()
                if configured_ledger is None:
                    active_ledger.close()
                raise RuntimeError('Mainnet batch validator requires a mainnet primary node')
        if signer_settings.generation_customer_identity_enabled:
            from .generation_customer_identity_validators import selected_current_identity_profile
            selected_current_identity_profile(signer_settings)
        if signer_settings.generation_customer_purchase_enabled:
            from .generation_customer_purchase_policy import selected_purchase_policy
            application.state.checkout_test_window = getattr(selected_purchase_policy(signer_settings), 'test_window', None)
        application.state.current_issuer=None
        if signer_settings.generation_customer_purchase_issuer_enabled:
            import time
            from .generation_customer_collection_policy import TestnetCollectionIssuerPolicy
            from .generation_customer_issuer import TestnetIssuerJournal
            from .generation_customer_purchase_issuer import load_fixed_issuer_key
            policy=selected_purchase_policy(signer_settings)
            collection = isinstance(policy, TestnetCollectionIssuerPolicy)
            if collection or policy.issued_at <= int(time.time()) < policy.expires_at:
                try:
                    key = load_fixed_issuer_key(signer_settings)
                except FileNotFoundError:
                    if not collection:
                        raise
                    # The existing credential timer can close issuer signing
                    # independently of the collection and other validator actions.
                    key = None
                if key is not None:
                    if bytes(key.get_g1()) != policy.issuer_public_key:
                        raise RuntimeError('CURRENT_ISSUER_FIXED_KEY_CHANGED')
                    del key
                    application.state.current_issuer = TestnetIssuerJournal.in_validator_journal(
                        active_ledger, policy, cutover_hash=signer_settings.generation_customer_purchase_cutover_hash)
        try:
            if batch_mainnet:
                from .sunnymeade_lifecycle import admitted
                with admitted(active_ledger, signer_settings, sunnymeade_bootstrap, role='validator'):
                    yield
            elif sunnymeade_bootstrap is not None:
                raise ValueError('SOLS_HOST_UNAVAILABLE')
            else:
                yield
        finally:
            if generation_provider is not None:await generation_provider.close()
            if identity_provider is not None:
                await identity_provider.close()
            if configured_ledger is None:
                active_ledger.close()

    application = FastAPI(
        title="Solslot Validator Signer",
        version="2",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    @application.middleware('http')
    async def current_signer_scope(request, call_next):
        from fastapi.responses import JSONResponse
        profile = current_settings()
        if getattr(profile, 'network', None) == 'mainnet':
            permitted = _mainnet_validator_actions(profile)
            if (request.method, request.url.path) not in permitted:
                return JSONResponse({'detail': 'CURRENT_SIGNER_ACTION_DISABLED'}, status_code=404)
            return await call_next(request)
        if getattr(current_settings(), 'generation_customer_identity_enabled', False):
            permitted = {('GET', '/health'), ('POST', '/v1/generation/identity/sign')}
            if getattr(current_settings(),'vault_card_settlement_enabled',False) and getattr(application.state,'checkout_test_window',None) is None:
                permitted.update({('GET','/v1/generation/vault-card/ready'),('POST','/v1/generation/vault-card/settlement')})
            if getattr(current_settings(),'vault_card_reservations_enabled',False) and getattr(application.state,'checkout_test_window',None) is None:
                permitted.add(('POST','/v1/generation/vault-card/reservation'))
            if getattr(current_settings(),'generation_customer_identity_recovery_enabled',False):
                permitted.add(('POST','/v1/generation/identity/recover'))
            if current_settings().generation_customer_purchase_enabled:
                permitted|={('POST','/v1/generation/purchase/reservation/sign'),('POST','/v1/generation/purchase/delivery/sign')}
            if current_settings().generation_customer_purchase_issuer_enabled:
                permitted.add(('POST','/v1/generation/purchase/issuer/sign'))
                permitted.add(('GET','/v1/generation/purchase/issuer/status'))
            if getattr(current_settings(),'generation_customer_purchase_atomic_enabled',False):
                permitted.add(('GET','/v1/generation/purchase/atomic/status'))
                if current_settings().generation_customer_purchase_enabled:
                    permitted.add(('POST','/v1/generation/purchase/atomic/sign'))
                if current_settings().generation_customer_purchase_issuer_enabled:
                    permitted.add(('POST','/v1/generation/purchase/atomic/issuer-sign'))
            if getattr(application.state, 'checkout_test_window', None) is not None:
                permitted.difference_update({('POST', '/v1/generation/purchase/reservation/sign'),
                                             ('POST', '/v1/generation/purchase/delivery/sign'),
                                             ('POST', '/v1/generation/purchase/issuer/sign')})
            if (request.method, request.url.path) not in permitted:
                return JSONResponse({'detail': 'CURRENT_SIGNER_ACTION_DISABLED'}, status_code=404)
        return await call_next(request)

    async def card_proof():
        from .vault_card_settlement import validator_proof
        settings=current_settings()
        if (not getattr(settings,'vault_card_settlement_enabled',False) or
                getattr(application.state,'checkout_test_window',None) is not None):
            raise HTTPException(404,'Current card settlement is disabled')
        ledger=application.state.validator_ledger
        if not ledger or not ledger.healthcheck():
            raise HTTPException(503,'Current signer journal unavailable')
        try:return await validator_proof(settings,application.state.generation_provider)
        except (RuntimeError,ValueError,OSError,KeyError,TypeError) as exc:
            raise HTTPException(409,'Current card mint or vault evidence differs') from exc

    @application.get('/v1/generation/vault-card/ready')
    async def card_signer_ready():
        proof=await card_proof()
        order=proof.evidence.order
        settings=current_settings()
        return dict(releaseId=proof.release,purchaseId=order.purchase_id,batchHash=order.batch_hash,
                    reservedCoinIds=list(order.reserved_coin_ids),network=order.network,signerIndex=settings.signer_index,
                    validatorPubkey=settings.roster_pubkeys[settings.signer_index],**(getattr(proof,"bank_reader",None) or {}))

    @application.post('/v1/generation/vault-card/settlement',response_model=ValidatorSignatureResponse)
    async def sign_current_card_settlement(request: StripeSettlementSignRequest):
        from .validator_service import sign_current_stripe_settlement
        proof = await card_proof()
        settings = current_settings()
        try:
            signature = await sign_current_stripe_settlement(
                settings, application.state.validator_ledger, request.claim, request.claimHash,
                proof=proof, provider=application.state.generation_provider,
            )
        except (ValidatorEvidenceError,ValueError) as exc:
            raise HTTPException(409,'Current card settlement proof differs') from exc
        return ValidatorSignatureResponse(claimHash=request.claim.canonical_hash(),signerIndex=settings.signer_index,
            validatorPubkey=settings.roster_pubkeys[settings.signer_index],signature=signature)

    @application.post('/v1/generation/vault-card/reservation')
    async def sign_vault_card_reservation(body: VaultCardReservationRequest):
        from .vault_card_reservations import sign_reservation
        if (not getattr(current_settings(),'vault_card_reservations_enabled',False)
                or getattr(application.state,'checkout_test_window',None) is not None):
            raise HTTPException(404,'Card reservation signer is disabled')
        try:
            return await sign_reservation(current_settings(),application.state.validator_ledger,
                                          application.state.generation_provider,body)
        except (ValueError,KeyError,RuntimeError,OSError,TimeoutError) as exc:
            raise HTTPException(409,'Original reservation could not be proved') from exc

    async def current_purchase_response(body,*,delivery=False):
        import asyncio
        from .generation_customer_purchase_policy import selected_purchase_policy
        from .generation_customer_purchase_validators import sign_current_reservation
        from .generation_customer_purchase_delivery import sign_current_delivery
        from .generation_sols_batch_validators import generation_settings
        from .generation_index import load_generation_read_anchor
        configured=current_settings()
        if not configured.generation_customer_purchase_enabled:
            raise HTTPException(404,detail='CURRENT_PURCHASE_ACTION_DISABLED')
        provider=getattr(application.state,'generation_provider',None)
        if provider is None:raise HTTPException(503,detail='CURRENT_PURCHASE_SIGNER_NOT_READY')
        try:
            policy=selected_purchase_policy(configured)
            anchor=load_generation_read_anchor(generation_settings(configured))
            signer=sign_current_delivery if delivery else sign_current_reservation
            async with asyncio.timeout(45):
                return await signer(body.claim,body.claimHash,settings=configured,anchor=anchor,
                    provider=provider,ledger=application.state.validator_ledger,issuer_policy=policy,
                    expected_issuer_policy_hash=policy.commitment)
        except Exception as exc:
            raise HTTPException(409,detail='CURRENT_PURCHASE_INDEPENDENT_EVIDENCE_REJECTED')from exc

    @application.get('/v1/generation/purchase/atomic/status')
    async def atomic_status():
        import time
        from .generation_customer_purchase_policy import selected_purchase_policy
        configured = current_settings()
        if not configured.generation_customer_purchase_atomic_enabled or configured.network != 'testnet11':
            raise HTTPException(404, detail='CURRENT_PURCHASE_ACTION_DISABLED')
        policy = selected_purchase_policy(configured)
        index = configured.signer_index
        if index == 2:
            ready = configured.generation_customer_purchase_issuer_enabled and getattr(application.state,'current_issuer',None) is not None
        else:
            ready = configured.generation_customer_purchase_enabled and getattr(application.state,'validator_ledger',None) is not None
        return {'generationId': '0x' + policy.generation.hex(), 'policyHash': policy.commitment, 'signerIndex': index,
                **({'assetPolicyHash':policy.asset_policy_hash} if getattr(policy,'checkout_cats',()) else {}),
                'ready': bool(ready and getattr(application.state,'generation_provider',None) is not None), 'checkedAt': int(time.time())}

    @application.post('/v1/generation/purchase/atomic/sign', response_model=ValidatorSignatureResponse)
    async def atomic_quorum_response(body: AtomicSignRequest):
        import asyncio
        from .generation_customer_purchase_atomic_signing import sign_atomic_purchase
        from .generation_customer_purchase_policy import selected_purchase_policy
        from .generation_sols_batch_validators import generation_settings
        from .generation_index import load_generation_read_anchor
        configured=current_settings()
        if not configured.generation_customer_purchase_atomic_enabled or not configured.generation_customer_purchase_enabled:
            raise HTTPException(404,detail='CURRENT_PURCHASE_ACTION_DISABLED')
        provider=getattr(application.state,'generation_provider',None)
        if provider is None:
            raise HTTPException(503,detail='CURRENT_PURCHASE_SIGNER_NOT_READY')
        try:
            policy=selected_purchase_policy(configured)
            anchor=load_generation_read_anchor(generation_settings(configured))
            async with asyncio.timeout(45):
                return await sign_atomic_purchase(body.claim,body.claimHash,settings=configured,anchor=anchor,
                    provider=provider,ledger=application.state.validator_ledger,issuer_policy=policy,
                    expected_issuer_policy_hash=policy.commitment)
        except Exception as exc:
            raise HTTPException(409,detail='CURRENT_PURCHASE_INDEPENDENT_EVIDENCE_REJECTED') from exc

    @application.post('/v1/generation/purchase/atomic/issuer-sign')
    async def atomic_issuer_response(body: AtomicIssuerRequest):
        import asyncio
        from chia_rs import G2Element
        from .generation_customer_purchase_atomic_signing import sign_atomic_issuer
        from .generation_customer_purchase_issuer import load_fixed_issuer_key
        from .generation_sols_batch_validators import generation_settings
        from .generation_index import load_generation_read_anchor
        configured=current_settings()
        if not configured.generation_customer_purchase_atomic_enabled or not configured.generation_customer_purchase_issuer_enabled or configured.signer_index!=2:
            raise HTTPException(404,detail='CURRENT_ISSUER_ACTION_DISABLED')
        provider=getattr(application.state,'generation_provider',None)
        journal=getattr(application.state,'current_issuer',None)
        if provider is None or journal is None:
            raise HTTPException(503,detail='CURRENT_PURCHASE_SIGNER_NOT_READY')
        try:
            anchor=load_generation_read_anchor(generation_settings(configured))
            async with asyncio.timeout(45):
                bundle=await sign_atomic_issuer(body.claim,body.claimHash,G2Element.from_bytes(bytes.fromhex(body.quorumSignature[2:])),
                    settings=configured,anchor=anchor,provider=provider,journal=journal,
                    journal_lock=application.state.validator_ledger._lock,load_key=lambda:load_fixed_issuer_key(configured))
            return {'claimHash':body.claimHash,'spendBundleId':'0x'+bundle.name().hex(),
                    'signature':'0x'+bytes(bundle.aggregated_signature).hex()}
        except Exception as exc:
            raise HTTPException(409,detail='CURRENT_ISSUER_INDEPENDENT_EVIDENCE_REJECTED') from exc

    @application.post('/v1/generation/purchase/reservation/sign',response_model=ValidatorSignatureResponse)
    async def sign_current_purchase_reservation(body:CurrentReservationSignRequest):
        return await current_purchase_response(body)

    @application.post('/v1/generation/purchase/delivery/sign',response_model=ValidatorSignatureResponse)
    async def sign_current_purchase_delivery(body:CurrentDeliverySignRequest):
        return await current_purchase_response(body,delivery=True)

    @application.post('/v1/generation/purchase/issuer/sign')
    async def current_issuer_response(body:CurrentIssuerRequest):
        import asyncio
        from .generation_customer_purchase_issuer import sign_current_issuer,load_fixed_issuer_key
        from .generation_sols_batch_validators import generation_settings
        from .generation_index import load_generation_read_anchor
        configured=current_settings()
        if not configured.generation_customer_purchase_issuer_enabled or configured.signer_index!=2:
            raise HTTPException(404,detail='CURRENT_ISSUER_ACTION_DISABLED')
        journal=getattr(application.state,'current_issuer',None)
        provider=getattr(application.state,'generation_provider',None)
        if journal is None or provider is None:raise HTTPException(503,detail='CURRENT_ISSUER_NOT_READY')
        try:
            async with asyncio.timeout(40):
                signature=await sign_current_issuer(body,settings=configured,
                    anchor=load_generation_read_anchor(generation_settings(configured)),provider=provider,
                    journal=journal,load_key=lambda:load_fixed_issuer_key(configured),
                    journal_lock=application.state.validator_ledger._lock)
            return {'generationId':body.generation_id,'policyHash':body.policy_hash,
                'claimHash':body.claim_hash,'signature':'0x'+bytes(signature).hex()}
        except Exception as exc:raise HTTPException(409,detail='CURRENT_ISSUER_INDEPENDENT_EVIDENCE_REJECTED')from exc

    @application.get('/v1/generation/purchase/issuer/status')
    async def current_issuer_status():
        import time
        journal=getattr(application.state,'current_issuer',None)
        settings = current_settings()
        if not settings.generation_customer_purchase_issuer_enabled or settings.signer_index!=2 or journal is None:
            raise HTTPException(404,detail='CURRENT_ISSUER_ACTION_DISABLED')
        with application.state.validator_ledger._lock:
            try:
                journal._require_binding()
                bound = True
            except ValueError:
                bound = False
            p = journal.policy
            finite = hasattr(p, 'expires_at')
            if finite:
                used = journal.db.execute('SELECT count(*) FROM issuer_forwarding').fetchone()[0]
        now = int(time.time())
        available = (p.issued_at <= now < p.expires_at and used < p.maximum_purchases if finite
                     else Path(settings.generation_customer_purchase_issuer_key_path).is_file())
        value={'generationId':'0x'+p.generation.hex(),'policyHash':p.commitment,'checkedAt':now,
            'canSign':bound and available}
        if finite:value.update(expiresAt=p.expires_at,remainingPurchases=max(0,p.maximum_purchases-used))
        else:value['cutoverHash']=journal.cutover_hash
        return value

    @application.post('/v1/generation/identity/sign', response_model=ValidatorSignatureResponse)
    async def sign_generation_identity(body: CurrentIdentitySignRequest):
        import asyncio
        from .generation_customer_identity_validators import sign_current_identity
        settings = current_settings()
        provider = getattr(application.state, 'generation_provider', None)
        if not settings.generation_customer_identity_enabled or provider is None:
            raise HTTPException(503, detail='CURRENT_ID_SIGNER_NOT_READY')
        try:
            async with asyncio.timeout(45):
                return await sign_current_identity(settings, application.state.validator_ledger,
                    body.claim, body.claimHash, provider=provider)
        except Exception as exc:
            # Proofs, provider payloads and signatures must not appear in errors.
            raise HTTPException(409, detail='CURRENT_ID_INDEPENDENT_EVIDENCE_REJECTED') from exc

    @application.post('/v1/generation/identity/recover', response_model=ValidatorSignatureResponse)
    async def recover_generation_identity(body:CurrentIdentityRecoveryRequest):
        import asyncio
        from .generation_customer_identity_validators import recover_existing_current_identity_signature
        settings=current_settings();provider=getattr(application.state,'generation_provider',None)
        if (not getattr(settings,'generation_customer_identity_recovery_enabled',False)
                or not _identity_recovery_window_open(settings) or provider is None):
            raise HTTPException(503,detail='CURRENT_ID_RECOVERY_NOT_READY')
        try:
            async with asyncio.timeout(45):
                recovered = await recover_existing_current_identity_signature(settings,application.state.validator_ledger,
                    original_claim_hash=body.originalClaimHash,refreshed_claim=body.claim,
                    refreshed_claim_hash=body.claimHash,provider=provider)
        except Exception as exc:
            raise HTTPException(409,detail='CURRENT_ID_RECOVERY_EVIDENCE_REJECTED') from exc
        if not _identity_recovery_window_open(settings):
            raise HTTPException(503,detail='CURRENT_ID_RECOVERY_NOT_READY')
        return recovered

    @application.post('/v1/generation/primary-sols/sign',response_model=ValidatorSignatureResponse)
    async def sign_generation_primary(body:PrimaryBatchSignRequest):
        import time
        from .generation_sols_batch_validators import sign_primary_batch
        if body.claim.digest()!=body.claimHash:raise HTTPException(409,detail='BATCH_CLAIM_CHANGED')
        provider=getattr(application.state,'generation_provider',None)
        if provider is None:raise HTTPException(503,detail='BATCH_SIGNER_NOT_READY')
        try:return await sign_primary_batch(body.claim,settings=current_settings(),provider=provider,
            ledger=application.state.validator_ledger,clock=time.time)
        except (ValueError,RuntimeError) as exc:
            raise HTTPException(409,detail='BATCH_INDEPENDENT_EVIDENCE_REJECTED') from exc

    @application.get("/health", response_model=ValidatorHealthResponse)
    def health() -> ValidatorHealthResponse:
        signer_settings = current_settings()
        private_key = load_validator_private_key(signer_settings)
        release = load_release_metadata(signer_settings.release_metadata_path)
        if release is None:
            raise HTTPException(status_code=503, detail="release metadata is missing")
        if signer_settings.enrollment_activation is not None:
            sources = signer_settings.enrollment_activation["sourceShas"]
            if sources["api"] != release.apiCommit or sources["protocol"] != release.protocolCommit:
                raise HTTPException(status_code=503, detail="permit health release does not match the reviewed activation")
        artifact_hash: str | None = None
        artifact_ready = False
        if (signer_settings.network != 'mainnet' and Path(signer_settings.public_artifact_path).is_file()
                and not signer_settings.generation_customer_identity_enabled):
            try:
                artifact, _ = load_validator_artifact(signer_settings)
                artifact_hash = str(artifact["artifactHash"])
                artifact_ready = True
            except ValidatorEvidenceError as exc:
                raise HTTPException(status_code=503, detail=str(exc)) from exc
        active_ledger: ValidatorLedger = application.state.validator_ledger
        current_profile = None
        if signer_settings.generation_customer_identity_enabled:
            from .generation_customer_identity_validators import selected_current_identity_profile
            try:
                current_profile = selected_current_identity_profile(signer_settings)
                if getattr(application.state, 'generation_provider', None) is None:
                    raise ValueError('current primary provider missing')
            except (ValueError, OSError) as exc:
                raise HTTPException(503, detail='CURRENT_ID_SIGNER_NOT_READY') from exc
        purchase_policy=None
        if signer_settings.generation_customer_purchase_enabled:
            from .generation_customer_purchase_policy import selected_purchase_policy
            try:purchase_policy=selected_purchase_policy(signer_settings)
            except (ValueError,OSError)as exc:raise HTTPException(503,detail='CURRENT_PURCHASE_SIGNER_NOT_READY')from exc
        return ValidatorHealthResponse(
            status="healthy",
            signerIndex=signer_settings.signer_index,
            validatorPubkey="0x" + bytes(private_key.get_g1()).hex(),
            apiCommit=release.apiCommit,
            protocolCommit=release.protocolCommit,
            network=signer_settings.network,
            bridgePolicyHash=signer_settings.bridge_policy_hash,
            evmAddresses={
                "forwarder": signer_settings.evm_forwarder_address,
                "verifierAdapter": signer_settings.evm_verifier_adapter_address,
                "attestationEmitter": signer_settings.evm_attestation_emitter_address,
            },
            artifactHash=artifact_hash,
            artifactReady=artifact_ready,
            ledgerReady=active_ledger.healthcheck(),
            currentIdentityGeneration=current_profile.generation_id if current_profile else None,
            currentIdentityProfileHash=current_profile.commitment if current_profile else None,
            currentIdentityConfigured=current_profile is not None,
            currentPurchaseConfigured=purchase_policy is not None,
            currentPurchasePolicyHash=purchase_policy.commitment if purchase_policy else None,
            currentPurchaseExpiresAt=getattr(purchase_policy,'expires_at',None) if purchase_policy else None,
            evmChainId=signer_settings.evm_chain_id,
            enrollmentActivation=signer_settings.enrollment_activation,
            identityDeploymentRevision=(
                int(application.state.identity_deployment["revision"])
                if application.state.identity_deployment is not None
                else 0
            ),
            identityDeploymentHash=(
                str(application.state.identity_deployment["amendmentHash"])
                if application.state.identity_deployment is not None
                else None
            ),
        )

    @application.post(
        "/v1/zkpassport/sign",
        response_model=ValidatorSignatureResponse,
    )
    async def sign(request: ValidatorSignRequest) -> ValidatorSignatureResponse:
        signer_settings = current_settings()
        active_ledger: ValidatorLedger = application.state.validator_ledger
        try:
            if signer_settings.identity_deployment_amendment_path:
                from .identity_deployment import (IdentityDeploymentError,
                    load_effective_identity_deployment, require_runtime_identity_bindings)
                provider = getattr(application.state, "identity_provider", None)
                if provider is None:
                    raise ValidatorEvidenceError("confirmed identity history provider is unavailable")
                artifact, _release = load_validator_artifact(signer_settings)
                coordinator = _coordinator_settings(signer_settings, artifact)
                try:
                    selected = await load_effective_identity_deployment(coordinator, provider=provider)
                    require_runtime_identity_bindings(coordinator, selected)
                except IdentityDeploymentError as exc:
                    raise ValidatorEvidenceError(str(exc)) from exc
            # Synchronous RPC and ledger work must not block the ASGI loop.
            from starlette.concurrency import run_in_threadpool
            signature = await run_in_threadpool(sign_validator_claim,
                signer_settings,
                active_ledger,
                request.claim,
                request.claimHash,
            )
        except ValidatorEvidenceError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from exc
        return ValidatorSignatureResponse(
            claimHash=request.claim.canonical_hash(),
            signerIndex=signer_settings.signer_index,
            validatorPubkey=signer_settings.roster_pubkeys[
                signer_settings.signer_index
            ],
            signature=signature,
        )

    @application.post(
        "/v1/inventory-reservation/sign",
        response_model=ValidatorSignatureResponse,
    )
    def sign_inventory_reservation(
        request: InventoryReservationSignRequest,
    ) -> ValidatorSignatureResponse:
        signer_settings = current_settings()
        active_ledger: ValidatorLedger = application.state.validator_ledger
        try:
            signature = sign_inventory_reservation_claim(
                signer_settings,
                active_ledger,
                request.claim,
                request.claimHash,
            )
        except ValidatorEvidenceError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from exc
        return ValidatorSignatureResponse(
            claimHash=request.claim.canonical_hash(),
            signerIndex=signer_settings.signer_index,
            validatorPubkey=signer_settings.roster_pubkeys[
                signer_settings.signer_index
            ],
            signature=signature,
        )

    async def payment_hold_response(body, *, release=False, abort=False):
        signer_settings = current_settings()
        try:
            signer = sign_inventory_payment_hold_abort if abort else (sign_inventory_payment_hold_release if release else sign_inventory_payment_hold)
            signature = await signer(signer_settings, application.state.validator_ledger, body.claim, body.claimHash)
        except ValidatorEvidenceError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return ValidatorSignatureResponse(claimHash=body.claim.canonical_hash(),
            signerIndex=signer_settings.signer_index,
            validatorPubkey=signer_settings.roster_pubkeys[signer_settings.signer_index], signature=signature)

    @application.post('/v1/base-inventory-hold/sign', response_model=ValidatorSignatureResponse)
    async def arm_base_hold(body: BaseInventoryHoldSignRequest):
        settings = current_settings()
        try:
            signature = await sign_base_inventory_hold(settings, application.state.validator_ledger, body.claim, body.claimHash)
        except ValidatorEvidenceError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return ValidatorSignatureResponse(claimHash=body.claim.canonical_hash(), signerIndex=settings.signer_index,
            validatorPubkey=settings.roster_pubkeys[settings.signer_index], signature=signature)

    @application.post("/v1/inventory-payment-hold/sign", response_model=ValidatorSignatureResponse)
    async def arm_payment_hold(body: InventoryPaymentHoldSignRequest):
        return await payment_hold_response(body)

    @application.post("/v1/inventory-payment-hold/abort", response_model=ValidatorSignatureResponse)
    async def abort_payment_hold(body: InventoryPaymentHoldAbortSignRequest):
        return await payment_hold_response(body, abort=True)

    @application.post("/v1/inventory-payment-hold/release", response_model=ValidatorSignatureResponse)
    async def release_payment_hold(body: InventoryPaymentHoldReleaseSignRequest):
        return await payment_hold_response(body, release=True)

    @application.post('/v1/payment-start/observe', response_model=ValidatorSignatureResponse)
    async def observe_payment_start(body: PaymentStartSignRequest):
        signer_settings = current_settings()
        try:
            signature = await sign_payment_start(signer_settings, body.claim, body.claimHash)
        except ValidatorEvidenceError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return ValidatorSignatureResponse(claimHash=body.claim.canonical_hash(), signerIndex=signer_settings.signer_index,
            validatorPubkey=signer_settings.roster_pubkeys[signer_settings.signer_index], signature=signature)

    @application.post('/v1/base-payment-start/observe', response_model=ValidatorSignatureResponse)
    async def observe_base_payment_start(body: BasePaymentStartSignRequest):
        signer_settings = current_settings()
        try:
            signature = await sign_base_payment_start(signer_settings, application.state.validator_ledger, body.claim, body.claimHash)
        except ValidatorEvidenceError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return ValidatorSignatureResponse(claimHash=body.claim.canonical_hash(), signerIndex=signer_settings.signer_index,
            validatorPubkey=signer_settings.roster_pubkeys[signer_settings.signer_index], signature=signature)

    @application.post('/v1/base-checkout/terminal', response_model=ValidatorSignatureResponse)
    async def observe_base_terminal(body: BaseTerminalSignRequest):
        signer_settings = current_settings()
        try:
            signature = await sign_base_terminal(signer_settings, application.state.validator_ledger, body.claim, body.claimHash)
        except ValidatorEvidenceError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return ValidatorSignatureResponse(claimHash=body.claim.canonical_hash(), signerIndex=signer_settings.signer_index,
            validatorPubkey=signer_settings.roster_pubkeys[signer_settings.signer_index], signature=signature)

    @application.post(
        "/v1/inventory-extension/sign",
        response_model=ValidatorSignatureResponse,
    )
    async def sign_inventory_extension(
        request: InventoryExtensionSignRequest,
    ) -> ValidatorSignatureResponse:
        signer_settings = current_settings()
        active_ledger: ValidatorLedger = application.state.validator_ledger
        try:
            signer = sign_base_extension if isinstance(request.claim, BaseInventoryExtensionClaim) else sign_inventory_extension_claim
            signature = await signer(
                signer_settings,
                active_ledger,
                request.claim,
                request.claimHash,
            )
        except ValidatorEvidenceError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from exc
        return ValidatorSignatureResponse(
            claimHash=request.claim.canonical_hash(),
            signerIndex=signer_settings.signer_index,
            validatorPubkey=signer_settings.roster_pubkeys[
                signer_settings.signer_index
            ],
            signature=signature,
        )

    @application.post(
        "/v1/primary-purchase/sign",
        response_model=ValidatorSignatureResponse,
    )
    def sign_primary_purchase(
        request: PrimaryPurchaseSignRequest,
    ) -> ValidatorSignatureResponse:
        signer_settings = current_settings()
        active_ledger: ValidatorLedger = application.state.validator_ledger
        try:
            signature = sign_primary_purchase_claim(
                signer_settings,
                active_ledger,
                request.claim,
                request.claimHash,
            )
        except ValidatorEvidenceError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from exc
        return ValidatorSignatureResponse(
            claimHash=request.claim.canonical_hash(),
            signerIndex=signer_settings.signer_index,
            validatorPubkey=signer_settings.roster_pubkeys[
                signer_settings.signer_index
            ],
            signature=signature,
        )

    @application.post(
        "/v1/voucher-issuance/sign",
        response_model=ValidatorSignatureResponse,
    )
    def sign_voucher_issuance(
        request: VoucherIssuanceSignRequest,
    ) -> ValidatorSignatureResponse:
        signer_settings = current_settings()
        active_ledger: ValidatorLedger = application.state.validator_ledger
        try:
            signature = sign_voucher_issuance_claim(
                signer_settings,
                active_ledger,
                request.claim,
                request.claimHash,
            )
        except ValidatorEvidenceError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from exc
        return ValidatorSignatureResponse(
            claimHash=request.claim.canonical_hash(),
            signerIndex=signer_settings.signer_index,
            validatorPubkey=signer_settings.roster_pubkeys[
                signer_settings.signer_index
            ],
            signature=signature,
        )

    @application.post(
        "/v1/stripe-settlement/sign",
        response_model=ValidatorSignatureResponse,
    )
    def sign_stripe_settlement(
        request: StripeSettlementSignRequest,
    ) -> ValidatorSignatureResponse:
        signer_settings = current_settings()
        active_ledger: ValidatorLedger = application.state.validator_ledger
        try:
            signature = sign_stripe_settlement_claim(
                signer_settings,
                active_ledger,
                request.claim,
                request.claimHash,
            )
        except ValidatorEvidenceError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from exc
        return ValidatorSignatureResponse(
            claimHash=request.claim.canonical_hash(),
            signerIndex=signer_settings.signer_index,
            validatorPubkey=signer_settings.roster_pubkeys[
                signer_settings.signer_index
            ],
            signature=signature,
        )

    @application.post(
        "/v1/voucher-series-phase/sign",
        response_model=ValidatorSignatureResponse,
    )
    def sign_voucher_series_phase(
        request: VoucherSeriesPhaseSignRequest,
    ) -> ValidatorSignatureResponse:
        signer_settings = current_settings()
        active_ledger: ValidatorLedger = application.state.validator_ledger
        try:
            signature = sign_voucher_series_phase_claim(
                signer_settings,
                active_ledger,
                request.claim,
                request.claimHash,
            )
        except ValidatorEvidenceError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from exc
        return ValidatorSignatureResponse(
            claimHash=request.claim.canonical_hash(),
            signerIndex=signer_settings.signer_index,
            validatorPubkey=signer_settings.roster_pubkeys[
                signer_settings.signer_index
            ],
            signature=signature,
        )

    @application.post(
        "/v1/voucher-transition/sign",
        response_model=ValidatorSignatureResponse,
    )
    def sign_voucher_transition(
        request: VoucherTransitionSignRequest,
    ) -> ValidatorSignatureResponse:
        signer_settings = current_settings()
        active_ledger: ValidatorLedger = application.state.validator_ledger
        try:
            signature = sign_voucher_transition_claim(
                signer_settings,
                active_ledger,
                request.claim,
                request.claimHash,
            )
        except ValidatorEvidenceError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from exc
        return ValidatorSignatureResponse(
            claimHash=request.claim.canonical_hash(),
            signerIndex=signer_settings.signer_index,
            validatorPubkey=signer_settings.roster_pubkeys[
                signer_settings.signer_index
            ],
            signature=signature,
        )

    return application


app = create_validator_app()


__all__ = [
    "ValidatorHealthResponse",
    "PrimaryPurchaseSignRequest",
    "VoucherIssuanceSignRequest",
    "VoucherSeriesPhaseSignRequest",
    "VoucherTransitionSignRequest",
    "ValidatorSignRequest",
    "app",
    "create_validator_app",
]
