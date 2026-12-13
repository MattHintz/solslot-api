"""Native customer ID lifecycle. No administrator login or legacy admission."""
from typing import Annotated
import logging
import re
from fastapi import APIRouter,Depends,HTTPException,Request,Response
from pydantic import Field
from starlette.concurrency import run_in_threadpool
from .config import Settings,get_settings
from .credential_auth import verify_vault_session,VaultSessionResponse,vault_session_fingerprint
from .generation_customer_routes import CurrentGeneration,Identity,_origin,_runtime as customers_runtime
from .generation_customer_identity_runtime import CurrentCustomerIdentityRuntime
from .validator_settings import MAX_IDENTITY_PROOF_AGE_SECONDS
from .generation_customer_identity_scope import current_identity_request
from .zkpassport_enrollments import RecordProofRequest,SubmitChiaStampRequest,RelayChallengeRequest
from .zkpassport_relay import RelayRequest,BlsRelayRequest

router=APIRouter(prefix='/customer/identity',tags=['current-customer-identity'])
Configured=Annotated[Settings,Depends(get_settings)]
logger=logging.getLogger(__name__)


class ProofBody(CurrentGeneration,RecordProofRequest):pass
class StampBody(CurrentGeneration,SubmitChiaStampRequest):
    recoveryTicket: str | None = Field(None, pattern=r'^[a-f0-9]{64}$')

class PrepareBody(CurrentGeneration):
    sageResume: bool = Field(False,strict=True)
    confirmation: str | None = Field(None,pattern=r'^0x[a-f0-9]{192}$')

class ChallengeBody(CurrentGeneration,RelayChallengeRequest):pass
class EvmRelayBody(CurrentGeneration,RelayRequest):pass
class BlsRelayBody(CurrentGeneration,BlsRelayRequest):pass


def runtime(request,settings):
    value=getattr(request.app.state,'generation_customer_identity',None)
    if not settings.generation_customer_identity_enabled or not isinstance(value,CurrentCustomerIdentityRuntime):
        raise HTTPException(503,detail={'code':'CURRENT_ID_UNAVAILABLE','message':
            'Private ID is not ready on this network yet.'},headers={'Cache-Control':'private, no-store'})
    if value.customers is not customers_runtime(request,settings):
        raise HTTPException(503,detail={'code':'CURRENT_ID_RUNTIME_CHANGED'})
    return value


def owner(request,settings,launcher):
    verified=verify_vault_session(settings,request,launcher)
    snapshot=customers_runtime(request,settings).current_vault_snapshot(launcher)
    if (verified.scope!='vault' or verified.owner_key.lower()!=snapshot['owner'].lower()
            or verified.auth_type!=snapshot['authType']):
        raise HTTPException(403,detail={'code':'CURRENT_ID_OWNER_CHANGED'})
    return verified


async def observed_owner(request,settings,launcher):
    try:
        return owner(request,settings,launcher)
    except ValueError as exc:
        if settings.network!='mainnet' or str(exc)!='CURRENT_CUSTOMER_CUSTODY_OBSERVATION_UNAVAILABLE':
            raise
    # Only the identity worker restores missing custody observations on reconnect.
    await runtime(request,settings).observed_origin(launcher)
    return owner(request,settings,launcher)


async def require_issuer(service,settings):
    if settings.network!='mainnet':return
    if service.authority is None or service.funding_store is None or service.fee_submitter is None:
        raise ValueError('CURRENT_ID_STAMP_FEE_AUTHORITY_UNAVAILABLE')
    service.authority.require_live(service.profile(),int(service.clock()))
    await service.refresh_compatibility()


def mutation(request,settings,body):
    _origin(request,settings)
    if body.generation_id!=settings.deployment_generation_id:
        raise HTTPException(409,detail={'code':'CURRENT_ID_GENERATION_CHANGED'})


def failure(exc):
    # Never return proof/provider/credential-bearing exception text.
    detail=exc.detail if isinstance(exc,HTTPException) else None
    code=detail.get('code') if isinstance(detail,dict) else str(exc)
    safe=code if isinstance(code,str) and re.fullmatch(r'CURRENT_ID_[A-Z_]{1,80}',code) else 'CURRENT_ID_STEP_UNAVAILABLE'
    message={
        'CURRENT_ID_RECOVERY_HELD':'Your phone check is saved. Check your progress before continuing.',
        'CURRENT_ID_VALIDATOR_QUORUM_UNAVAILABLE':'Private ID is waiting for two verified Mainnet issuers. Your vault and saved progress are retained.',
        'CURRENT_ID_UNAVAILABLE':'Private ID is not ready on this network yet.',
        'CURRENT_ID_ENROLLMENT_CAPACITY_UNAVAILABLE':'Private ID is waiting for funded enrollment capacity. Your saved progress is retained.',
        'CURRENT_ID_STAMP_FEE_AUTHORITY_UNAVAILABLE':'Private ID funding is unavailable. Your vault and saved progress are retained.',
        'CURRENT_ID_FRESH_PROOF_REQUIRED':'The previous ID check expired before Chia confirmed it. A fresh check is required for this vault.',
        'CURRENT_ID_PREVIOUS_IN_FLIGHT_REQUIRES_REVIEW':'A saved ID check from a previous verifier needs review before verification can continue.',
        'CURRENT_ID_OWNER_CHANGED':'Reconnect the owner wallet for this vault before continuing your saved check.',
        'CURRENT_ID_RUNTIME_CHANGED':'ID setup is updating. Your vault and saved check are preserved; try again shortly.',
        'CURRENT_ID_FEE_CAP_EXCEEDED':'The required Chia fee exceeds the approved limit. Your approval is saved; resume it when fees fall. No transaction was sent.',
    }.get(safe,'Your saved check is preserved. Check progress before trying this step again.')
    if (safe=='CURRENT_ID_EVM_PROOF_VERSION_UNSUPPORTED' or
            isinstance(exc,HTTPException) and 'UnsupportedProofVersion' in str(detail)):
        safe='CURRENT_ID_EVM_PROOF_VERSION_UNSUPPORTED'
        message='The identity verifier needs a compatibility update. Your vault is saved; please wait before starting another scan.'
    elif isinstance(exc,HTTPException) and isinstance(detail,str):
        if detail=='ForwardRequest signature/nonce/deadline is invalid.':
            safe='CURRENT_ID_OWNER_AUTHORIZATION_REJECTED'
            message='The wallet approval is no longer valid. Reconnect your vault and use the newest wallet request.'
        elif detail.startswith('Simulation reverted:'):
            safe='CURRENT_ID_RELAY_SIMULATION_REJECTED'
            message='The identity contract could not accept this proof. Your vault is saved; please wait before starting another scan.'
    logger.warning('current_identity_step_failed code=%s exception_type=%s',safe,type(exc).__name__)
    status = exc.status_code if isinstance(exc,HTTPException) else 409
    if safe in ('CURRENT_ID_STAMP_FEE_AUTHORITY_UNAVAILABLE','CURRENT_ID_VALIDATOR_QUORUM_UNAVAILABLE',
                'CURRENT_ID_ENROLLMENT_CAPACITY_UNAVAILABLE'):status=503
    headers=dict(exc.headers or {}) if isinstance(exc,HTTPException) else {}
    headers['Cache-Control']='private, no-store'
    return HTTPException(status,detail={'code':safe,'message':message},headers=headers)


def saved_stamp_recovery_available(service,settings,launcher,record,verified):
    """Read-only hint, never a quorum, funding or transaction authorization."""
    if (not getattr(settings, 'generation_customer_identity_recovery_enabled', False)
            or verified.auth_type != 'evm' or record is None or record.get('status') != 'evm_confirmed'
            or record.get('stampRecoveryState') is not None):
        return False
    try:
        from .validator_quorum import CurrentIdentityClaim
        from solslot_puzzles.vault_driver import AUTH_TYPE_SECP256K1
        pins = service.profile()
        now = int(service.clock())
        receipt = record.get('receipt') or {}
        binding = record.get('identityDeployment') or {}
        if (binding.get('identityProfileHash') != pins.commitment or receipt.get('identityProfileHash') != pins.commitment
                or service.authority is None or service.funding_store is None or service.fee_submitter is None
                or not service.ledger.has_confirmed_enrollment_event(launcher, verified.owner_key, record)):
            return False
        service.authority.require_live(pins, now)
        row = service.ledger.get_stamp_attempt(launcher)
        if (not row or row['bundle_hex'] is not None or row['dispatch_status'] != 'not_submitted'
                or row['dispatch_count'] != 0):
            return False
        claim = CurrentIdentityClaim.model_validate_json(row['claim_json'])
        return (claim.canonical_hash() == row['claim_hash'] and claim.vault_launcher_id == launcher
            and claim.generation_id == settings.deployment_generation_id and claim.identity_profile_hash == pins.commitment
            and claim.owner_auth_type == AUTH_TYPE_SECP256K1 and claim.owner_key.lower() == verified.owner_key.lower()
            and claim.evm_transaction_hash == receipt['evmTxHash'] and claim.evm_block_number == receipt['evmConfirmedBlockIndex']
            and claim.bridge_coin_id == record['bridgeCoinId'] and claim.identity_attest_root == receipt['identityAttestRoot']
            and claim.scoped_nullifier == receipt['scopedNullifier'] and claim.validator_message == receipt['validatorMessage']
            and claim.proof_timestamp == receipt['proofTimestamp'] and 0 <= now - claim.proof_timestamp <= MAX_IDENTITY_PROOF_AGE_SECONDS
            and now - claim.current_timestamp > 90)
    except (ValueError, KeyError, TypeError):
        return False


@router.get('/profile')
async def profile(request:Request,response:Response,settings:Configured):
    response.headers['Cache-Control']='no-store'
    try:
        service=runtime(request,settings);pins=service.profile();authority_live=False
        if service.authority is not None:
            try:service.authority.require_live(pins,int(service.clock()));authority_live=True
            except ValueError:pass
        from .generation_customer_identity_context import validated_previous_identity_profile
        previous=validated_previous_identity_profile(settings,pins)
        return {'schema':'solslot.current-customer-identity-runtime.v1','profileHash':pins.commitment,
            'previousProfileHashes':[previous.commitment] if previous else [],
            'profile':pins.model_dump(mode='json',by_alias=True),'enrollmentEnabled':authority_live and service.compatibility_ready(pins) and
                (pins.network!='mainnet' or await service.has_enrollment_capacity(pins)),
            'stampEnabled':authority_live and service.fee_submitter is not None and service.funding_store is not None
                and (pins.network!='mainnet' or service.compatibility_ready(pins)),
            'authorityExpiresAt':service.authority.expires_at if service.authority else None,
            'compatibility':getattr(service,'compatibility',{}),
            'observer':service.health}
    except Exception as exc:raise failure(exc) from exc


@router.get('/enrollments/{launcher}/session',response_model=VaultSessionResponse)
async def session(launcher:Identity,request:Request,response:Response,settings:Configured):
    response.headers['Cache-Control']='private, no-store'
    try:
        runtime(request,settings)
        verified=await observed_owner(request,settings,launcher)
        return VaultSessionResponse(vaultLauncherId=launcher,authType=verified.auth_type,network=settings.network,
            expiresAt=verified.expires_at,scope='vault',generationId=settings.deployment_generation_id,
            sessionFingerprint=vault_session_fingerprint(verified.session_id))
    except Exception as exc:raise failure(exc) from exc


@router.get('/enrollments/{launcher}')
async def enrollment(launcher:Identity,request:Request,response:Response,settings:Configured):
    response.headers['Cache-Control']='no-store'
    try:
        service=runtime(request,settings);verified=await observed_owner(request,settings,launcher);record=service.read_saved_progress(launcher,verified)
        if record is None:raise HTTPException(404,detail={'code':'CURRENT_ID_NOT_STARTED'})
        # A claimed Sage recovery cannot use the ordinary empty-signature
        # retry path. Keep the observed broadcast evidence, never offer replay.
        if (settings.network=='mainnet' and verified.auth_type=='chia_bls'
                and record.get('status')=='stamp_pending' and not record.get('stampRecoveryState')
                and (record.get('stampProgress') or {}).get('state')=='READY_TO_RESUME'):
            from . import sage_recovery as sage
            with service.ledger._lock:
                linked=sage.child(service.ledger._conn,launcher)
                if linked is not None and linked['bundle_id']:
                    return {**record,'stampRecoveryState':'AWAITING_STAMP_RECONCILIATION',
                        'stampProgress':{**record['stampProgress'],'state':'RECONCILING','resumeAvailable':False}}
        if settings.network=='mainnet' and record.get('status')=='evm_confirmed' and verified.auth_type=='chia_bls':
            from . import sage_recovery as sage
            with service.ledger._lock:
                row=sage.row_for(service.ledger._conn,launcher)
                if row is not None:
                    now=int(service.clock())
                    possible=(service.authority is not None and now<min(row['valid_until'],service.authority.expires_at,verified.expires_at)
                        and (row['state']=='eligible' or
                        (row['state']=='offered' and row['expires']>now and row['session_digest']==sage.digest(verified.session_id))))
                    return {**record,'sageRecovery':'review' if possible else 'hold'}
        if saved_stamp_recovery_available(service,settings,launcher,record,verified):
            return {**record,'stampRecoveryAvailable':True}
        return record
    except Exception as exc:raise failure(exc) from exc


@router.post('/enrollments/{launcher}')
async def reserve(launcher:Identity,body:CurrentGeneration,request:Request,response:Response,settings:Configured):
    mutation(request,settings,body);response.headers['Cache-Control']='no-store'
    try:
        service=runtime(request,settings);verified=await observed_owner(request,settings,launcher)
        await require_issuer(service,settings)
        if service.authority is None:raise ValueError('CURRENT_ID_NOT_AUTHORIZED')
        service.authority.require_live(service.profile(),int(service.clock()))
        return await service.reserve(launcher,verified)
    except Exception as exc:raise failure(exc) from exc


@router.post('/enrollments/{launcher}/proof')
async def proof(launcher:Identity,body:ProofBody,request:Request,response:Response,settings:Configured):
    mutation(request,settings,body);response.headers['Cache-Control']='no-store'
    try:
        service=runtime(request,settings);await observed_owner(request,settings,launcher)
        existing=service.cached(launcher)
        if existing is not None and existing.get('receipt') is not None:
            receipt=existing['receipt']
            fields=('vaultLauncherId','policyVersion','identityAttestRoot','attestationLeafHash','attestationProof',
                'bridgePolicyHash','bridgeParentId','bridgeAmount','bridgeCoinId','bridgeMessage','validatorMessage','evmTxHash')
            values=body.model_dump()
            if any(values[key]!=receipt.get(key) for key in fields):raise ValueError('CURRENT_ID_PROOF_CHANGED')
            return existing
        await require_issuer(service,settings)
        reads,_=await service.request_reads(launcher,transaction_hash=body.evmTxHash)
        from .zkpassport_enrollments import record_evm_proof
        with current_identity_request(settings,reads.profile,launcher,service.customers,runtime=reads,
                clock=service.clock,require_fresh=False):
            return await run_in_threadpool(record_evm_proof,launcher,
                RecordProofRequest.model_validate(body.model_dump(exclude={'generation_id'})),request)
    except Exception as exc:raise failure(exc) from exc


@router.post('/enrollments/{launcher}/relay/challenge')
async def relay_challenge(launcher:Identity,body:ChallengeBody,request:Request,response:Response,settings:Configured):
    mutation(request,settings,body);response.headers['Cache-Control']='no-store'
    try:
        service=runtime(request,settings);await observed_owner(request,settings,launcher)
        await require_issuer(service,settings)
        reads,_=await service.request_reads(launcher,include_event=False)
        from .zkpassport_enrollments import create_bls_relay_challenge
        with current_identity_request(settings,reads.profile,launcher,service.customers,runtime=reads,clock=service.clock):
            return await run_in_threadpool(create_bls_relay_challenge,launcher,RelayChallengeRequest(data=body.data),request)
    except Exception as exc:raise failure(exc) from exc


@router.post('/enrollments/{launcher}/stamp/prepare')
async def stamp_prepare(launcher:Identity,body:PrepareBody,request:Request,response:Response,settings:Configured):
    mutation(request,settings,body);response.headers['Cache-Control']='no-store'
    try:
        service=runtime(request,settings);verified=await observed_owner(request,settings,launcher)
        await require_issuer(service,settings)
        reads,native=await service.request_reads(launcher)
        from .zkpassport_enrollments import prepare_chia_stamp
        from . import sage_recovery as sage
        if body.sageResume:
            sage.require(settings.network=='mainnet' and verified.auth_type=='chia_bls')
            with service.ledger._lock:
                sage.require(sage.row_for(service.ledger._conn,launcher) is not None)
            ctx=await sage.preflight(service,launcher,verified,reads,native)
        elif settings.network=='mainnet' and verified.auth_type=='chia_bls':
            with service.ledger._lock:
                sage.require(sage.row_for(service.ledger._conn,launcher) is None)
        with current_identity_request(settings,reads.profile,launcher,service.customers,runtime=reads,clock=service.clock) as scope:
            reads.require_stamp(scope)
            if body.sageResume:
                now=int(service.clock())
                if body.confirmation is None:
                    return {'sageConfirmation':sage.challenge(service.ledger,ctx,now)}
                ticket=sage.review(service.ledger,ctx,body.confirmation,now)
                from .zkpassport_enrollments import _prepare_stamp
                prepared=await run_in_threadpool(_prepare_stamp,launcher,request,_sage_time=now)
                return {'prepared':prepared,'recoveryTicket':ticket}
            if body.confirmation is not None:
                raise ValueError('CURRENT_ID_RECOVERY_HELD')
            return await run_in_threadpool(prepare_chia_stamp,launcher,request)
    except Exception as exc:raise failure(exc) from exc


@router.post('/enrollments/{launcher}/stamp/submit')
async def stamp_submit(launcher:Identity,body:StampBody,request:Request,response:Response,settings:Configured):
    mutation(request,settings,body);response.headers['Cache-Control']='no-store'
    try:
        service=runtime(request,settings);verified=await observed_owner(request,settings,launcher)
        reads,native=await service.request_reads(launcher)
        from . import sage_recovery as sage
        if settings.network=='mainnet' and verified.auth_type=='chia_bls':
            with service.ledger._lock:
                linked=sage.row_for(service.ledger._conn,launcher)
            sage.require((linked is not None)==(body.recoveryTicket is not None))
        else:
            sage.require(body.recoveryTicket is None)
        if native.identity_verified:
            record=await service.sync(launcher)
            return {'enrollment':record,'spendBundleId':record.receipt.chiaSpendBundleId,
                'expectedVaultCoinId':record.receipt.chiaStampCoinId}
        await require_issuer(service,settings)
        from .zkpassport_enrollments import submit_evm_chia_stamp
        if body.recoveryTicket is not None:
            ctx=await sage.preflight(service,launcher,verified,reads,native)
        with current_identity_request(settings,reads.profile,launcher,service.customers,runtime=reads,clock=service.clock) as scope:
            reads.require_stamp(scope)
            if body.recoveryTicket is not None:
                with service.ledger._lock:
                    row,_=sage.inspect(service.ledger._conn,ctx,int(service.clock()))
                    sage.authorize(row,ctx,body.recoveryTicket,int(service.clock()))
                sage.require(body.currentTimestamp==row['prepared'])
                req=SubmitChiaStampRequest(signature=body.signature,currentTimestamp=body.currentTimestamp)
                from .zkpassport_enrollments import _submit_stamp
                return await _submit_stamp(launcher,req,request,_sage_link=(ctx,body.recoveryTicket))
            # z authorization signs the root and input, not the unsigned
            # transaction clock. Refresh that clock before first dispatch;
            # existing durable attempts retain their exact original claim.
            inner=SubmitChiaStampRequest(signature=body.signature,currentTimestamp=int(service.clock()))
            return await submit_evm_chia_stamp(launcher,inner,request)
    except Exception as exc:raise failure(exc) from exc


@router.post('/enrollments/{launcher}/stamp/sync')
async def stamp_sync(launcher:Identity,body:CurrentGeneration,request:Request,response:Response,settings:Configured):
    mutation(request,settings,body);response.headers['Cache-Control']='no-store'
    try:
        service=runtime(request,settings);await observed_owner(request,settings,launcher)
        await service.sync(launcher)
        return {'enrollment':service.cached(launcher)}
    except Exception as exc:raise failure(exc) from exc


@router.post('/enrollments/{launcher}/stamp/recover')
async def stamp_recover(launcher:Identity,body:CurrentGeneration,request:Request,response:Response,settings:Configured):
    """Resume only a saved unbroadcast EVM stamp; disabled without a release flag."""
    mutation(request,settings,body);response.headers['Cache-Control']='no-store'
    if not getattr(settings,'generation_customer_identity_recovery_enabled',False):
        raise HTTPException(503,detail={'code':'CURRENT_ID_RECOVERY_UNAVAILABLE',
            'message':'Your saved check is preserved while recovery is prepared.'})
    try:
        service=runtime(request,settings);await observed_owner(request,settings,launcher)
        reads,native=await service.request_reads(launcher)
        if native.identity_verified:
            record=await service.sync(launcher)
            return {'enrollment':record,'spendBundleId':record.receipt.chiaSpendBundleId,
                'expectedVaultCoinId':record.receipt.chiaStampCoinId}
        await require_issuer(service,settings)
        from .zkpassport_enrollments import submit_evm_chia_stamp
        with current_identity_request(settings,reads.profile,launcher,service.customers,runtime=reads,clock=service.clock) as scope:
            reads.require_stamp(scope)
            return await submit_evm_chia_stamp(launcher,SubmitChiaStampRequest(signature=''),request,recover_retained=True)
    except Exception as exc:raise failure(exc) from exc


async def submit_relay(body,request,response,settings,*,bls):
    mutation(request,settings,body);response.headers['Cache-Control']='no-store'
    try:
        from .enrollment_permit_runtime import decode_enrollment
        if len(body.data)>2_000_000:raise ValueError('CURRENT_ID_PROOF_TOO_LARGE')
        launcher=decode_enrollment(bytes.fromhex(body.data.removeprefix('0x'))).vault
        service=runtime(request,settings);await observed_owner(request,settings,launcher)
        await require_issuer(service,settings)
        reads,_=await service.request_reads(launcher,include_event=False)
        from .zkpassport_relay import relay,relay_bls
        with current_identity_request(settings,reads.profile,launcher,service.customers,runtime=reads,clock=service.clock) as scope:
            reads.require_relay(scope)
            inner=(BlsRelayRequest if bls else RelayRequest).model_validate(body.model_dump(exclude={'generation_id'},by_alias=True))
            return await run_in_threadpool(relay_bls if bls else relay,inner,request)
    except Exception as exc:
        safe=failure(exc)
        # Existing relay clients render detail as text. Keep this boundary
        # readable without returning raw provider errors or proof bytes.
        if isinstance(safe.detail,dict):
            raise HTTPException(safe.status_code,detail=safe.detail['message'],
                headers={'X-Solslot-Error-Code':safe.detail['code']}) from exc
        raise safe from exc


@router.post('/relay')
async def relay(body:EvmRelayBody,request:Request,response:Response,settings:Configured):
    return await submit_relay(body,request,response,settings,bls=False)


@router.post('/relay/bls')
async def relay_bls(body:BlsRelayBody,request:Request,response:Response,settings:Configured):
    return await submit_relay(body,request,response,settings,bls=True)


@router.get('/enrollments/{launcher}/relay/recovery')
async def recovery(launcher:Identity,request:Request,response:Response,settings:Configured):
    response.headers['Cache-Control']='no-store'
    try:
        service=runtime(request,settings);await observed_owner(request,settings,launcher)
        return service.relay_status(launcher)
    except Exception as exc:raise failure(exc) from exc


@router.post('/enrollments/{launcher}/relay/resume')
async def resume(launcher:Identity,body:CurrentGeneration,request:Request,response:Response,settings:Configured):
    mutation(request,settings,body);response.headers['Cache-Control']='no-store'
    try:
        service=runtime(request,settings);await observed_owner(request,settings,launcher)
        await require_issuer(service,settings)
        reads,_=await service.request_reads(launcher,include_event=False)
        from .zkpassport_relay import resume_relay
        with current_identity_request(settings,reads.profile,launcher,service.customers,runtime=reads,clock=service.clock):
            return await run_in_threadpool(resume_relay,launcher,request)
    except Exception as exc:raise failure(exc) from exc
