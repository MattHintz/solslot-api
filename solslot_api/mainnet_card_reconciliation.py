"""Post-genesis Stripe notifications for existing card orders. No HTTP purchase, refund or signing route."""
import asyncio
from contextlib import asynccontextmanager, contextmanager, suppress
from pathlib import Path
import logging
import sqlite3
import time

from starlette.responses import JSONResponse

from .generation_admission import GenerationAdmission, initialize_handoff
from .generation_storage import _payment_role, generation_path
from .public_artifact import PublicArtifactMissing

log = logging.getLogger(__name__)


def journal_roles(s):
    opts = [generation_path(v, s.deployment_generation_id)
            for v in (s.payment_purchase_db_path, s.stripe_delivery_db_path)]
    orders, delivery = map(Path, opts)
    if (not orders.is_absolute() or not delivery.is_absolute() or orders.parent != delivery.parent
            or orders.parent.parent.parent.name != 'stripe-card-mainnet'
            or (orders.name, delivery.name) != ('orders.sqlite3', 'delivery.sqlite3')):
        raise ValueError('Separate mainnet card directory and journal names required')
    roles = {str(orders): 'orders', str(delivery): 'kos-delivery',
             str(orders.with_name('funding.sqlite3')): 'fee-allocation'}
    if getattr(s,'mainnet_card_hosted_checkout_only',False):
        roles={str(orders):'orders'}
    elif getattr(s,'mainnet_card_buyer_intake_only',False):
        roles={str(orders):'orders',str(orders.with_name('buyer-session.sqlite3')):'buyer-session'}
    if any(Path(p).resolve() != Path(p) for p in roles):
        raise ValueError('Payment journal paths cannot use symlinks or traverse parents')
    return roles


def validate_profile(s):
    from .mainnet_card_validator_reader import MainnetCardReaderProfile
    if (s.network != 'mainnet' or s.stripe_mode != 'live' or not s.mainnet_card_reconciliation_only
            or s.mainnet_founder_enrollment_only or s.mainnet_confirmed_admin_only or s.api_docs_enabled
            or s.runtime_environment not in ('production','test')
            or s.stripe_api_url != 'https://api.stripe.com' or not s.chia_primary_required
            or not s.chia_primary_url or not s.chia_primary_url.startswith('https://')
            or not all(v and Path(v).is_absolute() for v in (
                s.chia_primary_ca_cert_path,s.chia_primary_client_cert_path,s.chia_primary_client_key_path,
                s.generation_chain_anchor_path,s.generation_preparation_path,s.payment_purchase_db_path,s.stripe_delivery_db_path))
            or s.allowed_origins() or not s.security_headers_enabled or not s.hsts_enabled
            or s.zkpassport_validator_threshold != 2 or len(s.admin_jwt_secret or '') < 32
            or s.vault_card_fee_seed_file or s.faucet_seed_hex or s.faucet_mnemonic or s.faucet_master_sk_hex
            or s.launch_owner_claim_token or s.generation_customer_purchase_fee_signer_key_path):
        raise ValueError('Mainnet card reconciliation requires a dedicated live read profile and authenticated primary')
    if s.mainnet_card_owner_receipts_enabled and (len(s.vault_session_jwt_secret or '') < 32
            or s.vault_session_jwt_secret == s.admin_jwt_secret):
        raise ValueError('Owner receipt reads require a separate production buyer session credential')
    if any(k.endswith('_enabled') and getattr(s,k) for k in type(s).model_fields
           if k not in {'security_headers_enabled','hsts_enabled','admin_operation_approvals_enabled','protocol_fee_native_admission_enabled','mainnet_card_owner_receipts_enabled'}):
        raise ValueError('Card reconciliation cannot enable customer checkout or another capability')
    if s.mainnet_card_refund_only:
        from .mainnet_card_validator_reader import _pinned_hash
        if (s.mainnet_card_buyer_intake_only or s.mainnet_card_hosted_checkout_only or s.mainnet_card_owner_receipts_enabled
                or s.vault_card_webhook_key_file or not _pinned_hash(s.vault_card_release_sha256)
                or not all(v and Path(v).is_absolute() for v in (s.vault_card_release_file,s.stripe_restricted_key_file))):
            raise ValueError('Private mainnet card refund requires a separate original release and no HTTP routes')
        MainnetCardReaderProfile(s.stripe_account_id,s.deployment_generation_id,s.generation_chain_anchor_hash,Path(s.stripe_restricted_key_file))
    elif s.mainnet_card_hosted_checkout_only:
        import re
        from .mainnet_card_validator_reader import _pinned_hash
        if (s.mainnet_card_buyer_intake_only or not s.mainnet_card_owner_receipts_enabled
                or s.generation_customer_public_origin!='https://solslot.com' or s.vault_card_webhook_key_file
                or not _pinned_hash(s.vault_card_release_sha256) or not s.vault_card_release_file
                or not Path(s.vault_card_release_file).is_absolute() or not s.stripe_restricted_key_file
                or not re.fullmatch(r'we_[A-Za-z0-9]+',s.mainnet_card_stripe_destination_id)):
            raise ValueError('Hosted checkout requires private, separate production scope and Stripe destination')
        MainnetCardReaderProfile(s.stripe_account_id,s.deployment_generation_id,s.generation_chain_anchor_hash,Path(s.stripe_restricted_key_file))
    elif s.mainnet_card_buyer_intake_only:
        from .mainnet_card_validator_reader import _pinned_hash
        if (not s.mainnet_card_owner_receipts_enabled or s.generation_customer_public_origin!='https://solslot.com'
                or s.vault_card_webhook_key_file or s.stripe_restricted_key_file or not _pinned_hash(s.vault_card_release_sha256)
                or not s.vault_card_release_file or not Path(s.vault_card_release_file).is_absolute()):
            raise ValueError('Buyer intent service requires a pinned scope and no Stripe credentials')
    else:
        if not all(k and Path(k).is_absolute() for k in (s.vault_card_webhook_key_file,s.stripe_restricted_key_file)):
            raise ValueError('Private Stripe credential paths required')
        MainnetCardReaderProfile(s.stripe_account_id,s.deployment_generation_id,
                                 s.generation_chain_anchor_hash,Path(s.stripe_restricted_key_file))
    journal_roles(s)


@contextmanager
def journals(s, admission):
    if (not isinstance(admission, GenerationAdmission) or admission.settings is not s or admission.evidence is None
            or not s.mainnet_card_reconciliation_only or s.network != 'mainnet'):
        raise PublicArtifactMissing('Confirmed mainnet payment authority is unavailable')
    with admission.request_context():
        token = _payment_role.set((journal_roles(s),admission))
        try:
            yield
        finally:
            _payment_role.reset(token)


class PaidCardRoutes:
    def __init__(self,app): self.app=app

    async def __call__(self,scope,receive,send):
        if scope['type']=='websocket':
            return await send({'type':'websocket.close','code':1008})
        if scope['type']!='http':
            return await self.app(scope,receive,send)
        from .mainnet_card_receipts import PATH, PRIVATE, saved_receipt
        from starlette.requests import Request
        state=scope['app'].state
        from .mainnet_card_buyer_request import PATH as BUYER, buyer_request
        if state.settings.mainnet_card_refund_only:
            return await JSONResponse({'detail':'No public refund endpoint.'},status_code=404)(scope,receive,send)
        intake=state.settings.mainnet_card_buyer_intake_only
        from .mainnet_card_hosted_checkout import PATH as HOSTED, hosted_request
        hosted=state.settings.mainnet_card_hosted_checkout_only
        pay=hosted and scope['method'] in ('GET','POST') and HOSTED.fullmatch(scope['path'])
        match=intake and scope['method'] in ('GET','POST') and BUYER.fullmatch(scope['path'])
        from .mainnet_buyer_login import LOGIN, PROFILE, buyer_login
        auth=intake and ((scope['method']=='POST' and LOGIN.fullmatch(scope['path'])) or (scope['method']=='GET' and scope['path']==PROFILE))
        read=(not (intake or hosted) and scope['method']=='GET' and state.settings.mainnet_card_owner_receipts_enabled and PATH.fullmatch(scope['path']))
        if not pay and not read and not match and not auth and (intake or hosted or (scope['method'],scope['path']) != ('POST','/stripe/vault-card/webhook')):
            return await JSONResponse({'detail':'Unavailable on this payment service.'},status_code=404)(scope,receive,send)
        try:
            with journals(state.settings,getattr(state,'generation_admission',None)):
                if pay:
                    response=await hosted_request(Request(scope,receive),state.settings,*pay.groups())
                    return await response(scope,receive,send)
                if auth:
                    response=await buyer_login(Request(scope,receive),state.settings)
                    return await response(scope,receive,send)
                if match:
                    response=await buyer_request(Request(scope,receive),state.settings,*match.groups())
                    return await response(scope,receive,send)
                if read:
                    response=await saved_receipt(Request(scope,receive),state.settings,*read.groups())
                    return await response(scope,receive,send)
                return await self.app(scope,receive,send)
        except PublicArtifactMissing:
            return await JSONResponse({'detail':'Checking the confirmed mainnet launch.'},status_code=503,headers=PRIVATE if read or match or auth or pay else None)(scope,receive,send)


async def poll_once(app, s):
    from .vault_card_events import CardInbox, advance, EvidenceMismatch
    with journals(s,app.state.generation_admission):
        inbox=CardInbox(s.payment_purchase_db_path)
        row=inbox.claim(int(time.time()))
        if row is None:
            # A running callback receiver that can read the generation-bound inbox
            # refreshes this observation. An enabled unit alone cannot make checkout ready.
            if s.runtime_environment in ('production','test'):
                from .mainnet_card_hosted_checkout import mark_receiver_ready
                mark_receiver_ready(s,inbox,int(time.time()))
            return False
        try:
            async with asyncio.timeout(90):
                state=await advance(app,s,inbox,row,int(time.time()))
        except EvidenceMismatch as exc:
            inbox.finish(row,'REVIEW',str(exc))
        except Exception as exc:
            inbox.finish(row,'PENDING',type(exc).__name__)
        else:
            inbox.finish(row,state)
        return True


async def run(app, s):
    while True:
        try:
            if await poll_once(app,s): continue
        except (PublicArtifactMissing,sqlite3.Error):
            log.warning('Card reconciliation waiting for confirmed generation or journals')
        await asyncio.sleep(2)


@asynccontextmanager
async def activate(app, s, provider):
    from .vault_card_events import CardInbox, signing_key
    from .vault_card_store import VaultCardStore
    from .vault_card_provider import VaultCardProvider
    from solslot_puzzles.generation_mint import GenerationMint
    from solslot_puzzles.payment_artifacts_v3 import STRIPE_PAYMENT_PROVIDER_ID
    from .validator_quorum import configured_validator_pubkeys
    from .protocol_funding_store import ProtocolFundingStore

    validate_profile(s)
    admission=await initialize_handoff(s,provider)
    mints = [c for c in admission.anchor.economic_components if isinstance(c, GenerationMint)]
    if (len(mints) != 1 or mints[0].validator_pubkeys != configured_validator_pubkeys(s)
            or mints[0].provider_id != STRIPE_PAYMENT_PROVIDER_ID):
        raise ValueError('Payment validators differ from the confirmed generation')
    intake=s.mainnet_card_buyer_intake_only
    hosted=s.mainnet_card_hosted_checkout_only
    refund=s.mainnet_card_refund_only
    if intake or hosted or refund:
        from .vault_card_native import VaultCardNative
        app.state.mainnet_card_intake=VaultCardNative.configured(s)
        if hosted:
            from .mainnet_card_hosted_checkout import live_provider
            await live_provider(s).account()
        elif refund:
            from .mainnet_card_refunds import RefundProvider
            await RefundProvider(s).account()
    else:
        signing_key(s.vault_card_webhook_key_file)
        await VaultCardProvider(s).account()
    app.state.generation_admission=admission
    jobs=[]
    funding=sessions=None
    try:
        with journals(s,admission):
            path=Path(s.payment_purchase_db_path)
            path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            VaultCardStore(str(path))
            if intake:
                from .credential_ledger import CredentialLedger
                sessions=CredentialLedger(path.with_name('buyer-session.sqlite3'),generation_id=s.deployment_generation_id,network='mainnet',mainnet_buyer_sessions=True)
                app.state.mainnet_buyer_sessions=sessions
            elif not hosted:
                CardInbox(str(path))
                funding=ProtocolFundingStore(str(path.with_name('funding.sqlite3')))
                app.state.mainnet_card_funding=funding
        if s.mainnet_card_owner_receipts_enabled:
            from .mainnet_card_receipts import ReceiptCustody
            app.state.mainnet_receipt_custody=ReceiptCustody(s,admission)
        jobs=[asyncio.create_task(admission.run())]
        if refund:
            from .mainnet_card_refunds import run_refunds
            jobs.append(asyncio.create_task(run_refunds(app,s)))
        elif not (intake or hosted): jobs.append(asyncio.create_task(run(app,s)))
        yield
    finally:
        for task in jobs: task.cancel()
        for task in jobs:
            with suppress(asyncio.CancelledError): await task
        if sessions: sessions.close()
        app.state.mainnet_buyer_sessions=None
        if funding: funding.close()
        app.state.mainnet_card_intake=None
        app.state.mainnet_receipt_custody=None
        app.state.mainnet_card_funding=None
        app.state.generation_admission=None
