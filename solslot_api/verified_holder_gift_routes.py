"""Mainnet owner-cookie routes for explicit, zero-price, two-owner BLS gifts."""
import asyncio
import sqlite3

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import Field, StrictStr

from .chia_provider import ChiaProviderError
from .config import Settings, get_settings
from .generation_customer_portfolio_routes import _mainnet_owner_context
from .generation_customer_routes import Identity, _origin
from .generation_execution import Model
from .protocol_submission import ProtocolSubmissionError
from .vault_token_chain import TokenUnavailable
from .verified_holder_gift import GiftDesk
from .verified_holder_gift_chain import vault_signer
from .verified_holder_gift_evidence import PurchaseEvidenceUnavailable, FiatDeedRestricted

router = APIRouter(prefix='/customer/vaults', tags=['mainnet-verified-gifts'])
BASE = '/{launcher}/deed-gifts'
PRIVATE = {'Cache-Control':'private, no-store', 'Vary':'Cookie'}


class NewGift(Model):
    recipient: StrictStr = Field(alias='recipientVaultId', pattern=r'^0x[0-9a-f]{64}$')
    deed: StrictStr = Field(alias='deedId', pattern=r'^0x[0-9a-f]{64}$')
    request_key: StrictStr = Field(alias='requestKey', min_length=12, max_length=96, pattern=r'^[a-zA-Z0-9_-]+$')


class GiftSignature(Model):
    signature: StrictStr = Field(alias='aggregateSignature', pattern=r'^0x[0-9a-fA-F]{192}$')


class Empty(Model):
    pass


def enabled(settings):
    return bool(settings.network == 'mainnet' and settings.mainnet_customer_gifts_only
                and settings.verified_holder_gifts_enabled and not settings.alpha_writes_enabled)


async def serve(kind, launcher, req, res, context, settings, operation=None, body=None):
    runtime, snapshot = context
    res.headers.update(PRIVATE)
    desk = getattr(req.app.state, 'verified_holder_gifts', None)
    if (not isinstance(desk, GiftDesk) or desk.chain.runtime is not runtime
            or desk.j.network != 'mainnet' or desk.j.generation != settings.deployment_generation_id):
        raise HTTPException(503, detail={'code':'GIFT_SERVICE_SCOPE_UNAVAILABLE'}, headers=PRIVATE)
    actor = (launcher, snapshot['owner'].lower())

    async def authenticated():
        current, fresh = await _mainnet_owner_context(launcher, req, settings)
        if (current is not runtime or fresh['network'] != 'mainnet'
                or fresh['generationId'] != desk.j.generation or fresh['vault']['vaultLauncherId'] != launcher
                or (launcher, fresh['owner'].lower()) != actor or fresh['authType'] != snapshot['authType']):
            raise PermissionError('The exact gift owner or generation changed.')

    def writable():
        if not enabled(settings):
            raise TokenUnavailable('New gifts are paused. Saved reviews and signed receipts remain available.')
        if snapshot['authType'] != 'chia_bls':
            raise PermissionError('Mainnet gifts currently require a Chia BLS owner.')

    async def execute():
        if req.method == 'POST':
            _origin(req, settings)
            writable()
            await authenticated()
        if kind == 'list':
            state, reason = 'closed', 'New SmartDeed gifts are paused.'
            if enabled(settings):
                state, reason = 'verification_required', 'Both holders need current identity verification and Chia BLS ownership.'
                if snapshot['authType'] == 'chia_bls' and snapshot['vault']['identityVerified']:
                    if '0x'+(await desk.chain.ready()).hex() != desk.j.generation:
                        raise TokenUnavailable('The active gift generation changed.')
                    tip = await desk.chain.vault(launcher)
                    if vault_signer(tip) != actor[1]:
                        raise PermissionError('The native owner changed.')
                    await desk.chain.native_only(None, desk.j.generation)
                    state, reason = 'ready', None
            return dict(network='mainnet', generationId=desk.j.generation, vaultId=launcher,
                available=state=='ready', availability=state, reason=reason,
                supportedAuthTypes=['chia_bls'] if state=='ready' else [], operations=desk.history(actor))
        if kind == 'create':
            return await desk.create(actor, body.recipient, body.deed, body.request_key)
        if kind == 'sign':
            return await desk.answer(operation, actor, body.signature)
        if kind == 'decline':
            return desk.refuse(operation, actor)
        if kind == 'submit':
            return await desk.submit(operation, actor)
        return await desk.status(operation, actor, export=kind=='export', allow_signing=enabled(settings) and kind!='export')

    try:
        locks = getattr(req.app.state, 'verified_gift_mutations', None)
        if locks is None:
            locks = req.app.state.verified_gift_mutations = tuple(asyncio.Lock() for _ in range(64))
        async with asyncio.timeout(60):
            if req.method == 'POST':
                async with locks[int((operation or launcher)[-8:], 16) % len(locks)]:
                    result = await execute()
            else:
                result = await execute()
            await authenticated()
            return result
    except (TokenUnavailable, PurchaseEvidenceUnavailable) as exc:
        raise HTTPException(503, detail={'code':getattr(exc, 'code', 'GIFT_NATIVE_CHECK_UNAVAILABLE'),
            'message':str(exc)}, headers={**PRIVATE, 'Retry-After':'10'}) from exc
    except FiatDeedRestricted as exc:
        raise HTTPException(409, detail={'code':exc.code, 'message':str(exc)}, headers=PRIVATE) from exc
    except PermissionError as exc:
        raise HTTPException(403, detail={'code':'GIFT_OWNER_REQUIRED', 'message':str(exc)}, headers=PRIVATE) from exc
    except KeyError as exc:
        raise HTTPException(503, detail={'code':'GIFT_EVIDENCE_INCOMPLETE'}, headers=PRIVATE) from exc
    except LookupError as exc:
        raise HTTPException(404, detail={'code':'GIFT_NOT_FOUND'}, headers=PRIVATE) from exc
    except (ValueError, TypeError, ProtocolSubmissionError) as exc:
        raise HTTPException(409, detail={'code':'GIFT_REVIEW_CHANGED', 'message':str(exc)}, headers=PRIVATE) from exc
    except (TimeoutError, OSError, RuntimeError, sqlite3.Error, ChiaProviderError) as exc:
        raise HTTPException(503, detail={'code':'GIFT_CHECK_UNAVAILABLE',
            'message':'The network check did not finish. Your original gift and wallet replies are retained.'},
            headers={**PRIVATE, 'Retry-After':'10'}) from exc


@router.get(BASE)
async def history(launcher: Identity, request: Request, response: Response,
        context=Depends(_mainnet_owner_context), settings: Settings=Depends(get_settings)):
    return await serve('list', launcher, request, response, context, settings)


@router.post(BASE)
async def create(launcher: Identity, body: NewGift, request: Request, response: Response,
        context=Depends(_mainnet_owner_context), settings: Settings=Depends(get_settings)):
    return await serve('create', launcher, request, response, context, settings, body=body)


@router.get(BASE+'/{operation}')
async def status(launcher: Identity, operation: Identity, request: Request, response: Response,
        context=Depends(_mainnet_owner_context), settings: Settings=Depends(get_settings)):
    return await serve('status', launcher, request, response, context, settings, operation)


@router.get(BASE+'/{operation}/export')
async def export(launcher: Identity, operation: Identity, request: Request, response: Response,
        context=Depends(_mainnet_owner_context), settings: Settings=Depends(get_settings)):
    return await serve('export', launcher, request, response, context, settings, operation)


@router.post(BASE+'/{operation}/signatures')
async def sign(launcher: Identity, operation: Identity, body: GiftSignature, request: Request, response: Response,
        context=Depends(_mainnet_owner_context), settings: Settings=Depends(get_settings)):
    return await serve('sign', launcher, request, response, context, settings, operation, body)


@router.post(BASE+'/{operation}/decline')
async def decline(launcher: Identity, operation: Identity, body: Empty, request: Request, response: Response,
        context=Depends(_mainnet_owner_context), settings: Settings=Depends(get_settings)):
    return await serve('decline', launcher, request, response, context, settings, operation)


@router.post(BASE+'/{operation}/submit')
async def submit(launcher: Identity, operation: Identity, body: Empty, request: Request, response: Response,
        context=Depends(_mainnet_owner_context), settings: Settings=Depends(get_settings)):
    return await serve('submit', launcher, request, response, context, settings, operation)
