"""Current-generation private dashboard route, under the owner cookie path."""
import asyncio
import httpx
import sqlite3
import time
from typing import Literal
from pydantic import Field
from .generation_execution import Hash, Model

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from .config import Settings, get_settings
from .credential_auth import VAULT_SESSION_COOKIE, verify_vault_session, vault_session_fingerprint
from .generation_customer_routes import Identity, _runtime
from .generation_deed_swap_scope import require_exchange_scope
from .generation_deed_swap_wallet import BuyerDepositFeeTooLow, BuyerSelection, WalletReturn, wallet_review
from .generation_sponsored_deed_swap import SponsorReviewRequest, SponsorReturn, sponsor_policy, sponsored_wallet_review
from .generation_customer_portfolio import read_current_portfolio, h
from .generation_public_catalog import confirmed_catalog_entry
from .collection_endpoints import get_collection_store
from .collection_store import CollectionStoreError

from .mainnet_registration_provider import registration_chain_scope

# Use this router alone for a holdings-only deployment.
holdings_router = APIRouter(prefix='/customer/vaults', tags=['current-customer-portfolio'])
router = APIRouter(prefix='/customer/vaults', tags=['current-customer-portfolio'])


async def _owner_context(launcher: Identity, request: Request, settings: Settings = Depends(get_settings)):
    # Authenticate before opening metadata stores or making network calls.
    owner = verify_vault_session(settings, request, launcher)
    runtime = _runtime(request, settings)
    try:
        if settings.network == 'mainnet':
            async with registration_chain_scope(runtime.provider):
                if genesis := runtime.genesis_launcher(launcher):
                    # A holdings GET may observe a founder but cannot register one.
                    await runtime.genesis_vaults.observe(runtime,genesis)
                    snapshot = runtime.current_vault_snapshot(launcher)
                else:
                    # Bound both 20-second native checks and waiting for a concurrent refresh.
                    async with asyncio.timeout(40):
                        snapshot = await runtime.observed_registered_snapshot(launcher)
        else:
            snapshot = runtime.current_vault_snapshot(launcher)
        if (snapshot['owner'].lower() != owner.owner_key.lower()
                or snapshot['authType'] != owner.auth_type):
            raise HTTPException(403, detail={'code': 'CURRENT_PORTFOLIO_OWNER_CHANGED'})
        return runtime, snapshot
    except (ValueError, KeyError, OSError, sqlite3.Error) as exc:
        raise HTTPException(503, detail={'code': 'CURRENT_PORTFOLIO_UNAVAILABLE',
            'message': 'Your vault is saved. Current holdings could not be checked.'}) from exc


async def _portfolio_settings(context=Depends(_owner_context), settings: Settings = Depends(get_settings)):
    return settings


@router.get('/{launcher}/journey')
async def current_portfolio(launcher: Identity, request: Request, response: Response,
        context=Depends(_owner_context), settings: Settings = Depends(_portfolio_settings),
        collections=Depends(get_collection_store)):
    return await _read_portfolio(launcher,request,response,context,settings,collections)


async def _mainnet_owner_context(launcher: Identity, request: Request, settings: Settings = Depends(get_settings)):
    headers = {'Cache-Control': 'private, no-store'}
    if settings.network != 'mainnet':
        raise HTTPException(503, detail={'code': 'CURRENT_PORTFOLIO_UNAVAILABLE'}, headers=headers)
    if not request.cookies.get(VAULT_SESSION_COOKIE):
        raise HTTPException(401, detail='A signed-in vault owner is required.', headers=headers)
    try:
        return await _owner_context(launcher, request, settings)
    except HTTPException as exc:
        exc.headers = {**(exc.headers or {}), **headers}
        if exc.status_code == 503:
            exc.headers['Retry-After'] = '30'
        raise
    except (RuntimeError, TimeoutError, httpx.HTTPError) as exc:
        raise HTTPException(503, detail={'code': 'CURRENT_PORTFOLIO_UNAVAILABLE'},
                            headers={**headers, 'Retry-After': '30'}) from exc


@holdings_router.get('/{launcher}/journey')
async def mainnet_portfolio(launcher: Identity, request: Request, response: Response,
        context=Depends(_mainnet_owner_context), settings: Settings = Depends(get_settings)):
    if settings.network!='mainnet':
        raise HTTPException(503, detail={'code':'CURRENT_PORTFOLIO_UNAVAILABLE'},headers={'Cache-Control':'no-store'})
    # A GET never creates a collection DB or opens the administration/treasury dependencies.
    # Only issued deeds that are actually held need the sealed, private read-only collection view.
    collections=getattr(request.app.state,'portfolio_readonly_collections',None)
    return await _read_portfolio(launcher,request,response,context,settings,collections)


async def _read_portfolio(launcher,request,response,context,settings,collections):
    cache = 'private, no-store' if settings.network == 'mainnet' else 'no-store'
    response.headers['Cache-Control'] = cache
    runtime, snapshot = context
    index = runtime.index
    evidence = getattr(index, 'evidence', None)
    if evidence is None:
        raise HTTPException(503, detail={'code': 'CURRENT_PORTFOLIO_UNAVAILABLE'},
                            headers={'Cache-Control': 'no-store', 'Retry-After': '30'})
    reviews = getattr(request.app.state, 'generation_mint_reviews', None)
    journal = getattr(request.app.state, 'generation_operations', None)

    def metadata(edition):
        if (collections is None or reviews is None or journal is None or reviews.generation_id != snapshot['generationId']
                or journal.generation_id != snapshot['generationId']):
            raise ValueError('portfolio public metadata authority is unavailable')
        found = []
        for identifier in reviews.confirmed_collection_ids():
            entry = confirmed_catalog_entry(identifier, collections=collections, reviews=reviews,
                journal=journal, generation=snapshot['generationId'])
            if (entry and entry['mint']['editionHash'] == h(edition.commitment)
                    and entry['metadataRoot'] == h(edition.metadata_root)):
                found.append(entry['canonicalMetadata'])
        if len(found) != 1:
            raise ValueError('portfolio requires one sealed public edition')
        return found[0]

    try:
        async with asyncio.timeout(15):
            async with registration_chain_scope(runtime.provider):
                result = await read_current_portfolio(snapshot=snapshot, evidence=evidence,
                    sgt_bindings=index.anchor.issuance.bindings(), provider=runtime.provider,
                    metadata_for_edition=metadata,expected_network=settings.network)
        # Long reads cannot outlive native authority freshness or a wallet's
        # observed custody. This getter never refreshes a session or signs.
        latest = runtime.current_vault_snapshot(launcher)
        if (latest['vault'] != snapshot['vault'] or latest['owner'] != snapshot['owner']
                or latest['generationId'] != snapshot['generationId']):
            raise ValueError('portfolio owner or native custody changed during read')
        return result
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, TimeoutError,
            sqlite3.Error, CollectionStoreError, httpx.HTTPError) as exc:
        raise HTTPException(503, detail={'code': 'CURRENT_PORTFOLIO_UNAVAILABLE',
            'message': 'Your vault and saved verification are preserved. Holdings could not be checked.'},
            headers={'Cache-Control': cache, 'Retry-After': '30'}) from exc


@router.get('/{launcher}/deed-swaps/{deed}/preview')
async def preview_deed_swap(launcher: Identity, deed: Identity, response: Response, request: Request,
                            context=Depends(_owner_context), settings: Settings=Depends(get_settings),
                            expires: int | None = Query(default=None, alias="expiresAt", gt=0)):
    from chia_rs.sized_bytes import bytes32
    from .generation_deed_swap_reader import read_native_deposit
    from .sols_swaps import _unsigned_protocol_evidence_json
    runtime, snapshot = context
    response.headers['Cache-Control'] = 'no-store'
    permit = require_exchange_scope(settings, request, launcher, deed, new=False)
    if not permit.is_open(time.time()):
        raise HTTPException(503, detail={'code': 'DEED_EXCHANGE_WINDOW_CLOSED'}, headers={'Cache-Control': 'no-store'})
    try:
        async with asyncio.timeout(25):
            options = {} if expires is None else {"quote_expires_at": expires}
            # Keep a new owner review within the host's window as well as the on-chain valuation.
            if permit.ends - int(time.time()) < 600 and expires is None:
                options["quote_expires_at"] = permit.ends
            receipt, candidate = await read_native_deposit(runtime, snapshot, bytes32.from_hexstr(deed), **options)
            permit.check_candidate(candidate)
        latest = runtime.current_vault_snapshot(launcher)
        if latest['owner'] != snapshot['owner'] or latest['vault'] != snapshot['vault'] or latest['generationId'] != snapshot['generationId']:
            raise ValueError('Vault authority changed')
        reserve = candidate.coin_spends[candidate.spend_roles.index('sols_reserve')].coin
        ready = False
        config = getattr(runtime.provider, 'config', None)
        if (snapshot['authType'] == 'chia_bls' and getattr(request.app.state, 'sols_swap_store', None) is not None
                and getattr(config, 'network', None) == 'testnet11' and getattr(config, 'primary_required', False)):
            try:
                require_exchange_scope(settings, request, launcher, deed, new=True)
                ready = receipt.quote_expires_at <= permit.ends
            except HTTPException:
                pass
        sponsor = {}
        if permit.sponsor is not None:
            try:
                owner = _current_swap_owner(launcher, deed, request, runtime, settings, writing=False)
                result = await sponsor_policy(getattr(request.app.state,'generation_swap_sponsor',None),
                                              runtime, owner, permit, candidate)
                sponsor = dict(sponsoredWalletReady=True,sponsorPolicy=result)
            except (ValueError, RuntimeError):
                sponsor = dict(sponsoredWalletReady=False)
        return {**sponsor, 'buyerWalletReady': ready, 'network': 'testnet11', 'generationId': snapshot['generationId'], 'vaultLauncherId': launcher,
                'deedLauncherId': deed, 'operationHash': h(receipt.operation_hash), 'expiresAt': receipt.quote_expires_at,
                'payoutSolsMojos': str(receipt.deed_to_sols_quote.seller_sols_mojos),
                'backingMojos': str(candidate.required_backing_mojos), 'state': 'PREVIEW',
                'walletProof': {'reserveCoinId': h(reserve.name()),
                    'evidence': _unsigned_protocol_evidence_json(candidate, 'testnet11')}}
    except ValueError as exc:
        raise HTTPException(409, detail={'code': 'DEED_SWAP_PREVIEW_CHANGED',
            'message': 'The swap preview changed. Check current availability again.'},headers={'Cache-Control':'no-store'}) from exc
    except (TypeError, KeyError, OSError, RuntimeError, TimeoutError) as exc:
        raise HTTPException(503, detail={'code':'DEED_SWAP_PREVIEW_UNAVAILABLE',
            'message':'The network could not verify this preview. Try again.'},headers={'Cache-Control':'no-store'}) from exc


def _sponsor_grant_hash(permit):
    from .sols_swap_funding import digest
    return digest(permit.sponsor.public()) if permit.sponsor is not None else None


def _current_swap_owner(launcher, deed, request, runtime, settings, *, writing):
    permit = require_exchange_scope(settings, request, launcher, deed, new=writing)
    session = verify_vault_session(settings, request, launcher)
    snapshot = runtime.current_vault_snapshot(launcher)
    if snapshot["owner"].lower() != session.owner_key.lower() or snapshot["authType"] != session.auth_type:
        raise HTTPException(403, detail={"code": "CURRENT_PORTFOLIO_OWNER_CHANGED"})
    return dict(snapshot, vaultSessionFingerprint=vault_session_fingerprint(session.session_id),
                authorizedDeedCoin=permit.custody_coin, exchangeEnds=permit.ends,
                sponsorGrantHash=_sponsor_grant_hash(permit))


async def _buyer_operation(launcher, deed, operation, request, context, settings, *, submit):
    from .chia_provider import ChiaProviderError
    from .generation_customer_routes import _origin
    from .generation_deed_swap_execution import recover_buyer_deposit
    from .protocol_submission import ProtocolSubmissionError
    from .sols_swaps import _swap_lock

    runtime, _ = context
    if submit:
        _origin(request, settings)
    store = getattr(request.app.state, "sols_swap_store", None)
    if store is None:
        raise HTTPException(503, detail={"code": "BUYER_SWAP_STORE_UNAVAILABLE"}, headers={"Cache-Control": "no-store"})

    def authorize():
        return _current_swap_owner(launcher, deed, request, runtime, settings, writing=submit)

    async def recover():
        return await recover_buyer_deposit(
            store=store, provider=runtime.provider, authorize=authorize, launcher=launcher,
            deed=deed, operation=operation, send=submit,
        )

    try:
        if submit:
            async with _swap_lock(request):
                return await recover()
        return await recover()
    except ValueError as exc:
        raise HTTPException(409, detail={"code": "BUYER_SWAP_REVIEW_CHANGED"},
                            headers={"Cache-Control": "no-store"}) from exc
    except (ChiaProviderError, ProtocolSubmissionError, RuntimeError, TimeoutError, sqlite3.Error, OSError) as exc:
        raise HTTPException(503, detail={
            "code": "BUYER_SWAP_RECONCILIATION_REQUIRED",
            "message": "Check the saved transaction before retrying this same operation.",
        }, headers={"Cache-Control": "no-store"}) from exc


@router.get("/{launcher}/deed-swaps/{deed}/operations/{operation}")
async def buyer_swap_status(
    launcher: Identity, deed: Identity, operation: Identity, request: Request, response: Response,
    context=Depends(_owner_context), settings: Settings=Depends(get_settings),
):
    response.headers["Cache-Control"] = "no-store"
    return await _buyer_operation(launcher, deed, operation, request, context, settings, submit=False)


@router.post("/{launcher}/deed-swaps/{deed}/operations/{operation}/submit")
async def submit_retained_buyer_swap(
    launcher: Identity, deed: Identity, operation: Identity, request: Request, response: Response,
    context=Depends(_owner_context), settings: Settings=Depends(get_settings),
):
    response.headers["Cache-Control"] = "no-store"
    return await _buyer_operation(launcher, deed, operation, request, context, settings, submit=True)


async def _buyer_wallet(launcher, deed, operation, request, response, context, settings, *, selection=None, returned=None):
    from .generation_customer_routes import _origin

    writing = selection is not None or returned is not None
    if writing:
        _origin(request, settings)
    runtime, _ = context
    response.headers["Cache-Control"] = "no-store"
    store = getattr(request.app.state, "sols_swap_store", None)
    if store is None:
        raise HTTPException(503, detail={"code": "BUYER_SWAP_STORE_UNAVAILABLE"})

    def authorize():
        snapshot = _current_swap_owner(launcher, deed, request, runtime, settings, writing=writing)
        if not snapshot["vaultSessionFingerprint"]:
            raise HTTPException(403, detail={"code": "BUYER_SWAP_FRESH_SESSION_REQUIRED"})
        return snapshot

    try:
        return await wallet_review(store=store, runtime=runtime, authorize=authorize, deed=deed,
                                   operation=operation, selection=selection, returned=returned)
    except BuyerDepositFeeTooLow as exc:
        raise HTTPException(409, detail={"code": "BUYER_SWAP_FEE_TOO_LOW", "message": str(exc)},
                            headers={"Cache-Control": "no-store"}) from exc
    except (ValueError, TypeError, KeyError, OverflowError) as exc:
        raise HTTPException(409, detail={"code": "BUYER_SWAP_WALLET_REVIEW_CHANGED"},
                            headers={"Cache-Control": "no-store"}) from exc
    except (RuntimeError, TimeoutError, sqlite3.Error, OSError) as exc:
        raise HTTPException(503, detail={"code": "BUYER_SWAP_WALLET_CHECK_UNAVAILABLE"},
                            headers={"Cache-Control": "no-store"}) from exc


@router.post("/{launcher}/deed-swaps/{deed}/operations/{operation}/wallet-review")
async def save_buyer_wallet_review(
    launcher: Identity, deed: Identity, operation: Identity, body: BuyerSelection, request: Request, response: Response,
    context=Depends(_owner_context), settings: Settings=Depends(get_settings),
):
    return await _buyer_wallet(launcher, deed, operation, request, response, context, settings, selection=body)


@router.get("/{launcher}/deed-swaps/{deed}/operations/{operation}/wallet-review")
async def restore_buyer_wallet_review(
    launcher: Identity, deed: Identity, operation: Identity, request: Request, response: Response,
    context=Depends(_owner_context), settings: Settings=Depends(get_settings),
):
    return await _buyer_wallet(launcher, deed, operation, request, response, context, settings)


@router.post("/{launcher}/deed-swaps/{deed}/operations/{operation}/wallet-return")
async def seal_returned_buyer_wallet_review(
    launcher: Identity, deed: Identity, operation: Identity, body: WalletReturn, request: Request, response: Response,
    context=Depends(_owner_context), settings: Settings=Depends(get_settings),
):
    return await _buyer_wallet(launcher, deed, operation, request, response, context, settings, returned=body)

class DepositFeeKeys(Model):
    operation: Hash = Field(alias="operationHash")
    expires_at: int = Field(alias="expiresAt", strict=True, gt=0)
    public_keys: list[str] = Field(alias="publicKeys", min_length=1, max_length=32)
    key_kind: Literal["raw", "synthetic"] = Field(alias="publicKeyKind")


async def _sponsor_review(launcher, deed, operation, request, response, context, settings, *, review=None, returned=None):
    from .generation_customer_routes import _origin
    from .sols_swaps import _swap_lock
    from .protocol_submission import ProtocolSubmissionError

    writing = review is not None or returned is not None
    response.headers['Cache-Control'] = 'no-store'
    if writing:
        _origin(request, settings)
    permit = require_exchange_scope(settings, request, launcher, deed, new=writing)
    runtime, _ = context
    store = getattr(request.app.state, 'sols_swap_store', None)
    if permit.sponsor is None or store is None:
        raise HTTPException(503, detail={'code': 'COMPANY_SWAPS_UNAVAILABLE'},headers={'Cache-Control':'no-store'})
    def authorize():
        return _current_swap_owner(launcher, deed, request, runtime, settings, writing=writing)
    try:
        async with _swap_lock(request):
            return await sponsored_wallet_review(store=store, runtime=runtime, permit=permit, authorize=authorize,
                    service=getattr(request.app.state,'generation_swap_sponsor',None),
                    operation=operation, request=review, returned=returned)
    except (ValueError, TypeError, KeyError, OverflowError, ProtocolSubmissionError) as exc:
        raise HTTPException(409,detail={'code':'SPONSORED_SWAP_REVIEW_CHANGED'},
                            headers={'Cache-Control':'no-store'}) from exc
    except (RuntimeError, TimeoutError, sqlite3.Error, OSError) as exc:
        raise HTTPException(503,detail={'code':'SPONSORED_SWAP_CHECK_UNAVAILABLE'},
                            headers={'Cache-Control':'no-store'}) from exc


@router.post("/{launcher}/deed-swaps/{deed}/operations/{operation}/sponsor-review")
async def prepare_sponsored_swap(launcher: Identity, deed: Identity, operation: Identity, body: SponsorReviewRequest,
    request: Request, response: Response, context=Depends(_owner_context), settings: Settings=Depends(get_settings)):
    return await _sponsor_review(launcher,deed,operation,request,response,context,settings,review=body)


@router.get("/{launcher}/deed-swaps/{deed}/operations/{operation}/sponsor-review")
async def restore_sponsored_swap(launcher: Identity, deed: Identity, operation: Identity, request: Request,
    response: Response, context=Depends(_owner_context), settings: Settings=Depends(get_settings)):
    return await _sponsor_review(launcher,deed,operation,request,response,context,settings)


@router.post("/{launcher}/deed-swaps/{deed}/operations/{operation}/sponsor-return")
async def seal_sponsored_swap(launcher: Identity, deed: Identity, operation: Identity, body: SponsorReturn,
    request: Request, response: Response, context=Depends(_owner_context), settings: Settings=Depends(get_settings)):
    return await _sponsor_review(launcher,deed,operation,request,response,context,settings,returned=body)


@router.post("/{launcher}/deed-swaps/{deed}/fee-coins")
async def current_deposit_fee_coins(
    launcher: Identity, deed: Identity, body: DepositFeeKeys, request: Request, response: Response,
    context=Depends(_owner_context), settings: Settings=Depends(get_settings),
):
    from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import puzzle_for_pk, puzzle_for_synthetic_public_key
    from chia_rs import G1Element
    from chia_rs.sized_bytes import bytes32
    from .generation_deed_swap_reader import read_native_deposit
    from solslot_puzzles.generation_transactions import MAX_NATIVE_COST
    from .buyer_network_fees import buyer_fee_choices
    from .generation_customer_portfolio import _unspent
    from .generation_customer_routes import _origin

    _origin(request, settings)
    runtime, _ = context
    owner = _current_swap_owner(launcher, deed, request, runtime, settings, writing=True)
    provider = runtime.provider
    if (owner["authType"] != "chia_bls" or not owner["vault"]["identityVerified"] or
            provider.config.network != "testnet11" or not provider.config.primary_required):
        raise HTTPException(409, detail={"code": "CURRENT_CHIA_FEE_WALLET_REQUIRED"})
    response.headers["Cache-Control"] = "no-store"
    try:
        if (await provider.get_network_info_primary()).get("network_name") != "testnet11":
            raise ValueError("Wrong fee network")
        receipt, candidate = await read_native_deposit(runtime, owner, bytes32.from_hexstr(deed), quote_expires_at=body.expires_at)
        permit = require_exchange_scope(settings, request, launcher, deed, new=True)
        permit.check_candidate(candidate)
        if body.expires_at > permit.ends:
            raise ValueError("The quote outlasts the one-deed pilot")
        if h(receipt.operation_hash) != body.operation:
            raise ValueError("Refresh the confirmed deposit quote")
        choices = await buyer_fee_choices(provider, cost=int(MAX_NATIVE_COST))
        coins = []
        for raw in dict.fromkeys(body.public_keys):
            if len(raw) != 98 or not raw.startswith("0x") or raw != raw.lower():
                raise ValueError("Invalid fee wallet key")
            key = G1Element.from_bytes(bytes.fromhex(raw[2:]))
            if key == G1Element():
                raise ValueError("Empty fee wallet key")
            puzzle = (puzzle_for_pk(key) if body.key_kind == "raw" else puzzle_for_synthetic_public_key(key)).get_tree_hash()
            for item in await _unspent(provider, puzzle):
                if not 0 < item.coin.amount <= 2**53-1 or item.confirmed_height > choices.peak_height:
                    continue
                coin_id = h(item.coin.name())
                if await provider.primary.get_mempool_items_by_coin_name(coin_id):
                    continue
                coins.append(dict(id=coin_id, puzzleHash=h(puzzle), amount=str(item.coin.amount), publicKey=raw))
                if len(coins) >= 32:
                    break
            if len(coins) >= 32:
                break
        if owner != _current_swap_owner(launcher, deed, request, runtime, settings, writing=True):
            raise ValueError("Fee wallet changed")
        return dict(coins=coins, suggestedFeeMojos=str(max(1, choices.standard_mojos)))
    except (ValueError, RuntimeError, OSError, TimeoutError) as exc:
        raise HTTPException(409, detail={"code": "CURRENT_FEE_WALLET_UNAVAILABLE"}) from exc
