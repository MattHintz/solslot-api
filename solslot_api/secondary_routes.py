"""Prospective paid verified resale. No default service, treasury or deployment enablement."""

import sqlite3
from typing import Annotated, Literal
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from .config import get_settings
from .generation_customer_routes import Identity, _origin
from pathlib import Path
from .credential_auth import verify_vault_session
from .launch_gates import require_operation_gate
from .chia_provider import ChiaProviderError
from .verified_peer_purchase_evidence import FiatDeedRestricted, PurchaseEvidenceUnavailable, configured_journals


def configure_market(settings, runtime):
    if runtime is None or settings.network != 'testnet11':
        return None
    path = Path(settings.admin_db_path)
    path = path.with_name(path.name + '.secondary.sqlite3')
    # Previously signed receipts remain accessible while new transactions are closed.
    if not settings.secondary_resale_enabled and not path.is_file():
        return None
    from .secondary_journal import Market
    from .secondary_chain import SecondaryChain
    return Market(path, SecondaryChain(runtime, configured_journals(settings)))


def check_open(settings):
    if settings.network != 'testnet11' or not settings.secondary_resale_enabled or not settings.alpha_writes_enabled:
        raise HTTPException(503, 'New verified resales are closed.')
    require_operation_gate(settings, 'purchases')


async def _owner_context(launcher: Identity, request: Request, settings=Depends(get_settings)):
    session = verify_vault_session(settings, request, launcher)
    if session.auth_type != 'chia_bls' or session.network != 'testnet11':
        raise HTTPException(403, 'Use the enrolled Chia holder wallet.')
    if request.method == 'POST':
        # The global write/launch gates still govern any outbound transaction.
        # The feature switch below stops sales; a previously opened listing can
        # still be cancelled by its owner under those same operating gates.
        if settings.network != "testnet11" or not settings.alpha_writes_enabled:
            raise HTTPException(503, "Verified resale writes are closed.")
        require_operation_gate(settings, "purchases")
    market = service(request)
    from .secondary_chain import h
    from solslot_puzzles.holder_resale import vault_fields
    async def snapshot():
        if h(await market.chain.ready()) != settings.deployment_generation_id:
            raise ValueError('The active verified-sale generation changed.')
        v = await market.chain.vault(launcher)
        if h(v.launcher_id) != launcher or h(vault_fields(v)[1].as_atom()) != session.owner_key:
            raise PermissionError('Verified wallet owner changed.')
        return dict(network='testnet11', authType='chia_bls', ownerPublicKey=session.owner_key,
                    generationId=settings.deployment_generation_id, vault=dict(vaultLauncherId=launcher,
                    currentCoinId=h(v.coin.name()), identityVerified=True))
    # Authorize read-only private receipts with the canonical vault session even if a
    # node is temporarily down. Mutations re-read the native singleton and its stamp.
    if request.method == 'GET':
        return market, dict(network=session.network, authType=session.auth_type, ownerPublicKey=session.owner_key,
           generationId=settings.deployment_generation_id, vault=dict(vaultLauncherId=launcher))
    return market, await run(snapshot())

ZERO = {k: False for k in ("list", "publish", "take", "cancel")}
router = APIRouter(tags=["verified-secondary-market"])


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


HexID = Annotated[str, Field(pattern=r"^0x[0-9a-f]{64}$")]


class New(Strict):
    deed_id: HexID
    asset: Literal["TXCH"]
    payout_puzzle_hash: HexID | None = None
    price_mojos: str = Field(pattern=r"^[1-9][0-9]{0,19}$")
    expires_at: int = Field(gt=0, le=2**63 - 1)


class Action(Strict):
    action: Literal["publish", "take", "cancel"]
    fee_mojos: str = Field(default="0", pattern=r"^(0|[1-9][0-9]{0,18})$")


class WalletReply(Strict):
    aggregate_signature: str | None = Field(default=None,pattern=r"^0x[0-9a-fA-F]{192}$")
    offer: str | None = Field(default=None, max_length=4_000_002)


class Return(Strict):
    review_id: HexID
    wallet_reply: WalletReply


def service(r):
    market = getattr(r.app.state, "secondary_market", None)
    if market is None:
        raise HTTPException(503, "Verified resale is unavailable on this generation.")
    from .secondary_journal import Market

    if not isinstance(market, Market):
        raise HTTPException(503, "Verified resale is unavailable on this generation.")
    return market


def eligibility_error(e):
    return HTTPException(409 if isinstance(e, FiatDeedRestricted) else 503, detail={"code":e.code,"message":str(e)})


async def run(func):
    try:
        return await func
    except (FiatDeedRestricted, PurchaseEvidenceUnavailable) as e:
        raise eligibility_error(e) from e
    except PermissionError as e:
        raise HTTPException(403, str(e)) from e
    except KeyError as e:
        raise HTTPException(404, "The saved listing or review is unavailable.") from e
    except ValueError as e:
        raise HTTPException(409, str(e)) from e
    except (OSError, RuntimeError, TimeoutError, sqlite3.Error, ChiaProviderError) as e:
        raise HTTPException(
            503, "The sale status could not be checked. Keep your receipt."
        ) from e


@router.get("/secondary/listings")
async def public_book(request: Request, response: Response, settings=Depends(get_settings)):
    response.headers["Cache-Control"] = "no-store"
    try:
        check_open(settings)
    except HTTPException as exc:
        if exc.status_code != 503:
            raise
        return {"listings": [], "capabilities": dict(ZERO), "availability": "closed"}
    if getattr(request.app.state, "secondary_market", None) is None:
        return {"listings": [], "capabilities": dict(ZERO), "availability": "closed"}
    return await run(service(request).book())


@router.get("/secondary/listings/{listing_id}")
async def public_listing(listing_id: Identity, request: Request, response: Response, settings=Depends(get_settings)):
    response.headers["Cache-Control"] = "no-store"
    market = service(request)
    try:
        check_open(settings)
    except HTTPException as exc:
        if exc.status_code != 503: raise
        # A historic on-chain receipt stays readable even when sales are closed.
        try: closed = market.row(listing_id)["status"] in ("DRAFT","OPEN")
        except KeyError: closed = True
        if closed: raise HTTPException(404, "The saved listing or review is unavailable.")
    return await run(market.detail(listing_id))


def owner(launcher, context):
    _, s = context
    if (
        s["vault"]["vaultLauncherId"] != launcher
        or s["authType"] != "chia_bls"
        or s["network"] != "testnet11"
    ):
        raise HTTPException(403, "Use the authenticated owner of this Testnet vault.")
    return s


@router.post("/customer/vaults/{launcher}/secondary/listings")
async def create(
    launcher: Identity,
    body: New,
    request: Request,
    response: Response,
    context=Depends(_owner_context),
    settings=Depends(get_settings),
):
    response.headers["Cache-Control"] = "no-store"
    _origin(request, settings)
    check_open(settings)
    return await run(
        service(request).create(owner(launcher, context), **body.model_dump())
    )


@router.get("/customer/vaults/{launcher}/secondary/listings")
def private_book(launcher: Identity, request: Request, response: Response, context=Depends(_owner_context)):
    response.headers["Cache-Control"] = "private, no-store"
    snap = owner(launcher, context)
    # Historical rows stay readable through an outage; this read opens no orders.
    try:
        return service(request).history(launcher, snap["generationId"])
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
        raise HTTPException(503, "Your saved sale history is temporarily unavailable.") from exc


@router.get("/customer/vaults/{launcher}/secondary/listings/{listing_id}")
async def private_detail(
    launcher: Identity,
    listing_id: Identity,
    request: Request,
    response: Response,
    context=Depends(_owner_context),
    settings=Depends(get_settings),
):
    response.headers["Cache-Control"] = "private, no-store"
    owner(launcher, context)
    result = await run(service(request).detail(listing_id, launcher))
    if result["seller_vault"] == launcher:
        try:
            if settings.network != "testnet11" or not settings.alpha_writes_enabled: raise HTTPException(503)
            require_operation_gate(settings, "purchases")
            if result["status"] in ("DRAFT","OPEN"): result["canCancelOpen"] = True
        except HTTPException:
            result.pop("canCancelExpiredTake",None)
    return result


@router.post("/customer/vaults/{launcher}/secondary/listings/{listing_id}/review")
async def review(
    launcher: Identity,
    listing_id: Identity,
    body: Action,
    request: Request,
    response: Response,
    context=Depends(_owner_context),
    settings=Depends(get_settings),
):
    response.headers["Cache-Control"] = "no-store"
    _origin(request, settings)
    if body.action != "cancel": check_open(settings)
    return await run(
        service(request).review(
            owner(launcher, context), listing_id, body.action, int(body.fee_mojos)
        )
    )


@router.post("/customer/vaults/{launcher}/secondary/listings/{listing_id}/resume")
async def resume(
    launcher: Identity,
    listing_id: Identity,
    request: Request,
    response: Response,
    context=Depends(_owner_context),
    settings=Depends(get_settings),
):
    response.headers["Cache-Control"] = "no-store"
    _origin(request, settings)
    return await run(service(request).resume_signed(owner(launcher, context), listing_id, sales_enabled=settings.secondary_resale_enabled))


@router.post("/customer/vaults/{launcher}/secondary/listings/{listing_id}/{action}")
async def finish(
    launcher: Identity,
    listing_id: Identity,
    action: Literal["publish", "take", "cancel"],
    body: Return,
    request: Request,
    response: Response,
    context=Depends(_owner_context),
    settings=Depends(get_settings),
):
    response.headers["Cache-Control"] = "no-store"
    _origin(request, settings)
    return await run(
        service(request).submit(
            owner(launcher, context),
            listing_id,
            action,
            body.review_id,
            body.wallet_reply.model_dump(exclude_none=True),
            sales_enabled=settings.secondary_resale_enabled,
        )
    )


@router.get("/customer/vaults/{launcher}/secondary/listings/{listing_id}/export")
async def portable(launcher:Identity,listing_id:Identity,request:Request,response:Response,context=Depends(_owner_context),settings=Depends(get_settings)):
    response.headers["Cache-Control"]="no-store"
    snap=owner(launcher,context)
    try:
        check_open(settings)
        new_sales = True
    except HTTPException as exc:
        if exc.status_code != 503: raise
        new_sales = False
    try:return service(request).portable(snap,listing_id,new_sales=new_sales)
    except (FiatDeedRestricted, PurchaseEvidenceUnavailable) as exc:raise eligibility_error(exc) from exc
    except PermissionError as exc:raise HTTPException(403,str(exc)) from exc
    except (KeyError,ValueError) as exc:raise HTTPException(404,"Private offer export unavailable.") from exc
    except RuntimeError as exc:raise HTTPException(503,"New verified resales are closed. Your saved receipt is still available.") from exc
