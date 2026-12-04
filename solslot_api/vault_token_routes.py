"""Private token receive instructions and owner-signed native token sends."""

import asyncio
from pathlib import Path
import sqlite3

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import Field, StrictStr

from .chia_provider import ChiaProviderError
from .config import get_settings, Settings
from .credential_auth import require_alpha_writes, verify_vault_session
from .generation_customer_portfolio_routes import _account_owner_context
from .vault_token_custody import account_snapshot
from .generation_customer_routes import Identity, _origin
from .generation_execution import Model
from .holder_cash_routes import Empty, PRIVATE
from .holder_cash import CashUnavailable
from .protocol_submission import ProtocolSubmissionError
from .vault_tokens import TokenDesk
from .vault_token_chain import TokenUnavailable
from .vault_token_journal import TokensJournal

router = APIRouter(prefix="/customer/vaults", tags=["vault-tokens"])
BASE = "/{launcher}/tokens"


class NewTransfer(Model):
    asset: StrictStr = Field(alias="assetId", pattern=r"^(xch|0x[0-9a-f]{64})$")
    destination: StrictStr = Field(alias="toAddress", min_length=12, max_length=90)
    amount: StrictStr = Field(alias="amountMojos", pattern=r"^[1-9][0-9]{0,19}$")
    fee: StrictStr = Field(alias="feeMojos", pattern=r"^(0|[1-9][0-9]{0,19})$")
    request_id: StrictStr | None = Field(
        default=None,
        alias="requestId",
        min_length=12,
        max_length=96,
        pattern=r"^[a-zA-Z0-9_-]+$",
    )


class TokenSignature(Model):
    signature: StrictStr = Field(
        alias="aggregatedSignature", pattern=r"^0x[0-9a-fA-F]{192}$"
    )


def desk(request: Request, settings: Settings = Depends(get_settings)):
    if (d := getattr(request.app.state, "vault_token_desk", None)) is not None:
        return d
    path = Path(settings.admin_db_path)
    path = path.with_name(path.name + ".vault-tokens.sqlite")
    if not settings.vault_token_sends_enabled and not path.is_file():
        return TokenDesk(None)
    d = TokenDesk(TokensJournal(path))
    request.app.state.vault_token_desk = d
    return d


async def authenticated(launcher, request, rt, settings):
    if settings.network != "testnet11":
        raise HTTPException(
            503, detail={"code": "TOKEN_NETWORK_UNAVAILABLE"}, headers=PRIVATE
        )
    session = verify_vault_session(settings, request, launcher)
    s = await account_snapshot(rt, launcher, session)
    if (
        s["generationId"] != settings.deployment_generation_id
        or s["network"] != "testnet11"
        or s["vault"]["vaultLauncherId"] != launcher
        or s["owner"].lower() != session.owner_key.lower()
        or s["authType"] != session.auth_type
    ):
        raise HTTPException(
            403, detail={"code": "TOKEN_OWNER_CHANGED"}, headers=PRIVATE
        )
    return s


async def serve(kind, launcher, req, res, ctx, settings, d, body=None, ident=None):
    rt, snap = ctx
    res.headers.update(PRIVATE)
    try:

        def allow():
            if (
                not settings.vault_token_sends_enabled
                or not settings.alpha_writes_enabled
                or d.j is None
            ):
                raise TokenUnavailable(
                    "Sending from this vault is currently closed. Saved receipts remain available."
                )
            require_alpha_writes(settings)
            # A holder-funded token transfer has its own opt-in. The existing
            # sales, mint and voucher gates grant no authority over these coins.

        if req.method == "POST":
            _origin(req, settings)
            allow()
        if kind == "list":
            return d.recent(snap)
        if kind == "export" and d.j:
            return d.portable(snap, ident)
        if kind != "assets" and not d.j:
            raise LookupError("Transfer not found.")
        locks = getattr(req.app.state, "vault_token_mutations", None)
        if locks is None:
            # Bound the number of locks without making every vault wait for a
            # different user's node check. Durable input holds cover all workers.
            locks = req.app.state.vault_token_mutations = tuple(
                asyncio.Lock() for _ in range(64)
            )
        lock = locks[int(launcher[-8:], 16) % len(locks)]

        async def execute():
            s = (
                await authenticated(launcher, req, rt, settings)
                if req.method == "POST"
                else snap
            )
            if kind == "assets":
                enabled = True
                try:
                    allow()
                except (HTTPException, TokenUnavailable):
                    enabled = False
                return await d.catalog(rt, s, enabled)
            if kind == "prepare":
                return await d.prepare(rt, s, body)
            if kind == "sign":
                return await d.signature(rt, s, ident, body.signature)
            return await d.operation(rt, s, ident, submit=kind == "submit")

        async with asyncio.timeout(60):
            if req.method == "POST":
                async with lock:
                    result = await execute()
            else:
                result = await execute()
            await authenticated(launcher, req, rt, settings)
            return result
    except (TokenUnavailable, CashUnavailable) as exc:
        raise HTTPException(
            503,
            detail=dict(code="TOKEN_CHECK_UNAVAILABLE", message=str(exc)),
            headers=PRIVATE,
        ) from exc
    except LookupError as exc:
        if isinstance(exc, KeyError):
            raise HTTPException(
                503, detail=dict(code="TOKEN_EVIDENCE_INCOMPLETE"), headers=PRIVATE
            ) from exc
        raise HTTPException(
            404, detail=dict(code="TOKEN_TRANSFER_NOT_FOUND"), headers=PRIVATE
        ) from exc
    except (TypeError, ValueError, ProtocolSubmissionError) as exc:
        message = "The token, destination, available coins or wallet reply could not be verified. Check your saved transfers."
        raise HTTPException(
            409,
            detail=dict(code="TOKEN_REVIEW_CHANGED", message=message),
            headers=PRIVATE,
        ) from exc
    except (
        TimeoutError,
        ChiaProviderError,
        sqlite3.Error,
        OSError,
        RuntimeError,
    ) as exc:
        raise HTTPException(
            503,
            detail=dict(
                code="TOKEN_CHECK_INCOMPLETE",
                message="The network check did not finish. Your saved transfer can be checked again.",
            ),
            headers=PRIVATE,
        ) from exc


@router.get(BASE)
async def catalog(
    launcher: Identity,
    request: Request,
    response: Response,
    context=Depends(_account_owner_context),
    settings=Depends(get_settings),
    d=Depends(desk),
):
    return await serve("assets", launcher, request, response, context, settings, d)


@router.get(BASE + "/transfers")
async def history(
    launcher: Identity,
    request: Request,
    response: Response,
    context=Depends(_account_owner_context),
    settings=Depends(get_settings),
    d=Depends(desk),
):
    return await serve("list", launcher, request, response, context, settings, d)


@router.post(BASE + "/transfers")
async def prepare(
    launcher: Identity,
    body: NewTransfer,
    request: Request,
    response: Response,
    context=Depends(_account_owner_context),
    settings=Depends(get_settings),
    d=Depends(desk),
):
    return await serve(
        "prepare", launcher, request, response, context, settings, d, body
    )


@router.get(BASE + "/transfers/{transfer}")
async def get(
    launcher: Identity,
    transfer: Identity,
    request: Request,
    response: Response,
    context=Depends(_account_owner_context),
    settings=Depends(get_settings),
    d=Depends(desk),
):
    return await serve(
        "get", launcher, request, response, context, settings, d, ident=transfer
    )


@router.post(BASE + "/transfers/{transfer}/signatures")
async def sign(
    launcher: Identity,
    transfer: Identity,
    body: TokenSignature,
    request: Request,
    response: Response,
    context=Depends(_account_owner_context),
    settings=Depends(get_settings),
    d=Depends(desk),
):
    return await serve(
        "sign", launcher, request, response, context, settings, d, body, transfer
    )


@router.post(BASE + "/transfers/{transfer}/submit")
async def submit(
    launcher: Identity,
    transfer: Identity,
    body: Empty,
    request: Request,
    response: Response,
    context=Depends(_account_owner_context),
    settings=Depends(get_settings),
    d=Depends(desk),
):
    return await serve(
        "submit", launcher, request, response, context, settings, d, body, transfer
    )


@router.get(BASE + "/transfers/{transfer}/portable")
async def export(
    launcher: Identity,
    transfer: Identity,
    request: Request,
    response: Response,
    context=Depends(_account_owner_context),
    settings=Depends(get_settings),
    d=Depends(desk),
):
    return await serve(
        "export", launcher, request, response, context, settings, d, ident=transfer
    )
