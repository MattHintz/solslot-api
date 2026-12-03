"""Opt-in private routes. Default closed. No callbacks, fee funding, or wallet signing."""

import sqlite3
from pathlib import Path
from typing import Annotated
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .config import get_settings
from .credential_auth import verify_vault_session
from .generation_customer_routes import _origin
from .secondary_routes import run
from .verified_peer_purchase_evidence import configured_journals
from .verified_holder_gift import GiftDesk, GiftChain, vault_signer, GiftProgramMismatch
from .launch_gates import require_operation_gate


def configure_gifts(settings, runtime):
    if runtime is None or settings.network != "testnet11":
        return None
    path = Path(settings.admin_db_path).with_name(
        Path(settings.admin_db_path).name + ".holder-gifts.sqlite3"
    )
    if not settings.verified_holder_gifts_enabled and not path.is_file():
        return None
    journals = configured_journals(settings)
    if settings.verified_holder_gifts_enabled and not journals:
        return None
    return GiftDesk(path, GiftChain(runtime, journals))


router = APIRouter(tags=["private-verified-deed-gift"])
Id = Annotated[str, Field(pattern="^0x[0-9a-f]{64}$")]


class RequestGift(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    recipientVaultId: Id
    deedId: Id


class GiftSignature(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    aggregateSignature: str | None = Field(default=None, pattern="^0x[0-9a-fA-F]{192}$")
    evmSignature: str | None = Field(default=None, pattern="^0x[0-9a-fA-F]{130}$")

    @model_validator(mode="after")
    def one_signature(self):
        if bool(self.aggregateSignature) == bool(self.evmSignature):
            raise ValueError("Return precisely one wallet signature.")
        return self


async def context(
    launcher: Id, request: Request, response: Response, settings=Depends(get_settings)
):
    response.headers["Cache-Control"] = "private, no-store"
    auth = verify_vault_session(settings, request, launcher)
    if auth.network != "testnet11" or auth.auth_type not in ("chia_bls", "evm"):
        raise HTTPException(403, "Use your own verified Chia Testnet vault.")
    desk = getattr(request.app.state, "verified_holder_gifts", None)
    if settings.network != "testnet11":
        raise HTTPException(503, "Verified transfers are unavailable.")
    if not isinstance(desk, GiftDesk) and not (
        request.method == "GET" and request.url.path.endswith("/deed-gifts")
    ):
        raise HTTPException(503, "Verified transfers are unavailable.")
    if request.method == "POST":
        _origin(request, settings)
        if (
            not getattr(settings, "verified_holder_gifts_enabled", False)
            or not settings.alpha_writes_enabled
        ):
            raise HTTPException(503, "New holder transfers are closed.")
        require_operation_gate(settings, "purchases")
        if await run(desk.chain.ready()) != bytes.fromhex(
            settings.deployment_generation_id[2:]
        ):
            raise HTTPException(503, "The active generation changed.")
    if isinstance(desk, GiftDesk) and (
        operation := request.path_params.get("operation")
    ):

        async def scoped():
            import json

            q = json.loads(desk.read(operation)["quote"])
            desk.role(q, (launcher, auth.owner_key.lower()))
            if q["generationId"] != settings.deployment_generation_id:
                raise KeyError("Wrong release")

        await run(scoped())
    return desk, (launcher, auth.owner_key.lower())


base = "/customer/vaults/{launcher}/deed-gifts"


@router.get(base)
async def history(settings=Depends(get_settings), ctx=Depends(context)):
    desk, actor = ctx
    state = "closed"
    if (
        desk
        and settings.verified_holder_gifts_enabled
        and settings.alpha_writes_enabled
    ):
        try:
            require_operation_gate(settings, "purchases")
            state = "temporarily_unavailable"
            if (
                "0x" + (await desk.chain.ready()).hex()
                == settings.deployment_generation_id
            ):
                owner = await desk.chain.vault(actor[0])
                if vault_signer(owner)[1] == actor[1]:
                    desk.chain.native_only(None, settings.deployment_generation_id)
                    state = "ready"
        except ValueError as e:
            if str(e) == "Both holders need currently verified Chia vaults.":
                state = "verification_required"
            elif str(e) == "CURRENT_ID_NATIVE_VAULT_MODULE_CHANGED":
                state = "vault_program_unavailable"
        except (HTTPException, RuntimeError, OSError, sqlite3.Error):
            pass
    reason = {
        "closed": "New SmartDeed gifts are closed on this Testnet site.",
        "temporarily_unavailable": "We couldn’t check transfer availability. Try again shortly.",
        "verification_required": "This vault needs current identity verification to send or receive a SmartDeed.",
        "vault_program_unavailable": "This vault’s on-chain program does not support ordinary SmartDeed gifts.",
    }
    return dict(
        network="testnet11",
        generationId=settings.deployment_generation_id,
        vaultId=actor[0],
        available=state == "ready",
        availability=state,
        supportedAuthTypes=["chia_bls", "evm"] if state == "ready" else [],
        reason=reason.get(state),
        operations=desk.history(actor, settings.deployment_generation_id)
        if desk
        else [],
    )


@router.post(base)
async def create(body: RequestGift, ctx=Depends(context)):
    desk, actor = ctx

    async def checked_create():
        try:
            return await desk.create(actor, body.recipientVaultId, body.deedId)
        except GiftProgramMismatch as e:
            raise HTTPException(
                409, detail={"code": "gift_program_mismatch", "message": str(e)}
            ) from e

    return await run(checked_create())


def allow_signing(settings):
    if not settings.verified_holder_gifts_enabled or not settings.alpha_writes_enabled:
        return False
    try:
        require_operation_gate(settings, "purchases")
    except HTTPException:
        return False
    return True


@router.get(base + "/{operation}")
async def status(operation: Id, ctx=Depends(context), settings=Depends(get_settings)):
    desk, actor = ctx
    return await run(
        desk.status(operation, actor, allow_signing=allow_signing(settings))
    )


@router.get(base + "/{operation}/export")
async def export(operation: Id, ctx=Depends(context), settings=Depends(get_settings)):
    desk, actor = ctx
    if not allow_signing(settings):
        raise HTTPException(503, "New transfer files are closed. Your saved receipt is still available.")
    return await run(desk.status(operation, actor, export=True, allow_signing=False))


@router.post(base + "/{operation}/signatures")
async def sign(operation: Id, body: GiftSignature, ctx=Depends(context)):
    desk, actor = ctx
    return await run(
        desk.answer(
            operation,
            actor,
            body.evmSignature or body.aggregateSignature,
            "evm" if body.evmSignature else "chia_bls",
        )
    )


@router.post(base + "/{operation}/decline")
async def decline(operation: Id, ctx=Depends(context)):
    desk, actor = ctx

    async def do():
        return desk.refuse(operation, actor)

    return await run(do())


@router.post(base + "/{operation}/submit")
async def submit(operation: Id, ctx=Depends(context)):
    desk, actor = ctx
    return await run(desk.submit(operation, actor))
