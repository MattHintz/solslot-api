"""Private native offer review and recovery under the normal vault session."""
from __future__ import annotations

import asyncio
from pathlib import Path
import sqlite3
from functools import partial
from chia_rs.sized_bytes import bytes32

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import Field, StrictStr

from .chia_provider import ChiaProviderError
from .config import Settings,get_settings
from .credential_auth import require_alpha_writes, verify_vault_session
from .generation_customer_portfolio_routes import _owner_context
from .generation_customer_routes import Identity, _origin
from .generation_execution import Hash, Model
from .holder_cash import CashDesk, CashUnavailable, public_operation, read_reserve
from .holder_cash_journal import CashJournal
from .launch_gates import require_operation_gate
from .protocol_submission import ProtocolSubmissionError

router=APIRouter(prefix="/customer/vaults",tags=["holder-cash"])
BASE="/{launcher}/holder-actions/cash"
PRIVATE={"Cache-Control":"no-store","Vary":"Cookie"}


class Tender(Model):
    offline:bool=Field(default=False,alias="includeMatchingInputs",strict=True)
    network_fee:StrictStr=Field(default="0",alias="networkFeeMojos",pattern=r"^(0|[1-9][0-9]{0,19})$")
    tender:StrictStr=Field(alias="tenderMojos",pattern=r"^[1-9][0-9]{0,19}$")


class Review(Model):
    quote:Hash=Field(alias="quoteId")
    offer:StrictStr=Field(min_length=16,max_length=2_000_000)


class Empty(Model):
    pass


def get_desk(request:Request,settings:Settings=Depends(get_settings)):
    desk=getattr(request.app.state,"holder_cash_desk",None)
    if desk is None:
        path=Path(settings.admin_db_path)
        journal=path.with_name(path.name+".holder-cash.sqlite3")
        # A read on a never-enabled installation must not create a new database.
        if not settings.holder_cash_enabled and not journal.is_file():
            return None
        try:
            asset=bytes32.from_hexstr(settings.holder_cash_asset_id) if settings.holder_cash_asset_id else None
        except ValueError:
            asset=None
        desk=CashDesk(CashJournal(journal),reader=partial(read_reserve,admitted_asset=asset))
        request.app.state.holder_cash_desk=desk
    return desk


def auth(launcher,req,runtime,settings,writing):
    if settings.network!="testnet11":
        raise HTTPException(503,detail={"code":"CASH_EXCHANGE_UNAVAILABLE"},headers=PRIVATE)
    session=verify_vault_session(settings,req,launcher)
    snap=runtime.current_vault_snapshot(launcher)
    if (snap["generationId"]!=settings.deployment_generation_id or snap["owner"].lower()!=session.owner_key.lower()
            or snap["authType"]!=session.auth_type or snap["vault"]["vaultLauncherId"]!=launcher):
        raise HTTPException(403,detail={"code":"HOLDER_CHANGED"},headers=PRIVATE)
    if writing:
        _origin(req,settings)
        if not settings.holder_cash_enabled:
            raise CashUnavailable("New cash exchanges are closed. You can still open your saved receipt.")
        require_alpha_writes(settings)
        require_operation_gate(settings,"purchases")
    return snap


async def handle(kind,launcher,req,res,context,settings,desk,body=None,ident=None):
    res.headers.update(PRIVATE)
    runtime,_=context
    try:
        writing=req.method=="POST"
        snap=auth(launcher,req,runtime,settings,writing)
        if kind=="status":
            if not settings.holder_cash_enabled or not settings.alpha_writes_enabled or desk is None:
                return {"state":"unavailable","reason":"New reserve cash exchanges are closed. Saved receipts remain accessible."}
            try:
                require_operation_gate(settings,"purchases")
                async with asyncio.timeout(20):
                    reserve=await desk.reader(runtime,snap)
                    reserve.expiry(int(desk.clock()))
                    result=reserve.status()
                    auth(launcher,req,runtime,settings,False)
                    return result
            except CashUnavailable as exc:
                return {"state":"unavailable","reason":str(exc)}
            except HTTPException as exc:
                if exc.status_code!=503:raise
                return {"state":"unavailable","reason":"New cash exchanges are paused. Saved receipts remain available."}
        if kind=="recent":
            ids=desk.journal.recent(launcher,snap["generationId"]) if desk else []
            return {"operations":[public_operation(desk.journal.execution(launcher,snap["generationId"],i)) for i in ids]}
        if desk is None:
            raise HTTPException(404,detail={"code":"HOLDER_REVIEW_NOT_FOUND"},headers=PRIVATE)
        if kind=="portable":return desk.journal.portable(launcher,snap["generationId"],ident)
        if kind=="quote":
            async with asyncio.timeout(25):
                opts={"include_matching":True} if body.offline else {}
                if body.network_fee!="0":opts["expected_network_fee_mojos"]=int(body.network_fee)
                result=await desk.quote(runtime,launcher,snap,body.tender,**opts)
                auth(launcher,req,runtime,settings,False)
                return result
        lock=getattr(req.app.state,"holder_cash_lock",None)
        if lock is None:
            lock=req.app.state.holder_cash_lock=asyncio.Lock()
        async with asyncio.timeout(40),lock:
            # A queued request cannot inherit authority from the time it entered the queue.
            snap=auth(launcher,req,runtime,settings,writing)
            if kind=="review":return await desk.review(runtime,launcher,snap,body.quote.lower(),body.offer)
            return await desk.operation(runtime,launcher,snap,ident,submit=writing)
    except LookupError as exc:
        if isinstance(exc,KeyError):
            raise HTTPException(503,detail={"code":"CASH_EVIDENCE_MISSING"},headers=PRIVATE) from exc
        raise HTTPException(404,detail={"code":"HOLDER_REVIEW_NOT_FOUND"},headers=PRIVATE) from exc
    except CashUnavailable as exc:
        raise HTTPException(503,detail={"code":"CASH_UNAVAILABLE","message":str(exc)},headers=PRIVATE) from exc
    except (TimeoutError,ChiaProviderError,sqlite3.Error,OSError) as exc:
        raise HTTPException(503,detail={"code":"CASH_CHECK_INCOMPLETE","message":"The chain check did not finish. Keep your offer and check this receipt again."},headers=PRIVATE) from exc
    except (ValueError,TypeError,ProtocolSubmissionError) as exc:
        raise HTTPException(409,detail={"code":"CASH_REVIEW_CHANGED","message":"The offer, available funds or quote changed. Check the saved review before continuing."},headers=PRIVATE) from exc


@router.get(BASE)
async def status(launcher:Identity,request:Request,response:Response,context=Depends(_owner_context),settings=Depends(get_settings),desk=Depends(get_desk)):
    return await handle("status",launcher,request,response,context,settings,desk)


@router.post(BASE+"/quote")
async def quote(launcher:Identity,body:Tender,request:Request,response:Response,context=Depends(_owner_context),settings=Depends(get_settings),desk=Depends(get_desk)):
    return await handle("quote",launcher,request,response,context,settings,desk,body)


@router.post(BASE+"/reviews")
async def review(launcher:Identity,body:Review,request:Request,response:Response,context=Depends(_owner_context),settings=Depends(get_settings),desk=Depends(get_desk)):
    return await handle("review",launcher,request,response,context,settings,desk,body)


@router.get(BASE+"/operations")
async def recent(launcher:Identity,request:Request,response:Response,context=Depends(_owner_context),settings=Depends(get_settings),desk=Depends(get_desk)):
    return await handle("recent",launcher,request,response,context,settings,desk)


@router.get(BASE+"/operations/{operation}")
async def operation(launcher:Identity,operation:Identity,request:Request,response:Response,context=Depends(_owner_context),settings=Depends(get_settings),desk=Depends(get_desk)):
    return await handle("operation",launcher,request,response,context,settings,desk,ident=operation)


@router.post(BASE+"/operations/{operation}/submit")
async def submit(launcher:Identity,operation:Identity,body:Empty,request:Request,response:Response,context=Depends(_owner_context),settings=Depends(get_settings),desk=Depends(get_desk)):
    return await handle("operation",launcher,request,response,context,settings,desk,ident=operation)

@router.get(BASE+"/operations/{identity}/portable")
async def export_cash(launcher:Identity,identity:Identity,request:Request,response:Response,context=Depends(_owner_context),settings=Depends(get_settings),desk=Depends(get_desk)):
    return await handle("portable",launcher,request,response,context,settings,desk,ident=identity)
