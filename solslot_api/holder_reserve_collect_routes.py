"""Prompt-free reserve collection. GET and preparation never submit."""
import asyncio
from pathlib import Path
import sqlite3

from chia_rs.sized_bytes import bytes32
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from .config import Settings,get_settings
from .credential_auth import require_alpha_writes
from .generation_customer_portfolio_routes import _owner_context
from .generation_customer_routes import Identity, _origin
from .holder_cash import CashUnavailable
from .holder_cash_routes import PRIVATE, Empty, auth
from .holder_reserve_collect import CollectDesk, CollectJournal, read_funded_inventory, show_claim
from .launch_gates import require_operation_gate
from .chia_provider import ChiaProviderError
from .protocol_submission import ProtocolSubmissionError

router=APIRouter(prefix="/customer/vaults",tags=["reserve-payouts"])
base="/{launcher}/holder-actions/reserve-payouts"

def get_collect(request:Request,settings:Settings=Depends(get_settings)):
    if (desk:=getattr(request.app.state,"holder_collect",None)) is not None:return desk
    p=Path(settings.admin_db_path); path=p.with_name(p.name+".reserve-collect.sqlite3")
    if not settings.reserve_payouts_enabled and not path.exists():return None
    asset=bytes32.from_hexstr(settings.holder_cash_asset_id) if settings.holder_cash_asset_id else None
    desk=CollectDesk(CollectJournal(path),asset);request.app.state.holder_collect=desk
    return desk

async def handle(kind,launcher,req,res,context,settings,desk,deed=None,op=None):
    runtime,_=context
    res.headers.update(PRIVATE)
    snap=auth(launcher,req,runtime,settings,False)
    gen=snap["generationId"];scope=(launcher,gen,deed)
    def allowed():
        if not settings.reserve_payouts_enabled:
            raise CashUnavailable("New reserve payout requests are closed. Saved receipts remain available.")
        require_alpha_writes(settings)
        require_operation_gate(settings,"purchases")
    try:
        if kind=="list":
            recent=desk.journal.list_receipts(launcher,gen) if desk else []
            if not settings.reserve_payouts_enabled or desk is None:
                return {"state":"unavailable","reason":"This reserve is closed to new payout requests.","claims":[],"operations":recent}
            try:
                allowed()
                async with asyncio.timeout(45):
                    v=await read_funded_inventory(runtime,gen,desk.asset)
                    auth(launcher,req,runtime,settings,False)
                    return {"state":"available","claims":[show_claim(c) for c in v.claims],"operations":recent}
            except CashUnavailable as exc:
                return {"state":"unavailable","reason":str(exc),"claims":[],"operations":recent}
        if desk is None:raise LookupError("Payout receipt unavailable.")
        if kind=="portable":return desk.journal.portable_collection(scope,op)
        writing=req.method=="POST"
        if writing:_origin(req,settings);allowed()
        lock=getattr(req.app.state,"reserve_payout_lock",None)
        if lock is None:lock=req.app.state.reserve_payout_lock=asyncio.Lock()
        async with asyncio.timeout(50),lock:
            auth(launcher,req,runtime,settings,False)
            if writing:allowed()
            if kind=="review":return await desk.review(runtime,scope)
            return await desk.reconcile(runtime,scope,op,submit=writing)
    except CashUnavailable as exc:
        raise HTTPException(503,detail={"code":"RESERVE_PAYOUT_UNAVAILABLE","message":str(exc)},headers=PRIVATE) from exc
    except LookupError as exc:
        raise HTTPException(503 if isinstance(exc,KeyError) else 404,detail={"code":"RESERVE_PAYOUT_UNAVAILABLE"},headers=PRIVATE) from exc
    except (ValueError,TypeError,ProtocolSubmissionError) as exc:
        raise HTTPException(409,detail={"code":"RESERVE_PAYOUT_CHANGED","message":"The confirmed reserve or funded schedule changed. Check your receipt again."},headers=PRIVATE) from exc
    except (TimeoutError,OSError,sqlite3.Error,ChiaProviderError) as exc:
        raise HTTPException(503,detail={"code":"RESERVE_PAYOUT_RETRY","message":"The reserve check did not finish. Your saved receipt is preserved."},headers=PRIVATE) from exc


@router.get(base)
async def status(launcher:Identity,request:Request,response:Response,context=Depends(_owner_context),settings=Depends(get_settings),desk=Depends(get_collect)):
    return await handle("list",launcher,request,response,context,settings,desk)

@router.post(base+"/{deed}/reviews")
async def review(launcher:Identity,deed:Identity,body:Empty,request:Request,response:Response,context=Depends(_owner_context),settings=Depends(get_settings),desk=Depends(get_collect)):
    return await handle("review",launcher,request,response,context,settings,desk,deed)

@router.get(base+"/{deed}/reviews/{operation}")
async def receipt(launcher:Identity,deed:Identity,operation:Identity,request:Request,response:Response,context=Depends(_owner_context),settings=Depends(get_settings),desk=Depends(get_collect)):
    return await handle("receipt",launcher,request,response,context,settings,desk,deed,operation)

@router.post(base+"/{deed}/reviews/{operation}/submit")
async def submit(launcher:Identity,deed:Identity,operation:Identity,body:Empty,request:Request,response:Response,context=Depends(_owner_context),settings=Depends(get_settings),desk=Depends(get_collect)):
    return await handle("submit",launcher,request,response,context,settings,desk,deed,operation)

@router.get(base+"/{deed}/reviews/{operation}/portable")
async def portable(launcher:Identity,deed:Identity,operation:Identity,request:Request,response:Response,context=Depends(_owner_context),settings=Depends(get_settings),desk=Depends(get_collect)):
    return await handle("portable",launcher,request,response,context,settings,desk,deed,operation)
