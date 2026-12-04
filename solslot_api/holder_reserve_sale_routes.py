"""A verified vault's original portable offer to buy one whole reserve deed."""
import asyncio
import sqlite3
import time
from pathlib import Path

from fastapi import APIRouter,Depends,HTTPException,Request,Response
from pydantic import Field,StrictStr
from chia_rs.sized_bytes import bytes32
from .config import Settings,get_settings
from .credential_auth import require_alpha_writes
from .generation_customer_portfolio_routes import _owner_context
from .generation_customer_routes import Identity,_origin
from .generation_execution import Hash,Model,UInt
from .holder_cash import CashUnavailable
from .holder_cash_routes import PRIVATE,Empty,auth
from .holder_cash_journal import hx
from .holder_reserve_sale import SaleDesk,SaleJournal,read_rows
from .launch_gates import require_operation_gate
from .chia_provider import ChiaProviderError
from .protocol_submission import ProtocolSubmissionError

router=APIRouter(prefix='/customer/vaults',tags=['reserve-sale'])
base='/{launcher}/holder-actions/reserve-deeds'

class Tender(Model):
    quote:Hash=Field(alias='quoteId')
    expires:UInt=Field(alias='expiresAt')
    offer:StrictStr=Field(min_length=16,max_length=2_000_000)

class WalletReply(Model):
    signature:StrictStr=Field(alias='aggregatedSignature',pattern=r'^0x[0-9a-fA-F]{192}$')

def on(settings):
    return bool(getattr(settings,'reserve_sales_enabled',False))

def get_sale(request:Request,settings:Settings=Depends(get_settings)):
    if (d:=getattr(request.app.state,'holder_reserve_sale',None)) is not None:return d
    p=Path(settings.admin_db_path);p=p.with_name(p.name+'.reserve-sale.sqlite3')
    if not on(settings) and not p.is_file():return None
    asset=bytes32.from_hexstr(settings.holder_cash_asset_id) if settings.holder_cash_asset_id else None
    d=SaleDesk(SaleJournal(p),asset);request.app.state.holder_reserve_sale=d;return d

async def handle(kind,launcher,req,res,ctx,settings,desk,deed=None,op=None,body=None):
    res.headers.update(PRIVATE);rt,_=ctx
    try:
        snap=auth(launcher,req,rt,settings,False)
        scope=(launcher,snap['generationId'],deed)
        recent=desk.journal.recent(*scope[:2]) if kind=='list' and desk is not None else []
        def ready():
            if not on(settings) or desk is None:raise CashUnavailable('New stablecoin reserve deed purchases are closed.')
            require_alpha_writes(settings);require_operation_gate(settings,'purchases')
        if kind=='list' and (not on(settings) or desk is None):
            return dict(state='unavailable',deeds=[],operations=recent,reason='This reserve is closed to new purchases.')
        if req.method=='POST':_origin(req,settings)
        if kind in ('list','quote','create','accept','submit'):ready()
        elif desk is None:raise LookupError('This review is unavailable.')
        try:
            async with asyncio.timeout(60):
                if kind=='list':
                    _,_,_,rows=await read_rows(rt,snap,desk.asset,int(time.time()))
                    result=dict(state='available',operations=recent,deeds=[dict(deedLauncherId=hx(r.deed_launcher_id),collectionId=hx(r.collection_id)) for r in rows])
                elif kind=='quote':result=(await desk.quote(rt,snap,deed))[1]
                elif kind=='create':result=await desk.review(rt,snap,scope,body.quote,body.expires,body.offer)
                elif kind=='accept':result=await desk.accept(rt,snap,scope,op,body.signature)
                elif kind=='export':result=desk.export(scope,op)
                else:result=await desk.reconcile(rt,snap,scope,op,submit=kind=='submit')
                auth(launcher,req,rt,settings,False);return result
        except CashUnavailable as exc:
            if kind=='list':return dict(state='unavailable',deeds=[],operations=recent,reason=str(exc))
            raise
    except CashUnavailable as exc:raise HTTPException(503,detail=dict(code='RESERVE_SALE_UNAVAILABLE',message=str(exc)),headers=PRIVATE) from exc
    except LookupError as exc:raise HTTPException(503 if isinstance(exc,KeyError) else 404,detail=dict(code='RESERVE_SALE_NOT_FOUND'),headers=PRIVATE) from exc
    except (ValueError,TypeError,ProtocolSubmissionError) as exc:raise HTTPException(409,detail=dict(code='RESERVE_SALE_RECHECK',message='The offer, wallet signature or reserve conditions could not be verified. Check the saved review.'),headers=PRIVATE) from exc
    except (TimeoutError,OSError,sqlite3.Error,ChiaProviderError) as exc:raise HTTPException(503,detail=dict(code='RESERVE_SALE_RETRY'),headers=PRIVATE) from exc


@router.get(base)
async def available(launcher:Identity,request:Request,response:Response,context=Depends(_owner_context),settings=Depends(get_settings),desk=Depends(get_sale)):
    return await handle('list',launcher,request,response,context,settings,desk)

@router.get(base+'/{deed}/quote')
async def quote(launcher:Identity,deed:Identity,request:Request,response:Response,context=Depends(_owner_context),settings=Depends(get_settings),desk=Depends(get_sale)):
    return await handle('quote',launcher,request,response,context,settings,desk,deed)

@router.post(base+'/{deed}/reviews')
async def review(launcher:Identity,deed:Identity,body:Tender,request:Request,response:Response,context=Depends(_owner_context),settings=Depends(get_settings),desk=Depends(get_sale)):
    return await handle('create',launcher,request,response,context,settings,desk,deed,body=body)

@router.post(base+'/{deed}/reviews/{operation}/signatures')
async def accept(launcher:Identity,deed:Identity,operation:Identity,body:WalletReply,request:Request,response:Response,context=Depends(_owner_context),settings=Depends(get_settings),desk=Depends(get_sale)):
    return await handle('accept',launcher,request,response,context,settings,desk,deed,operation,body)

@router.post(base+'/{deed}/reviews/{operation}/submit')
async def submit(launcher:Identity,deed:Identity,operation:Identity,body:Empty,request:Request,response:Response,context=Depends(_owner_context),settings=Depends(get_settings),desk=Depends(get_sale)):
    return await handle('submit',launcher,request,response,context,settings,desk,deed,operation)

@router.get(base+'/{deed}/reviews/{operation}')
async def receipt(launcher:Identity,deed:Identity,operation:Identity,request:Request,response:Response,context=Depends(_owner_context),settings=Depends(get_settings),desk=Depends(get_sale)):
    return await handle('receipt',launcher,request,response,context,settings,desk,deed,operation)

@router.get(base+'/{deed}/reviews/{operation}/offer')
async def export(launcher:Identity,deed:Identity,operation:Identity,request:Request,response:Response,context=Depends(_owner_context),settings=Depends(get_settings),desk=Depends(get_sale)):
    return await handle('export',launcher,request,response,context,settings,desk,deed,operation)
