"""Private buy-from-reserve by the verified current vault owner."""
import asyncio,sqlite3
from pathlib import Path
from fastapi import APIRouter,Depends,HTTPException,Request,Response
from pydantic import Field
from .chia_provider import ChiaProviderError
from .config import get_settings
from .credential_auth import require_alpha_writes
from .generation_customer_routes import Identity,_origin
from .generation_customer_portfolio_routes import _owner_context
from .launch_gates import require_operation_gate
from .secondary_routes import HexID,Strict
from .holder_cash_journal import CashJournal
from .reserve_exchange_chain import ReverseChain
from .reserve_exchange import Exchange,view
from .protocol_submission import ProtocolSubmissionError

router=APIRouter(prefix='/customer/vaults/{launcher}/reserve-exchange',tags=['reserve-exchange'])
class Review(Strict):
    network_fee_mojos:str=Field(default='0',pattern=r'^(0|[1-9][0-9]{0,19})$')
class Return(Strict):
    review_id:HexID
    aggregate_signature:str=Field(pattern=r'^0x[0-9a-fA-F]{192}$')
    original_offer:str|None=Field(default=None,max_length=4_000_002)

def get_exchange(req,settings,runtime):
    s=getattr(req.app.state,'reserve_exchange',None)
    if s is not None:return s
    p=Path(settings.admin_db_path);path=p.with_name(p.name+'.reserve-exchange.sqlite3')
    if not settings.reserve_deed_exchange_enabled and not path.is_file():return None
    return Exchange(CashJournal(path),ReverseChain(runtime))

async def handle(action,l,d,req,res,cfg,context,body=None,ref=None):
    res.headers['Cache-Control']='private, no-store';res.headers['Vary']='Cookie'
    runtime,snap=context;writing=req.method=='POST'
    try:
        if (cfg.network!='testnet11' or snap['network']!='testnet11' or snap['generationId']!=cfg.deployment_generation_id
              or snap['authType']!='chia_bls' or snap['vault']['vaultLauncherId']!=l):raise PermissionError('Use the enrolled Testnet11 Chia wallet.')
        source=get_exchange(req,cfg,runtime)
        if action=='status' or writing:
            if not cfg.reserve_deed_exchange_enabled or not cfg.alpha_writes_enabled or source is None:
                if action=='status':return view(snap,[],'Buying a deed with SOLS is currently closed.')
                raise HTTPException(503,'Buying a deed with SOLS is currently closed.')
            try:require_operation_gate(cfg,'purchases')
            except HTTPException as exc:
                if action=='status' and exc.status_code==503:return view(snap,[],'New exchanges are paused.')
                raise
        if source is None:raise LookupError('Receipt unavailable.')
        if writing:_origin(req,cfg)
        async with asyncio.timeout(75):
            if action=='status':
                try:return await source.status(snap)
                except ValueError as e:return view(snap,[],str(e))
            if action=='review':return await source.review(snap,d,int(body.network_fee_mojos))
            if action=='complete':return await source.complete(snap,d,body.review_id,body.aggregate_signature,body.original_offer)
            return await source.read(snap,d,ref,submit=action=='resume',export=action=='export')
    except PermissionError as exc:raise HTTPException(403,'This verified wallet owns no matching review.') from exc
    except LookupError as exc:raise HTTPException(404,'No matching private review.') from exc
    except (ValueError,TypeError) as exc:raise HTTPException(409,'The review or available inputs changed. Check this receipt before requesting another signature.') from exc
    except (TimeoutError,RuntimeError,OSError,sqlite3.Error,ChiaProviderError,ProtocolSubmissionError) as exc:
        raise HTTPException(503,'The chain check could not complete. Keep this saved review.') from exc

@router.get('')
async def status(launcher:Identity,request:Request,response:Response,context=Depends(_owner_context),settings=Depends(get_settings)):
    return await handle('status',launcher,None,request,response,settings,context)
@router.post('/{deed}/review')
async def review(launcher:Identity,deed:Identity,body:Review,request:Request,response:Response,context=Depends(_owner_context),settings=Depends(get_settings)):
    return await handle('review',launcher,deed,request,response,settings,context,body)
@router.post('/{deed}/complete')
async def complete(launcher:Identity,deed:Identity,body:Return,request:Request,response:Response,context=Depends(_owner_context),settings=Depends(get_settings)):
    return await handle('complete',launcher,deed,request,response,settings,context,body)
@router.get('/{deed}/receipts/{review_id}')
async def receipt(launcher:Identity,deed:Identity,review_id:Identity,request:Request,response:Response,context=Depends(_owner_context),settings=Depends(get_settings)):
    return await handle('read',launcher,deed,request,response,settings,context,ref=review_id)
@router.get('/{deed}/receipts/{review_id}/export')
async def export(launcher:Identity,deed:Identity,review_id:Identity,request:Request,response:Response,context=Depends(_owner_context),settings=Depends(get_settings)):
    return await handle('export',launcher,deed,request,response,settings,context,ref=review_id)
@router.post('/{deed}/resume/{review_id}')
async def resume(launcher:Identity,deed:Identity,review_id:Identity,request:Request,response:Response,context=Depends(_owner_context),settings=Depends(get_settings)):
    return await handle('resume',launcher,deed,request,response,settings,context,ref=review_id)
