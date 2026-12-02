"""Owner-authenticated endpoints admitted only by the exact private Testnet scope."""
import re
import sqlite3

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import Field
from starlette.responses import JSONResponse

from .config import get_settings
from .isolated_swap_owner import owner_view, refresh_original_owner
from .generation_customer_routes import Identity, _origin
from .generation_customer_portfolio_routes import _owner_context
from .generation_deed_swap_scope import HASH
from .generation_execution import Hash, Model
from .generation_verified_deed_transfer import TransferReviewNotFound, VerifiedTransferScope, observe_transfer, prepare_transfer, return_transfer
from .protocol_submission import ProtocolSubmissionError
from .sols_swaps import _swap_lock

SCOPE="solslot.verified_deed_transfer"
PATH=re.compile(rf"/customer/vaults/({HASH})/verified-deed-transfers/({HASH})/(review|{HASH})(?:/(sender-return|recipient-return|submit))?\Z")
router=APIRouter(prefix="/customer/vaults",tags=["current-verified-deed-transfer"])


class VerifiedTransferGate:
    def __init__(self, native, retained, scope):
        if not isinstance(scope,VerifiedTransferScope):
            raise ValueError("A private transfer grant is required")
        self.native,self.retained,self.scope=native,retained,scope

    async def __call__(self,scope,receive,send):
        path=scope.get("path","")
        if scope.get("type")!="http" or "/verified-deed-transfers" not in path:
            return await self.retained(scope,receive,send)
        match=PATH.fullmatch(path)
        if (match and match.groups()[:2]==(self.scope.source,self.scope.deed) and not scope.get("query_string")
                and scope.get("raw_path")==path.encode("ascii")):
            method=scope.get("method")
            _,_,selector,action=match.groups()
            reading=method=="GET" and action is None
            writing=method=="POST" and self.scope.live() and ((selector=="review" and action is None)
                or (selector!="review" and action in ("sender-return","recipient-return","submit")))
            if reading or writing:
                return await self.native({**scope,SCOPE:self.scope},receive,send)
        return await JSONResponse({"detail":{"code":"TRANSFER_UNAVAILABLE"}},status_code=404,
                                  headers={"Cache-Control":"no-store"})(scope,receive,send)


class Empty(Model):
    pass


class SenderReturn(Model):
    review_hash: Hash=Field(alias="reviewHash")
    signature: str=Field(alias="aggregatedSignature",pattern=r"^0x[0-9a-fA-F]{192}$")


class RecipientReturn(Model):
    review_hash: Hash=Field(alias="reviewHash")
    signature: str=Field(alias="vaultOwnerAuthorization",pattern=r"^0x[0-9a-fA-F]{130}$")


async def perform(launcher,deed,req,res,context,settings,action,operation=None,body=None):
    res.headers["Cache-Control"]="no-store"
    grant=req.scope.get(SCOPE)
    writing=req.method=="POST"
    if (not isinstance(grant,VerifiedTransferScope) or settings.network!="testnet11"
            or settings.deployment_generation_id!=grant.generation or (launcher,deed)!=(grant.source,grant.deed)
            or (writing and not grant.live())):
        raise HTTPException(503,detail={"code":"TRANSFER_WINDOW_CLOSED"},headers={"Cache-Control":"no-store"})
    if writing:
        _origin(req,settings)
    runtime,_=context
    store=getattr(req.app.state,"sols_swap_store",None)
    service=getattr(req.app.state,"generation_swap_sponsor",None)
    if store is None:
        raise HTTPException(503,detail={"code":"TRANSFER_JOURNAL_UNAVAILABLE"})
    try:
        async with _swap_lock(req):
            # The authenticated browser session is checked again after acquiring the write lock.
            await refresh_original_owner(req)
            session=owner_view(settings,req,launcher)
            snap=runtime.current_vault_snapshot(launcher)
            if (snap["owner"].lower()!=session.key.lower() or snap["authType"]!=session.auth_type
                    or snap["authType"]!="chia_bls" or snap["vault"]["identityVerified"] is not True):
                raise HTTPException(403,detail={"code":"TRANSFER_OWNER_CHANGED"})
            shared=dict(store=store,runtime=runtime,scope=grant,
                        snapshot=dict(snap,vaultSessionFingerprint=session.fingerprint))
            if action=="review":
                return await prepare_transfer(**shared,service=service,recover_only=not writing)
            if action in ("sender","recipient"):
                return await return_transfer(**shared,operation=operation,service=service,side=action,
                                             signature=body.signature.lower(),hash_value=body.review_hash)
            return await observe_transfer(**shared,operation=operation,send=writing,
                                          before_submit=lambda: refresh_original_owner(req))
    except TransferReviewNotFound as exc:
        raise HTTPException(404,detail={"code":"TRANSFER_REVIEW_NOT_FOUND"},headers={"Cache-Control":"no-store"}) from exc
    except (ValueError,KeyError,TypeError,ProtocolSubmissionError) as exc:
        raise HTTPException(409,detail={"code":"TRANSFER_REVIEW_CHANGED"},headers={"Cache-Control":"no-store"}) from exc
    except (OSError,TimeoutError,RuntimeError,sqlite3.Error) as exc:
        raise HTTPException(503,detail={"code":"TRANSFER_UNAVAILABLE"},headers={"Cache-Control":"no-store"}) from exc


@router.get("/{launcher}/verified-deed-transfers/{deed}/review")
@router.post("/{launcher}/verified-deed-transfers/{deed}/review")
async def review(launcher:Identity,deed:Identity,request:Request,response:Response,body:Empty|None=None,
                 context=Depends(_owner_context),settings=Depends(get_settings)):
    return await perform(launcher,deed,request,response,context,settings,"review")


@router.post("/{launcher}/verified-deed-transfers/{deed}/{operation}/sender-return")
async def sender(launcher:Identity,deed:Identity,operation:Identity,body:SenderReturn,request:Request,response:Response,
                 context=Depends(_owner_context),settings=Depends(get_settings)):
    return await perform(launcher,deed,request,response,context,settings,"sender",operation,body)


@router.post("/{launcher}/verified-deed-transfers/{deed}/{operation}/recipient-return")
async def recipient(launcher:Identity,deed:Identity,operation:Identity,body:RecipientReturn,request:Request,response:Response,
                    context=Depends(_owner_context),settings=Depends(get_settings)):
    return await perform(launcher,deed,request,response,context,settings,"recipient",operation,body)


@router.get("/{launcher}/verified-deed-transfers/{deed}/{operation}")
@router.post("/{launcher}/verified-deed-transfers/{deed}/{operation}/submit")
async def status(launcher:Identity,deed:Identity,operation:Identity,request:Request,response:Response,body:Empty|None=None,
                 context=Depends(_owner_context),settings=Depends(get_settings)):
    return await perform(launcher,deed,request,response,context,settings,"observe",operation)
