"""A single original customer rail inside the existing bank app's browser boundary, plus the original sandbox callback."""
import asyncio,http.client,json,os,pwd,re,socket,stat,struct
from pathlib import Path
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse
from starlette.requests import Request
from starlette.responses import Response
from fastapi import HTTPException
CARD=re.compile(r'^/customer/purchases/(0x[0-9a-f]{64})/card/(0x[0-9a-f]{64})(/checkout)?$')
HOOK='/stripe/field-card/0x79ccf8528ae6d2844149a1a0d6f1567c1d0134cc6fa012056e2f5d46d79ec17a/webhook'
PRIVATE={'Cache-Control':'private, no-store'}
class OriginalRail(BaseHTTPMiddleware):
    def __init__(self,app,*,original):super().__init__(app);self.original=original
    async def dispatch(self,request,call_next):
        m=CARD.fullmatch(request.url.path)
        if not m or (request.method,bool(m[3])) not in (('GET',False),('POST',True)):return await call_next(request)
        from .vault_card_field import on_demand_route as selected
        from solslot_api.vault_card_checkout import CardClick
        try:
            explicit=selected.only_card(request);body=None
            if request.method=='POST':
                # If there is no explicit rail, unchanged malformed/unrelated traffic remains with the original bank handler.
                length=request.headers.get('content-length','')
                if not length.isascii() or not length.isdigit() or int(length)>4096:
                    if explicit:raise HTTPException(413,'Unexpected card request')
                    return await call_next(request)
                raw=await request.body()
                if len(raw)>4096:raise HTTPException(413,'Unexpected card request')
                try:body=CardClick.model_validate_json(raw)
                except ValueError:
                    if explicit:raise HTTPException(422,'Unexpected card request')
                    return await call_next(request)
            purchase=request.query_params.get('purchase')
            if not selected.selects(request,purchase=purchase,click=body):return await call_next(request)
            result=await selected.serve(request,Response(),self.original.state.settings,m[1],m[2],click=body,purchase=purchase)
            return JSONResponse(result,headers=PRIVATE)
        except HTTPException as e:return JSONResponse({'detail':e.detail},status_code=e.status_code,headers={**(e.headers or {}),**PRIVATE})
def install_inside_original():
    from solslot_api.app import app
    app.add_middleware(OriginalRail,original=app)
async def original_field_event(scope,receive,send):
    # The sole callback matches the Stripe destination already enrolled for this isolated field recipient.
    if scope.get('method')!='POST' or scope.get('query_string') or scope.get('raw_path')!=HOOK.encode():
        return await Response(status_code=404,headers=PRIVATE)(scope,receive,send)
    from .vault_card_field.original_service_sockets import public_callback
    response=await public_callback(Request(scope,receive))
    return await response(scope,receive,send)
