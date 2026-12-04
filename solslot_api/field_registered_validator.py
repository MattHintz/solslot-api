"""The original private validator explicitly registers its existing resources for one dated Testnet order."""
import asyncio,hashlib,importlib,importlib.util,json,os,ssl,sys,time
from pathlib import Path
from functools import lru_cache
from starlette.responses import JSONResponse
from uvicorn.protocols.http.h11_impl import H11Protocol
from . import field_registration as f

class FieldTLSHTTP(H11Protocol):
    """Bind the actual verified TLS peer to this connection's ASGI state, independent of HTTP headers."""
    def connection_made(self,transport):
        super().connection_made(transport)
        tls=transport.get_extra_info('ssl_object')
        cert=tls.getpeercert(binary_form=True) if tls and tls.context.verify_mode==ssl.CERT_REQUIRED else b''
        self.app_state=dict(self.app_state,solslot_validator_peer=hashlib.sha256(cert).hexdigest() if cert else None)

PINS={'tonight':'29c9e8d52c7780c95192daf15fe9eaaa42ffaea8dae46aa706334de6d46c598a','tomorrow':'0022f3ba4710ef2c89fa4f07a273710ec74270b3b422183833588388982100a4'}
@lru_cache(maxsize=2)
def library(day):
    if day=='on-demand':
        sealed=f.code_enrollment();head=sealed['head'];pin=sealed['apiInventory']
    else:head=f.SLOTS[day][3];pin=PINS[day]
    base=Path('/opt/solslot/field-card-'+head[:12]);pkg=base/'release/api/solslot_api'
    m=f.document(f.protected(base/'staged-source.json',32768))
    if (m['source'],m['schedule'],m['protocol'])!=(head,day,'9ea37807ecedf7271779051b67b0d72871bacf8b') or m['role'] not in ('signer0','signer1'):raise ValueError('Dated source differs')
    rows={}
    for p in sorted(pkg.rglob('*')):
        if p.is_symlink():raise ValueError('Linked package file')
        if p.is_file() and '__pycache__' not in p.parts:
            rows[str(p.relative_to(pkg.parent))]=hashlib.sha256(f.protected(p,4*1024*1024)).hexdigest()
    if hashlib.sha256(json.dumps(rows,sort_keys=True,separators=(',',':')).encode()).hexdigest()!=pin:raise ValueError('Installed committee source differs')
    name='_solslot_registered_validator_'+head
    spec=importlib.util.spec_from_file_location(name,pkg/'__init__.py',submodule_search_locations=[str(pkg)])
    module=importlib.util.module_from_spec(spec);sys.modules[name]=module;spec.loader.exec_module(module)
    return lambda n:importlib.import_module(name+'.'+n)

async def handle_order(settings,ledger,provider,row,operation,raw):
    release,purchase,batch,head,*_=f.terms(row,time.time())
    index=settings.signer_index
    if (index not in (0,1) or settings.network!='testnet11' or settings.stripe_mode!='test' or
        settings.stripe_settlement_enabled or not settings.vault_card_settlement_enabled or
        not settings.vault_card_reservations_enabled or not ledger or not ledger.healthcheck() or not provider):
        raise ValueError('Private original validator unavailable')
    pkg=library(row['schedule'])
    path='/etc/solslot/independent-field-validator/'+row['schedule']+'-scope.json'
    if row['schedule']=='on-demand':
        from .vault_card_field.on_demand_binding import SCOPE_FILE
        path=str(SCOPE_FILE)
    immutable=f.protected(path,16384)
    if '0x'+hashlib.sha256(immutable).hexdigest()!=release:raise ValueError('Different immutable card terms')
    # Consume the original settings only in their enrolled validator. No private key crosses this boundary.
    settings=settings.model_copy(update={'vault_card_release_sha256':release,'vault_card_release_file':path})
    if operation==f.HOLD:
        reserve=pkg('vault_card_reservations')
        return await reserve.sign_reservation(settings,ledger,provider,reserve.ReservationRequest.model_validate_json(raw))
    proof=await pkg('vault_card_settlement').validator_proof(settings,provider)
    order=proof.evidence.order
    if (proof.release,order.purchase_id,order.batch_hash)!=(release,purchase,batch):raise ValueError('Native source changed')
    if operation==f.GET:
        return dict(releaseId=release,purchaseId=purchase,batchHash=batch,
            reservedCoinIds=list(order.reserved_coin_ids),network=order.network,signerIndex=index,
            validatorPubkey=settings.roster_pubkeys[index],**(getattr(proof,'bank_reader',None) or {}))
    request=pkg('validator_app').StripeSettlementSignRequest.model_validate_json(raw)
    signed=await pkg('validator_service').sign_current_stripe_settlement(settings,ledger,request.claim,request.claimHash,proof=proof,provider=provider)
    return dict(claimHash=request.claim.canonical_hash(),signerIndex=index,validatorPubkey=settings.roster_pubkeys[index],signature=signed)

async def report_original_native(ordinary,settings):
    """Publish only the selected order's public references from the already running private read provider."""
    from .vault_card_field import on_demand_binding as bounds
    while True:
        try:
            scope=bounds.protected_json(bounds.SCOPE_FILE)
            release=bounds.scope_reference(scope)
            if not scope['validFrom']<=time.time()<scope['paymentExpiresAt']-1950-900:return
            if settings.network!='testnet11' or settings.stripe_mode!='test' or settings.signer_index not in (0,1):return
            provider=ordinary.state.generation_provider
            observe=library('on-demand')('vault_card_field.on_demand_order').native_observation
            async with asyncio.timeout(120):
                try:
                    pre=f.document(f.protected('/etc/solslot/independent-field-validator/ready-to-check-native.json',1024))
                except FileNotFoundError:pre=None
                pending=pre is not None
                if pending and (set(pre)!={'scope','bindingSha256'} or pre.get('scope')!=release):
                    raise ValueError('Different provisional native registration')
                b=await observe(settings,provider,check_pending=pending)
            if (pending and pre['bindingSha256']!=bounds.check(b)) or (b['releaseId'],b['scope'])!=(release,scope):raise ValueError('Unconfirmed original scope')
            evidence=dict(state=('ORIGINAL_VALIDATOR_PENDING_AND_NATIVE_VERIFIED' if pending else 'ORIGINAL_VALIDATOR_CONFIRMED_NATIVE_REFERENCE'),action=f.ACTION,release=release,
                          bindingSha256=bounds.check(b),signerIndex=settings.signer_index,
                          source=f.code_enrollment()['head'],checkedAt=int(time.time()),
                          native={k:b[k] for k in ('purchaseId','batchHash','vaultCoinId','ownerPublicKey','reservedCoinIds')})
            print(json.dumps(evidence,sort_keys=True,separators=(',',':')),flush=True)
            if pending:return
            await asyncio.sleep(30)
        except (FileNotFoundError,ValueError,KeyError,TimeoutError,TypeError,AttributeError,RuntimeError,OSError):
            # No scope or safe read yet. Bank requests and its own original processing remain independent.
            await asyncio.sleep(7)

class EnrolledValidator:
    def __init__(self,ordinary,settings,*,load=f.registered,clock=time.time,handle=handle_order):
        self.ordinary,self.settings,self.load,self.clock,self.handle=ordinary,settings,load,clock,handle
    async def __call__(self,scope,receive,send):
        if scope['type']=='lifespan' and os.environ.get('SOLSLOT_ONE_NATIVE_CARD')=='1':
            task=None
            async def event(message):
                nonlocal task
                if message['type']=='lifespan.startup.complete':task=asyncio.create_task(report_original_native(self.ordinary,self.settings))
                await send(message)
            try:return await self.ordinary(scope,receive,event)
            finally:
                if task:
                    task.cancel()
                    try:await task
                    except asyncio.CancelledError:pass
        if scope['type']!='http':return await self.ordinary(scope,receive,send)
        headers=scope['headers'];marks=[v for k,v in headers if k==f.HEADER];modes=[v for k,v in headers if k==f.MODE]
        if not marks and not modes:return await self.ordinary(scope,receive,send)
        status=503;answer={'detail':'FIELD_VALIDATOR_UNAVAILABLE'}
        try:
            if (scope.get('scheme')!='https' or scope.get('state',{}).get('solslot_validator_peer')!=f.TLS_PEER or
                scope.get('query_string') or scope.get('raw_path')!=scope['path'].encode('ascii') or len(marks)!=1 or modes not in ([],[b'audit'])):raise ValueError('Unregistered original application')
            now=self.clock();row=self.load();release,purchase,*_=f.terms(row,now)
            if marks!=[release.encode('ascii')]:raise ValueError('Different release')
            raw=bytearray()
            while True:
                evt=await receive()
                if evt['type']!='http.request' or len(raw)+len(evt.get('body',b''))>262144:raise ValueError('Incomplete original request')
                raw.extend(evt.get('body',b''))
                if not evt.get('more_body'):break
            op=(scope['method'],scope['path']);f.check(row,*op,raw,self.clock(),audit=bool(modes))
            ledger=self.ordinary.state.validator_ledger
            if modes:answer=f.ledger_counts(ledger,row,self.settings.signer_index,self.clock())
            else:answer=await self.handle(self.settings,ledger,self.ordinary.state.generation_provider,row,op,raw)
            status=200
        except (OSError,KeyError,ValueError,TypeError,RuntimeError,TimeoutError):
            pass
        await JSONResponse(answer,status,headers={'Cache-Control':'private, no-store'})(scope,receive,send)
