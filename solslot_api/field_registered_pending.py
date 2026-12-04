"""Select only the independent purchase on the existing two-signer pending-read operation."""
from . import field_registration as f
from .vault_card_field import on_demand_binding as binding, reference_card_profile as ref
from chia_rs import Coin
from chia_rs.sized_bytes import bytes32
ORDER='/etc/solslot/independent-field-validator/pending-order.json'
ORIGINAL='0x985f94630074ea217d92a3bbe39813e9d7a1757405773a345b449b699150d8e0'
def observed_order():
    b=f.document(f.protected(ORDER,16384));binding.check(b)
    if b['scope']!=binding.protected_json(binding.SCOPE_FILE) or b['templateSha256']!=binding.funding_profile(b['scope']):raise ValueError('Different card source')
    return b
async def inspect(field,body,provider,slots,now,load=observed_order):
    from solslot_api.generation_coin_evidence import read_confirmed_coin
    from solslot_api.vault_card_pending_read import native_coin_pending,SCHEMA
    b=load();seal=binding.check(b);s=b['scope']
    if not s['validFrom']<=now()<b['recoveryExpiresAt'] or (body['releaseId'],body['purchaseId'])!=(b['releaseId'],b['purchaseId']) or not binding.h32(body['coinId']):raise ValueError('Different native order')
    cid=body['coinId']
    import asyncio
    async with asyncio.timeout(12),slots:
        network,state=await asyncio.gather(provider.get_network_info_primary(),provider.get_blockchain_state_primary())
        if network.get('network_name')!='testnet11' or state['blockchain_state']['sync']['synced'] is not True or state['blockchain_state']['sync'].get('sync_mode') is True:raise ValueError('Local primary unavailable')
        if cid not in {b['vaultCoinId'],*b['originalCoinIds'],*b['reservedCoinIds']}:
            # Both return-coin and fee parent are immutable native continuations. The fixed receipt parent
            # emits just one two-mojo child; no customer can supply others to this read capability.
            parent=Coin(bytes32.from_hexstr(b['fundingSource']),bytes32.from_hexstr(ref.PUZZLE if b['schema']==ref.SCHEMA else ORIGINAL),s['maximumFeePerStageMojos']+4)
            r=read_confirmed_coin(await provider.get_coin_record_by_name_primary(cid),bytes32.from_hexstr(cid))
            if r.coin.parent_coin_info!=parent.name() or r.coin.amount!=2 or r.confirmed_height<=0:raise ValueError('Not the confirmed original receipt')
        pending=await native_coin_pending(provider.primary,cid)
    if binding.check(load())!=seal or not s['validFrom']<=now()<b['recoveryExpiresAt']:raise ValueError('Different original registration')
    return dict(schema=SCHEMA,**body,pending=pending,readUntil=b['recoveryExpiresAt'])

def in_original(ordinary,provider,*,load=observed_order,clock=None):
    import asyncio,json,time
    from starlette.responses import JSONResponse
    from solslot_api.generation_primary_reader import decode_request
    from solslot_api.vault_card_pending_read import ROUTE
    clock=clock or time.time
    # Share the existing eight-read limit with the bank handler. The original startup supplies it.
    slots=ordinary.state.field_pending_slots
    async def application(scope,receive,send):
        if scope['type']!='http' or scope.get('method')!='POST' or scope.get('path')!=ROUTE:return await ordinary(scope,receive,send)
        resp=lambda code:JSONResponse({'detail':'Native pending-read unavailable'},status_code=code,headers={'Cache-Control':'no-store'})
        if scope.get('client',(None,))[0] not in ('10.77.0.10','10.77.0.11'):return await resp(403)(scope,receive,send)
        data=bytearray()
        try:
            async with asyncio.timeout(10):
                while True:
                    event=await receive()
                    if event['type']!='http.request' or len(data)+len(event.get('body',b''))>512:raise ValueError
                    data.extend(event.get('body',b''))
                    if not event.get('more_body'):break
            body=decode_request(bytes(data))
            if not isinstance(body,dict) or set(body)!={'releaseId','purchaseId','coinId'}:raise ValueError
        except (ValueError,OSError,TimeoutError):return await resp(400)(scope,receive,send)
        try:b=load();binding.check(b)
        except (OSError,TypeError,KeyError,ValueError):b=None
        if b is None or body['releaseId']!=b['releaseId']:
            async def replay():return dict(type='http.request',body=bytes(data),more_body=False)
            return await ordinary(scope,replay,send)
        if scope.get('raw_path')!=ROUTE.encode() or scope.get('query_string'):return await resp(400)(scope,receive,send)
        try:answer=await inspect(b,body,provider,slots,clock,load=load)
        except (KeyError,OSError,RuntimeError,TypeError,AttributeError,ValueError,TimeoutError):return await resp(503)(scope,receive,send)
        return await JSONResponse(answer,headers={'Cache-Control':'no-store'})(scope,receive,send)
    return application
