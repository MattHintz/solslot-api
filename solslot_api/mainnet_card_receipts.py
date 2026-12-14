"""Private, read-only card receipt for a signed-in mainnet vault owner."""
import asyncio
import re
import time
from collections import OrderedDict

from chia_rs.sized_bytes import bytes32
from fastapi import HTTPException
from starlette.responses import JSONResponse

from solslot_puzzles.vault_driver import AUTH_TYPE_BLS, AUTH_TYPE_SECP256K1, puzzle_hash_for_p2_vault
from .admin_roster import address_from_compressed_pubkey
from .credential_auth import read_vault_session_claims
from .generation_chain_evidence import resolve_generation_chain
from .generation_customer_context import customer_bindings_from_evidence
from .generation_customer_vault import resolve_native_identity_vault
from .generation_preparation import read_generation_preparation
from .vault_card_checkout import historical_for_owner, KNOWN_ERRORS
from .vault_chain_evidence import read_vault_coin

HASH=r'0x[0-9a-f]{64}'
PATH=re.compile(rf'/customer/purchases/({HASH})/card/({HASH})')
PRIVATE={'Cache-Control':'private, no-store','Vary':'Cookie, Authorization'}


class ReceiptCustody:
    """Reuse validated ancestry only while its exact unspent tip is still on chain."""
    def __init__(self,s,admission):
        self.settings=s
        self.admission=admission
        self.bindings=None
        self.last_bindings=0.0
        self.tips=OrderedDict()
        self.lock=asyncio.Lock()

    async def current(self,launcher):
        a=self.admission
        async with asyncio.timeout(65),self.lock:
            now=time.monotonic()
            if self.bindings is None or now-self.last_bindings >= 20:
                chain=await resolve_generation_chain(a.anchor,provider=a.provider)
                prep=read_generation_preparation(self.settings,include_mainnet=True)
                bindings=customer_bindings_from_evidence(prep,a.anchor,chain)
                if self.bindings != bindings:
                    self.tips.clear()
                self.bindings,self.last_bindings=bindings,now
            tip=self.tips.get(launcher)
            if tip is not None:
                cid=tip.coin.name()
                record=read_vault_coin(await a.provider.get_coin_record_by_name_primary('0x'+cid.hex()),cid)
                if (record.coin==tip.coin and record.confirmed_height==tip.confirmed_height and not record.spent_height):
                    self.tips.move_to_end(launcher)
                    return tip
                self.tips.pop(launcher)
            current=await resolve_native_identity_vault(bindings=self.bindings,launcher=launcher,provider=a.provider,network='mainnet')
            self.tips[launcher]=current
            if len(self.tips)>128:
                self.tips.popitem(last=False)
            return current


def confirmed_owner(vault,tip,generation):
    if not (tip.network=='mainnet' and tip.identity_verified and tip.launcher==bytes32.from_hexstr(vault)
            and '0x'+tip.generation.hex()==generation):
        raise ValueError('Missing current production vault lineage')
    _,fields=tip.inner.uncurry()
    values=list(fields.as_iter())
    public_key,auth=values[1].as_atom(),values[2].as_int()
    if auth == AUTH_TYPE_BLS:
        identity,kind='0x'+public_key.hex(),'chia_bls'
    elif auth == AUTH_TYPE_SECP256K1:
        identity,kind=address_from_compressed_pubkey('0x'+public_key.hex()).lower(),'evm'
    else:
        raise ValueError('Unsupported confirmed vault owner')
    from solslot_puzzles.generation_vault import vault_module
    if tip.inner.uncurry()[0].get_tree_hash()!=vault_module('mainnet').get_tree_hash():
        raise ValueError('Unexpected mainnet owner signature domain')
    return auth,public_key,identity,kind


def match_owner(claims,vault,tip,generation):
    auth,public_key,identity,kind=confirmed_owner(vault,tip,generation)
    if claims['authType']!=kind or claims['sub'].lower()!=identity:
        raise HTTPException(403,'The wallet no longer controls this vault.')
    return auth,public_key,'0x'+puzzle_hash_for_p2_vault(tip.launcher).hex()


def full_session(settings,request,vault):
    claims=read_vault_session_claims(settings,request,vault)
    # A credential issued without a lifetime or explicit full-vault scope cannot authorize a receipt.
    if (not isinstance(claims.get('sub'),str) or not isinstance(claims.get('jti'),str) or not claims['jti'] or claims.get('scope')!='vault'
            or type(claims.get('iat')) is not int or type(claims.get('exp')) is not int
            or not 0 < claims['exp']-claims['iat'] <= settings.vault_session_ttl_seconds):
        raise HTTPException(403,'A current full vault-owner session is required.')
    return claims


async def saved_receipt(request,settings,vault,collection):
    try:
        params=request.query_params
        if list(params.keys())!=['purchase'] or len(params.getlist('purchase'))!=1 or not re.fullmatch(HASH,params['purchase']):
            raise HTTPException(400,'A single original purchase reference is required.')
        claims=full_session(settings,request,vault)
        state=request.app.state
        tip=await state.mainnet_receipt_custody.current(bytes32.from_hexstr(vault))
        auth,key,destination=match_owner(claims,vault,tip,settings.deployment_generation_id)
        with state.generation_admission.request_context():
            # A network ancestry read can outlive a session near its expiry.
            if full_session(settings,request,vault)['jti']!=claims['jti']:
                raise HTTPException(401,'Sign in again to check this receipt.')
            result=historical_for_owner(request,settings,vault,collection,params['purchase'],auth,key)
        if result.get('destinationPuzzleHash')!=destination:
            raise ValueError('Order delivery puzzle differs from the verified owner vault')
        if result['state']=='DELIVERED':
            delivery=result.get('delivery',{})
            deeds=delivery.get('deeds',[])
            if ([d['launcherId'] for d in deeds]!=result.get('deedLauncherIds')
                    or [d['outputCoinId'] for d in deeds]!=delivery.get('deedOutputCoinIds')):
                raise ValueError('Both final deed outputs must match the saved basket')
        return JSONResponse(result,headers={**PRIVATE,'X-Solslot-Generation-Id':settings.deployment_generation_id,
                                          'X-Solslot-Vault-Destination':destination})
    except HTTPException as exc:
        return JSONResponse({'detail':exc.detail},status_code=exc.status_code,headers=PRIVATE)
    except KNOWN_ERRORS:
        return JSONResponse({'detail':'The mainnet receipt could not be verified yet.'},status_code=503,headers=PRIVATE)
