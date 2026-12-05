"""Post-genesis customer sign-in for a retained card order or its reviewed vault."""
import asyncio
import re
from dataclasses import dataclass

from chia_rs.sized_bytes import bytes32
from fastapi import HTTPException
from starlette.responses import JSONResponse

from .credential_auth import (MAINNET_BUYER_COOKIE, OwnerChallengeRequest, _issue_bound_challenge,
                              _verify_bound_challenge, issue_vault_session, vault_session_payload)
from .generation_customer_routes import CurrentGeneration, SessionSignature
from .mainnet_card_receipts import HASH, PRIVATE, confirmed_owner
from .vault_card_checkout import KNOWN_ERRORS
from .vault_card_store import VaultCardStore

PROFILE='/customer/session/profile'
LOGIN=re.compile(rf'/customer/session/({HASH})/(challenge|connect|disconnect)')
COOKIE_PATH='/protocol-api/mainnet'


@dataclass(frozen=True)
class ChainOwner:
    launcher_id: bytes32
    owner_pubkey: bytes
    auth_type: int
    owner_evm_address: str|None


async def input_document(request,s,route):
    if (request.headers.getlist('origin')!=[s.generation_customer_public_origin]
            or request.headers.get('sec-fetch-site','same-origin')!='same-origin'):
        raise HTTPException(403,'Open this sign-in on the customer site.')
    if request.headers.get('content-type','').split(';')[0].strip()!='application/json':
        raise HTTPException(415,'Send the sign-in message as JSON.')
    raw=bytearray()
    async for part in request.stream():
        if len(raw)+len(part)>2048: raise HTTPException(413,'The sign-in message is too large.')
        raw.extend(part)
    try:
        model=SessionSignature if route=='connect' else CurrentGeneration
        parsed=model.model_validate_json(bytes(raw))
    except ValueError as exc:
        raise HTTPException(400,'The vault sign-in details are invalid.') from exc
    if parsed.generation_id!=s.deployment_generation_id:
        raise HTTPException(409,'The customer site and launch service disagree on the network generation.')
    return parsed


async def buyer_login(request,s):
    try:
        if request.query_params: raise HTTPException(400,'Sign-in does not accept a return URL.')
        if request.scope['path']==PROFILE:
            return JSONResponse({'schema':'solslot.mainnet-buyer-session.v1','network':'mainnet',
                'generationId':s.deployment_generation_id,'evmChainId':s.eip712_chain_id,
                'walletTypes':['chia_bls','evm']},headers=PRIVATE)
        vault,route=LOGIN.fullmatch(request.scope['path']).groups()
        body=await input_document(request,s,route)
        if route=='disconnect':
            response=JSONResponse({'disconnected':True},headers=PRIVATE)
            response.delete_cookie(MAINNET_BUYER_COOKIE,path=COOKIE_PATH,secure=True,httponly=True,samesite='strict')
            return response
        state=request.app.state
        # Reject arbitrary launcher guesses before issuing any primary-node reads.
        scoped=vault==state.mainnet_card_intake.scope.vaultLauncherId
        if not scoped:
            with VaultCardStore(s.payment_purchase_db_path).db() as db:
                exists=db.execute("""SELECT 1 FROM vault_card_orders WHERE
                    json_extract(document,'$.vault_launcher_id')=? AND json_extract(document,'$.generation_id')=?
                    AND json_extract(document,'$.network')='mainnet' AND json_extract(document,'$.account_id')=?
                    AND json_extract(document,'$.mode')='live' LIMIT 1""",(vault,s.deployment_generation_id,s.stripe_account_id)).fetchone()
            if not exists: raise HTTPException(404,'There is no customer card review for this vault.')
        async with asyncio.timeout(70):
            tip=await state.mainnet_receipt_custody.current(bytes32.from_hexstr(vault))
        with state.generation_admission.request_context():
            auth,key,identity,kind=confirmed_owner(vault,tip,s.deployment_generation_id)
            # New requests are scoped to the approved release. Owners of older retained orders can always reconnect.
            if not scoped and not VaultCardStore.owner_orders(
                    s.payment_purchase_db_path,vault=vault,owner_key='0x'+key.hex(),auth_type=auth,
                    generation=s.deployment_generation_id,network='mainnet',account=s.stripe_account_id,mode='live',limit=1):
                raise HTTPException(404,'There is no customer card review for this vault.')
            record=ChainOwner(tip.launcher,key,auth,identity if kind=='evm' else None)
            payload=vault_session_payload(s)
            ledger=state.mainnet_buyer_sessions
            if route=='challenge':
                challenge=_issue_bound_challenge(s,vault,OwnerChallengeRequest(action='session_login',payload=payload),record,ledger)
                return JSONResponse(challenge.model_dump(),headers=PRIVATE)
            verified=_verify_bound_challenge(s,vault,'session_login',payload,body.ownerAuth,record,ledger)
            token,session=issue_vault_session(s,verified)
            response=JSONResponse(session.model_dump(),headers=PRIVATE)
            response.set_cookie(MAINNET_BUYER_COOKIE,token,max_age=s.vault_session_ttl_seconds,
                                path=COOKIE_PATH,secure=True,httponly=True,samesite='strict')
            return response
    except HTTPException as exc:
        return JSONResponse({'detail':exc.detail},status_code=exc.status_code,headers=PRIVATE)
    except KNOWN_ERRORS:
        return JSONResponse({'detail':'Could not verify this mainnet vault yet.'},status_code=503,headers=PRIVATE)
