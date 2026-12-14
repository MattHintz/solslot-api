"""Save the verified buyer's original card basket. This process has no payment credential."""
import asyncio
import re
import time

from chia_rs.sized_bytes import bytes32
from fastapi import HTTPException
from starlette.responses import JSONResponse

from .generation_chain_evidence import current_evidence_unchanged
from .mainnet_card_receipts import HASH, PRIVATE, full_session, match_owner
from .payment_purchase_store import get_payment_purchase_store
from .vault_card_checkout import CardClick, KNOWN_ERRORS, dto
from .vault_card_store import VaultCardStore
from .vault_card_window import card_intake_deadline

PATH=re.compile(rf'/customer/purchases/({HASH})/card/({HASH})/request')


async def click(request,s,*,intent="prepare"):
    if request.query_params:
        raise HTTPException(400,'A card request does not accept query parameters.')
    if request.method=='GET':
        return None
    if (request.headers.getlist('origin')!=[s.generation_customer_public_origin]
            or request.headers.get('sec-fetch-site','same-origin')!='same-origin'):
        raise HTTPException(403,'Open this request on the customer site.')
    if request.headers.get('content-type','').split(';')[0].strip()!='application/json':
        raise HTTPException(415,'Send the displayed order as JSON.')
    raw=bytearray()
    async for chunk in request.stream():
        if len(raw)+len(chunk)>1024:
            raise HTTPException(413,'The order request is too large.')
        raw.extend(chunk)
    try:
        result=CardClick.model_validate_json(bytes(raw))
    except ValueError as exc:
        raise HTTPException(400,'An exact purchase and basket are required.') from exc
    if result.intent!=intent:
        raise HTTPException(409,'Payment is closed until delivery is reserved and funded.')
    return result


def present(s,order,requested):
    result=dto(s,order.vault_launcher_id,order.collection_id,'AWAITING_RESERVATION' if requested else 'REVIEW',order,requested)
    result.update(paymentAvailable=False,reservationConfirmed=False)
    return JSONResponse(result,headers={**PRIVATE,'X-Solslot-Generation-Id':s.deployment_generation_id,
                                      'X-Solslot-Vault-Destination':order.destination_puzzle_hash})


async def buyer_request(request,s,vault,collection):
    try:
        async with asyncio.timeout(110):
            state=request.app.state
            claims=full_session(s,request,vault)
            action=await click(request,s)
            native=state.mainnet_card_intake
            scope=native.scope
            if (vault,collection)!=(scope.vaultLauncherId,scope.collectionId):
                raise HTTPException(404,'No approved card order is available here.')
            admission=state.generation_admission
            native.check_profile()
            tip=await state.mainnet_receipt_custody.current(bytes32.from_hexstr(vault))
            kind,key,destination=match_owner(claims,vault,tip,s.deployment_generation_id)
            store=VaultCardStore(s.payment_purchase_db_path)
            old=store.by_release(native.release_id)

            def bind(order):
                if ((order.network,order.mode,order.generation_id,order.generation_anchor_hash,order.release_id,order.account_id,
                     order.vault_launcher_id,order.collection_id,order.deed_launcher_ids,order.original_coin_ids,
                     order.owner_auth_type,order.owner_key,order.destination_puzzle_hash)
                     !=('mainnet','live',s.deployment_generation_id,s.generation_chain_anchor_hash,native.release_id,s.stripe_account_id,
                        vault,collection,scope.deedLauncherIds,scope.originalCoinIds,kind,'0x'+key.hex(),destination)):
                    raise HTTPException(409,'The original card request no longer matches this vault.')
                if action and (action.purchaseId,action.batchHash)!=(order.purchase_id,order.batch_hash):
                    raise HTTPException(409,'Review the current deed order before saving.')

            def active():
                if not scope.validFrom<=int(time.time())<card_intake_deadline(scope.expiresAt):
                    raise HTTPException(409,'This order is closed for new requests.')

            if old:
                bind(old)
                # Once saved, the authenticated receipt owns all subsequent state, including refunds and closes.
                with admission.request_context():
                    full_session(s,request,vault)
                    retained=get_payment_purchase_store(s.payment_purchase_db_path).get(old.purchase_id)
                    if (not retained or retained.inventory_state!='UNRESERVED' or old.session_id or store.dispatch(old.purchase_id)
                            or int(time.time())>=card_intake_deadline(old.expires_at)):
                        raise HTTPException(409,'Open the original saved payment receipt.')
                    return present(s,old,True)
            active()
            evidence=await native.from_primary(admission.anchor,admission.provider)
            order=evidence.order.check()
            bind(order)
            if (tip.coin!=evidence.vault.coin or order.vault_coin_id!='0x'+tip.coin.name().hex()
                    or evidence.inventory.evidence.registry.state.pause_mask & 8
                    or await native.stage(evidence,admission.provider)!=('AVAILABLE',None)):
                raise HTTPException(409,'The selected original deeds are unavailable.')
            if not await current_evidence_unchanged(evidence.inventory.evidence,provider=admission.provider):
                raise HTTPException(409,'Inventory changed before the order could be saved.')
            # Recheck the owner coin and session after network I/O. SQLite commits before acknowledgement.
            latest=await state.mainnet_receipt_custody.current(bytes32.from_hexstr(vault))
            with admission.request_context():
                current=full_session(s,request,vault)
                if (latest.coin!=tip.coin or current['jti']!=claims['jti']
                        or (kind,key,destination)!=match_owner(current,vault,latest,s.deployment_generation_id)):
                    raise HTTPException(409,'The vault changed during the order review.')
                active()
                if action:
                    # The retained offer is inert. Saving it first makes an interrupted save safe to retry.
                    native.retain(get_payment_purchase_store(s.payment_purchase_db_path),evidence,int(time.time()))
                    order=store.save(order)
                return present(s,order,action is not None)
    except HTTPException as exc:
        return JSONResponse({'detail':exc.detail},status_code=exc.status_code,headers=PRIVATE)
    except KNOWN_ERRORS:
        return JSONResponse({'detail':'The original card order could not be verified yet.'},status_code=503,headers=PRIVATE)
