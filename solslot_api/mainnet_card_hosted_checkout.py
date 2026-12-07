"""A signed-in owner can create or resume only the original, funded mainnet card order."""
import asyncio
import re
import time
from contextlib import closing

from chia_rs.sized_bytes import bytes32
from fastapi import HTTPException
from starlette.responses import JSONResponse

from .generation_chain_evidence import current_evidence_unchanged
from .mainnet_card_buyer_request import click
from .mainnet_card_checkout_health import probe
from .mainnet_card_receipts import HASH,PRIVATE,full_session,match_owner
from .payment_purchase_store import get_payment_purchase_store
from .vault_card_checkout import KNOWN_ERRORS,dto,same_original
from .vault_card_events import ALERTS,PAID,CardInbox
from .vault_card_provider import VaultCardProvider,checked_session,session_params
from .vault_card_store import VaultCardStore
from .vault_card_window import card_intake_deadline

PATH=re.compile(rf'/customer/purchases/({HASH})/card/({HASH})/hosted-session')
CALLBACK='https://solslot.com/protocol-api/mainnet/stripe/vault-card/webhook'


class CheckoutProvider(VaultCardProvider):
    """This process can create Checkout Sessions. It cannot issue refunds or move coins."""
    def __init__(self,s,*,transport=None):
        super().__init__(s,transport=transport)
        self.key=super()._credential()
    def _credential(self):return self.key
    async def _api(self,method,path,*,key=None,params=None,data=None):
        if not (method=='POST' and path=='/v1/checkout/sessions' and key and data and not params
                or method=='GET' and not data and not key and (path in ('/v1/account','/v1/checkout/sessions',
                '/v1/webhook_endpoints/'+self.settings.mainnet_card_stripe_destination_id)
                or re.fullmatch(r'/v1/checkout/sessions/cs_live_[A-Za-z0-9]+',path))):
            raise ValueError('Unsupported hosted checkout operation')
        return await super()._api(method,path,key=key,params=params,data=data)
    async def available(self, *, require_payouts):
        account = await self.account()
        if account.get('charges_enabled') is not True:
            return False
        if require_payouts and account.get('payouts_enabled') is not True:
            return False
        endpoint=await self._resource('webhook_endpoints',self.settings.mainnet_card_stripe_destination_id,'we_[A-Za-z0-9]+')
        ev=endpoint.get('enabled_events')
        return (endpoint.get('object')=='webhook_endpoint' and endpoint.get('status')=='enabled'
                and endpoint.get('url')==CALLBACK and isinstance(ev,list) and all(isinstance(x,str) for x in ev)
                and ('*' in ev or (ALERTS|{PAID}).issubset(ev)))


def live_provider(s):return CheckoutProvider(s)


def mark_receiver_ready(settings,inbox,now):
    from .vault_card_events import signing_key
    # Never share the webhook credential with the buyer-facing process.
    signing_key(settings.vault_card_webhook_key_file)
    with closing(inbox.connect()) as db,db:
        db.execute("CREATE TABLE IF NOT EXISTS mainnet_card_receiver_health (generation TEXT, account TEXT, checked_at INTEGER, PRIMARY KEY (generation,account))")
        db.execute("INSERT INTO mainnet_card_receiver_health VALUES(?,?,?) ON CONFLICT(generation,account) DO UPDATE SET checked_at=excluded.checked_at WHERE mainnet_card_receiver_health.checked_at<excluded.checked_at-10 OR mainnet_card_receiver_health.checked_at>excluded.checked_at",
                   (settings.deployment_generation_id,settings.stripe_account_id,now))


def receiver_ready(settings,inbox,now):
    with closing(inbox.connect()) as db:
        row=db.execute("SELECT checked_at FROM mainnet_card_receiver_health WHERE generation=? AND account=?",
                       (settings.deployment_generation_id,settings.stripe_account_id)).fetchone()
    from .mainnet_card_refunds import refund_ready
    return bool(row and type(row[0]) is int and 0<=now-row[0]<=45 and refund_ready(inbox,settings,now))


async def existing_session(store,o,provider,now,create,deadline,before_send):
    """Persist the exact original provider result before returning any link."""
    dispatch=store.dispatch(o.purchase_id)
    if o.session_id:
        return checked_session(o,await provider.retrieve_session(o.session_id),expected_expiry=o.session_expires_at)
    if dispatch is not None:
        if not create: return None
        if not dispatch['first_dispatch']<=now<min(dispatch['first_dispatch']+23*3600,dispatch['session_expires_at']):
            raise ValueError('An old card dispatch requires reconciliation')
        session=await provider.find_dispatched_session(o,dispatch,now=now)
        if session is not None:
            checked_session(o,session,expected_expiry=dispatch['session_expires_at'])
            store.bind_session(o.purchase_id,session['id'],session.get('payment_intent'))
            return session
    if not create: return None
    await before_send()
    now=int(time.time())
    if now>=card_intake_deadline(o.expires_at):
        raise ValueError('Original order can no longer create a Checkout Session')
    params=dispatch['params'] if dispatch else session_params(o,'https://solslot.com',now)
    if dispatch is None:
        params['expires_at']=str(deadline)
    if int(params['expires_at'])!=deadline or not now+1830<=deadline<=min(now+86400,o.expires_at-120):
        raise ValueError('Insufficient payment time')
    body=store.begin_dispatch(o,params,now=now)
    if body is None:
        old=store.get(o.purchase_id)
        return checked_session(old,await provider.retrieve_session(old.session_id),expected_expiry=old.session_expires_at)
    if int(body['expires_at'])!=deadline:
        raise ValueError('The original dispatch changed while checking coverage')
    reply=await provider.create_session(o,body)
    checked_session(o,reply,expected_expiry=int(body['expires_at']))
    store.bind_session(o.purchase_id,reply['id'],reply.get('payment_intent'))
    return reply


async def hosted_request(request,s,vault,collection):
    try:
        async with asyncio.timeout(150):
            state=request.app.state
            first=full_session(s,request,vault)
            action=await click(request,s,intent='checkout')
            native=state.mainnet_card_intake
            if (vault,collection)!=(native.scope.vaultLauncherId,native.scope.collectionId):
                raise HTTPException(404,'Original order unavailable.')
            native.check_profile()
            store=VaultCardStore(s.payment_purchase_db_path)
            ledger=get_payment_purchase_store(s.payment_purchase_db_path)
            o=store.by_release(native.release_id)
            if o is None:raise HTTPException(404,'Save the original order first.')
            tip=await state.mainnet_receipt_custody.current(bytes32.from_hexstr(vault))
            auth,key,dest=match_owner(first,vault,tip,s.deployment_generation_id)
            if ((o.network,o.mode,o.account_id,o.generation_id,o.generation_anchor_hash,o.vault_launcher_id,o.destination_puzzle_hash,
                 o.collection_id,o.deed_launcher_ids,o.original_coin_ids,o.owner_auth_type,o.owner_key)!=
                ('mainnet','live',s.stripe_account_id,s.deployment_generation_id,s.generation_chain_anchor_hash,vault,dest,collection,
                native.scope.deedLauncherIds,native.scope.originalCoinIds,auth,'0x'+key.hex()) or o.bank_payment_configuration):
                raise HTTPException(409,'Original order and current vault disagree.')
            if action and (action.purchaseId,action.batchHash)!=(o.purchase_id,o.batch_hash):
                raise HTTPException(409,'Review the original basket before paying.')
            admission=state.generation_admission
            def owner():
                with admission.request_context():
                    if full_session(s,request,vault)['jti']!=first['jti']:
                        raise HTTPException(401,'Sign in again for the original order.')
            def present(status,confirmed=False,available=False,url=None):
                owner()
                doc=dto(s,vault,collection,status,o,True)
                doc.update(reservationConfirmed=confirmed,paymentAvailable=available)
                if url and action:doc['checkoutUrl']=url
                return JSONResponse(doc,headers={**PRIVATE,'X-Solslot-Generation-Id':s.deployment_generation_id,'X-Solslot-Vault-Destination':dest})
            def retained():
                row=ledger.get(o.purchase_id)
                inbox=CardInbox(s.payment_purchase_db_path)
                if (row.purchase_artifact!=o.batch or row.deed_launcher_ids!=o.deed_launcher_ids or row.external_message
                        or ledger.checkout_hold(o.purchase_id) or ledger.checkout_terminal(o.purchase_id)
                        or inbox.settlement(o.purchase_id) or inbox.expired(o.purchase_id) or inbox.review(o.purchase_id)):
                    raise HTTPException(409,'View the original receipt for the latest payment status.')
                return row
            row=retained()
            now=int(time.time())
            if now>=o.expires_at or not native.scope.validFrom<=now<native.scope.expiresAt: return present('EXPIRED')
            if row.inventory_state!='CONFIRMED' or not row.inventory_confirmation_height:
                return present('AWAITING_RESERVATION')
            evidence=await native.from_primary(admission.anchor,admission.provider)
            if (not same_original(o,evidence.order) or evidence.vault.coin!=tip.coin
                    or evidence.inventory.evidence.registry.state.pause_mask & 8
                    or await native.stage(evidence,admission.provider)!=('CONFIRMED',row.inventory_confirmation_height)
                    or not await current_evidence_unchanged(evidence.inventory.evidence,provider=admission.provider)):
                raise HTTPException(409,'The reserved deeds or their owner changed.')
            dispatch=store.dispatch(o.purchase_id)
            deadline=o.session_expires_at or (dispatch['session_expires_at'] if dispatch else min(now+86400,o.expires_at-120))
            if deadline<=now:return present('EXPIRED',True)
            if not dispatch and now>=card_intake_deadline(o.expires_at):return present('EXPIRED',True)
            provider=live_provider(s)
            checked=int(time.time())
            if (not receiver_ready(s,CardInbox(s.payment_purchase_db_path),int(time.time()))
                    or not await provider.available(require_payouts=dispatch is None and not o.session_id)
                    or not await probe(o,deadline)):
                return present('AWAITING_RESERVATION',True)
            async def current_owner():
                latest=await state.mainnet_receipt_custody.current(bytes32.from_hexstr(vault))
                if latest.coin!=tip.coin or match_owner(first,vault,latest,s.deployment_generation_id)!=(auth,key,dest):
                    raise HTTPException(409,'Vault authority changed before checkout.')
                owner()
                if retained()!=row: raise HTTPException(409,'The original reservation changed.')
            async def before_send():
                # A search for a previously dispatched Session can cross the worker freshness window.
                stale=int(time.time())-checked>=15
                if (dispatch is not None or stale) and not await provider.available(require_payouts=True):
                    raise HTTPException(503,'Card checkout is temporarily unavailable.')
                if (stale and (not await probe(o,deadline) or
                        await native.stage(evidence,admission.provider)!=('CONFIRMED',row.inventory_confirmation_height))):
                    raise HTTPException(503,'Delivery coverage needs a new check.')
                await current_owner()
                if not receiver_ready(s,CardInbox(s.payment_purchase_db_path),int(time.time())):
                    raise HTTPException(503,'The notification receiver is unavailable.')
            await current_owner()
            got=await existing_session(store,o,provider,int(time.time()),action is not None,deadline,before_send)
            if got is None:return present('READY',True,True)
            if got['status']!='open':return present('EXPIRED' if got['status']=='expired' else 'PROCESSING',True)
            if int(time.time())>=got['expires_at'] or retained()!=row:return present('PROCESSING',True)
            await current_owner()
            return present('CHECKOUT_OPEN',True,True,got['url'])
    except HTTPException as exc:
        return JSONResponse({'detail':exc.detail},status_code=exc.status_code,headers=PRIVATE)
    except KNOWN_ERRORS:
        return JSONResponse({'detail':'The original order or delivery readiness could not be verified.'},status_code=503,headers=PRIVATE)
