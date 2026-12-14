"""Current vault customer checkout. The only hosted-session mutation requires an owner click."""
import asyncio
import logging
import sqlite3
import time
from dataclasses import replace
from types import SimpleNamespace
from pathlib import Path
from typing import Literal

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict

from .vault_card_window import card_intake_deadline
from .config import Settings, get_settings
from .credential_auth import verify_vault_session
from .generation_customer_routes import Identity, _origin
from .payment_purchase_store import get_payment_purchase_store
from .vault_card_events import CardInbox, card_status, signing_key
from .vault_card_funding_store import CardFundingJournal
from .vault_card_native import Hash,VaultCardNative
from .vault_card_provider import VaultCardProvider,checked_session,session_params
from .vault_card_progress import add_chain_estimate, confirmed_deeds, matches_payment, paid_delivery_progress
from .vault_card_reservations import reserve
from .vault_card_store import VaultCardStore
from .vault_stripe_protection import allocate_current_card_coverage,bound,current_card_coverage

router=APIRouter(prefix='/customer/purchases',tags=['vault-card-checkout'])
PRIVATE={'Cache-Control':'private, no-store'}
KNOWN_ERRORS=(ValueError,KeyError,LookupError,RuntimeError,OSError,TimeoutError,sqlite3.Error,httpx.HTTPError)
LOG=logging.getLogger(__name__)


class CardClick(BaseModel):
    model_config=ConfigDict(extra='forbid')
    purchaseId: Hash
    batchHash: Hash
    intent: Literal['prepare','checkout']


def dto(settings,vault,collection,state='UNAVAILABLE',order=None,requested=False,paid=False):
    result = dict(schema='solslot.vault-card-order.v1',state=state,network=settings.network,mode=settings.stripe_mode,
        generationId=settings.deployment_generation_id,collectionId=collection,vaultLauncherId=vault,
        purchaseId=order.purchase_id if order else None,batchHash=order.batch_hash if order else None,
        destinationPuzzleHash=order.destination_puzzle_hash if order else None,
        deedLauncherIds=list(order.deed_launcher_ids) if order else [],quantity=len(order.deed_launcher_ids) if order else 0,
        amountMinor=order.amount_minor if order else 0,currency='usd',expiresAt=order.expires_at if order else None,
        reservationRequested=requested,paymentReceived=paid)
    if order and order.payment_expires_at is not None:
        result["paymentExpiresAt"] = order.payment_expires_at
        result["checkoutCreationEndsAt"] = card_intake_deadline(order.expires_at, order.payment_expires_at)
    if order and order.bank_payment_configuration:
        result["paymentMethods"] = ["us_bank_account"]
        bank = CardInbox(settings.payment_purchase_db_path).bank_evidence(order)
        if bank:
            result["bankPayment"] = {"status": bank["status"], "updatedAt": bank["updatedAt"]}
    return result


def owner_context(request,settings,vault):
    owner=verify_vault_session(settings,request,vault)
    customers=getattr(request.app.state,'generation_customers',None)
    if customers is None:
        raise HTTPException(503,'Current vault service unavailable')
    snapshot=customers.current_vault_snapshot(vault)
    if (snapshot['owner'].lower()!=owner.owner_key.lower() or snapshot['authType']!=owner.auth_type
            or snapshot['generationId']!=settings.deployment_generation_id or snapshot['network']!=settings.network
            or snapshot['vault']['vaultLauncherId']!=vault):
        raise HTTPException(403,'Current owner or generation changed')
    return customers,snapshot


def same_original(first,second):
    return replace(first,session_id=None,payment_intent_id=None,session_expires_at=None)==replace(
        second,session_id=None,payment_intent_id=None,session_expires_at=None)


def funding_journal(app):
    worker = getattr(app.state, 'stripe_delivery_worker', None)
    funding = getattr(getattr(worker, 'submitter', None), 'funding_store', None)
    journal = getattr(funding, 'cards', None)
    return journal if isinstance(journal, CardFundingJournal) else None


def checkout_deadline(expires_at, bank_configuration, payment_expires_at=None):
    # Keep Stripe's minimum session lifetime and the original collection's settlement allowance.
    deadline = card_intake_deadline(expires_at, payment_expires_at)
    if bank_configuration:
        from .vault_bank_policy import BANK_COVERAGE_SECONDS
        deadline -= BANK_COVERAGE_SECONDS
    return deadline


def attach_closed_payment_window(document, store, order, now):
    if (document['reservationRequested'] and not document['paymentReceived'] and document['state'] != 'REVIEW_REQUIRED'
            and not order.session_id and not order.payment_intent_id
            and now >= checkout_deadline(order.expires_at,order.bank_payment_configuration,order.payment_expires_at)
            and not store.dispatch(order.purchase_id)):
        document['paymentWindowClosed'] = True
    return document


class VaultCardCheckout:
    def __init__(self,settings,native,store,purchases,provider,*,clock=time.time):
        self.settings,self.native,self.store,self.purchases,self.provider=settings,native,store,purchases,provider
        self.clock=clock
        self.lock=asyncio.Lock()
        self.reservation_requested = asyncio.Event()

    @classmethod
    def configured(cls,settings):
        if not settings.vault_card_checkout_enabled:
            return None
        native=VaultCardNative.configured(settings)
        if settings.vault_card_return_origin and settings.vault_card_return_origin!=settings.generation_customer_public_origin:
            raise ValueError('Card return origin differs from current vault checkout')
        purchases=get_payment_purchase_store(settings.payment_purchase_db_path)
        return cls(settings,native,VaultCardStore(settings.payment_purchase_db_path),purchases,VaultCardProvider(settings))

    def active_time(self):
        scope = self.native.scope
        from .vault_card_field import authorization as field
        if self.native.release_id == field.RELEASE:
            now = int(self.clock())
            deadline = field.buyer_deadline(self.settings, field.PURCHASE)
            if deadline is None:
                return field.INTAKE_FROM <= now <= field.LATEST_START
            return field.INTAKE_FROM <= now < deadline
        return scope.validFrom <= int(self.clock()) < checkout_deadline(
            scope.expiresAt,getattr(scope,'bankPaymentConfiguration',None),getattr(scope,'paymentExpiresAt',None))

    def integrations(self):
        s=self.settings
        if not (s.vault_card_checkout_enabled and s.generation_customer_enabled and not s.alpha_writes_enabled and not s.minting_enabled
                and s.vault_card_delivery_enabled and not s.stripe_settlement_enabled and not s.stripe_delivery_worker_enabled
                and not s.protocol_fee_funding_enabled and s.vault_card_webhook_key_file):
            return False
        try:
            signing_key(s.vault_card_webhook_key_file)
        except (OSError,ValueError):
            return False
        return True

    async def payment_ready(self, app, order, expiry=None):
        now = int(self.clock())
        if not order.bank_payment_configuration:
            return await current_card_coverage(app,self.settings,order,now=now)
        from .vault_stripe_protection import bank_admission
        if expiry is None:
            expiry = int(session_params(order,self.settings.generation_customer_public_origin,now)['expires_at'])
        return await bank_admission(app,self.settings,order,now=now,session_expires_at=expiry)

    async def advance(self,app,customers,snapshot,previous):
        if not self.active_time() or not self.integrations() or previous.session_id:
            return
        dispatch = self.store.dispatch(previous.purchase_id)
        journal = funding_journal(app)
        if journal is not None and dispatch is None:
            allocated = journal.get(previous.purchase_id)
            if allocated and allocated['state'] == 'ALLOCATED' and allocated['binding'] == bound(previous):
                # Reservation work is complete. The buyer's Checkout request still proves all inputs fresh.
                return
        if card_status(app,self.settings,previous):
            return
        evidence = await self.native.reconstruct(customers,snapshot)
        if not same_original(evidence.order,previous):
            raise ValueError('Retained card purchase changed')
        stage = await self.native.stage(evidence,customers.provider)
        if dispatch is not None:
            if stage[0]=='CONFIRMED' and await self.payment_ready(app,previous,dispatch['session_expires_at']):
                await self.provider.recover_session(previous,self.store,now=int(self.clock()))
            return
        self.native.retain(self.purchases,evidence,int(self.clock()))
        saved=await reserve(SimpleNamespace(app=app),self.settings,self.native,evidence,self.purchases,stage)
        if not self.active_time():
            return
        if saved.inventory_state=='CONFIRMED' and stage==('CONFIRMED',saved.inventory_confirmation_height):
            await allocate_current_card_coverage(app,self.settings,previous,now=int(self.clock()))

    async def run(self,app):
        while True:
            self.reservation_requested.clear()
            try:
                async with self.lock:
                    customers=getattr(app.state,'generation_customers',None)
                    old=self.store.by_release(self.native.release_id)
                    if old and customers is not None and self.active_time():
                        await self.advance(app,customers,customers.current_vault_snapshot(old.vault_launcher_id),old)
            except (*KNOWN_ERRORS,HTTPException) as exc:
                LOG.warning('Card reservation pending (%s)',type(exc).__name__)
            try:
                await asyncio.wait_for(self.reservation_requested.wait(), timeout=10)
            except TimeoutError:
                pass

    async def handle(self,request,vault,collection,click,customers,snapshot):
        s=self.settings
        def reauthenticate():
            current,observed=owner_context(request,s,vault)
            # The node may have checked the same vault again during the inventory read.
            previous_check,latest_check=snapshot.get('checkedAt'),observed.get('checkedAt')
            expected=snapshot
            if type(previous_check) is int and type(latest_check) is int and latest_check>previous_check:
                expected={**snapshot,'checkedAt':latest_check}
            if (current is not customers or observed!=expected or getattr(request.app.state,'vault_card_checkout',None) is not self):
                raise HTTPException(409,'Vault or card release changed')
        if (vault,collection)!=(self.native.scope.vaultLauncherId,self.native.scope.collectionId):
            return dto(s,vault,collection),None
        self.native.check_profile()
        old=self.store.by_release(self.native.release_id)
        def result(state,order=old,link=None):
            reauthenticate()
            paid=bool(order and CardInbox(s.payment_purchase_db_path).settlement(order.purchase_id))
            document = dto(s,vault,collection,state,order,old is not None,paid)
            if order is not None and old is not None and old.purchase_id == order.purchase_id:
                attach_closed_payment_window(document,self.store,order,int(self.clock()))
            from .vault_card_field import authorization as field
            if order is not None and order.release_id == field.RELEASE:
                document["checkoutCreationEndsAt"] = field.LAST_ADMISSION
                deadline = field.buyer_deadline(s, order.purchase_id)
                if deadline is not None:
                    document["buyerWindowEndsAt"] = deadline
                    if (int(self.clock()) >= deadline and old and not old.session_id
                            and not self.store.dispatch(old.purchase_id) and not paid):
                        document["state"] = "UNAVAILABLE"
                        document["paymentWindowClosed"] = True
            return document,link
        if old:
            if click and (click.purchaseId,click.batchHash)!=(old.purchase_id,old.batch_hash):
                raise HTTPException(409,'Order differs from the current vault')
            terminal=card_status(request.app,s,old)
            if terminal:
                return result(terminal)
            if not old.session_id and not self.active_time():
                dispatch = self.store.dispatch(old.purchase_id)
                if dispatch and int(self.clock()) < dispatch['session_expires_at']:
                    reauthenticate()
                    original = await self.provider.find_dispatched_session(old, dispatch, now=int(self.clock()))
                    if original is None:
                        return result('REVIEW_REQUIRED')
                    reauthenticate()
                    old = self.store.bind_session(old.purchase_id, original['id'], original.get('payment_intent'))
            if int(self.clock())>=min(old.expires_at,old.session_expires_at or old.expires_at):
                if old.session_id:
                    return result('PROCESSING')
                return result('EXPIRED')
        if not self.native.scope.validFrom<=int(self.clock())<self.native.scope.expiresAt:
            return result('EXPIRED' if old else 'UNAVAILABLE')
        if not self.integrations():
            return result('UNAVAILABLE')
        evidence=await self.native.reconstruct(customers,snapshot)
        order=evidence.order
        if evidence.inventory.evidence.registry.state.pause_mask & 8:
            return result('PROCESSING' if old and self.store.dispatch(old.purchase_id) else 'UNAVAILABLE',old)
        if old and not same_original(old,order):
            return result('REVIEW_REQUIRED')
        if click and (click.purchaseId,click.batchHash)!=(order.purchase_id,order.batch_hash):
            raise HTTPException(409,'Approved order and displayed total differ')
        stage=await self.native.stage(evidence,customers.provider)
        if not self.active_time() and not (old and old.session_id):
            return result('UNAVAILABLE',order)
        if click and click.intent=='prepare':
            reauthenticate()
            if not old and stage!=('AVAILABLE',None):
                return result('UNAVAILABLE',order)
            if not old:
                from .vault_card_field import authorization as field
                if order.release_id == field.RELEASE:
                    deadline = field.buyer_deadline(s, order.purchase_id)
                    if deadline is None or not field.INTAKE_FROM <= int(self.clock()) < deadline:
                        return result('UNAVAILABLE', order)
                if __import__('os').getenv('SOLSLOT_ONE_NATIVE_CARD')=='1':
                    from dataclasses import replace
                    deadline=getattr(request.state,'field_buyer_window_end',None)
                    if type(deadline)!=int:raise HTTPException(409,'Original verified buyer window required')
                    order=replace(order,buyer_window_ends_at=deadline)
                old=self.store.save(order)
                # The journal is durable before the buyer sees an acknowledgement.
                # The existing worker rechecks ownership and both inputs before submitting.
                self.reservation_requested.set()
            return result('AWAITING_RESERVATION',old)
        if not old or stage[0]!='CONFIRMED':
            return result('AWAITING_RESERVATION',order)
        dispatch = self.store.dispatch(old.purchase_id)
        if not click:
            expiry = old.session_expires_at or (dispatch['session_expires_at'] if dispatch else None)
            if not await self.payment_ready(request.app,old,expiry):
                return result('PROCESSING' if old.session_id or dispatch else 'AWAITING_RESERVATION',old)
            if old.session_id or self.store.dispatch(old.purchase_id):
                if not old.session_id:
                    return result('PROCESSING')
                await self.provider.account()
                seen=checked_session(old,await self.provider.retrieve_session(old.session_id),expected_expiry=old.session_expires_at)
                return result({'open':'CHECKOUT_OPEN','expired':'EXPIRED','complete':'PROCESSING'}[seen['status']])
            account=await self.provider.account()
            if old.bank_payment_configuration:
                await self.provider.check_bank_configuration(old)
            return result('READY' if account.get('charges_enabled') is True else 'UNAVAILABLE')
        reauthenticate()
        if old.session_id:
            if not await self.payment_ready(request.app,old,old.session_expires_at):
                return result('PROCESSING',old)
            await self.provider.account()
            session=await self.provider.retrieve_session(old.session_id)
        else:
            if not self.active_time():
                return result('UNAVAILABLE')
            now=int(self.clock())
            body = session_params(old,s.generation_customer_public_origin,now)
            expiry = dispatch['session_expires_at'] if dispatch else int(body['expires_at'])
            if not await self.payment_ready(request.app,old,expiry):
                return result('PROCESSING' if dispatch else 'AWAITING_RESERVATION',old)
            reauthenticate()
            dispatch_now = int(self.clock())
            if not self.active_time() or expiry < dispatch_now + 1830:
                return result('UNAVAILABLE',old)
            params=self.store.begin_dispatch(old,body,now=dispatch_now)
            if params is None:
                old=self.store.get(old.purchase_id)
                await self.provider.account()
                session=await self.provider.retrieve_session(old.session_id)
            else:
                session=await self.provider.create_session(old,params)
            old=self.store.get(old.purchase_id)
        checked_session(old,session,expected_expiry=old.session_expires_at)
        old=self.store.bind_session(old.purchase_id,session['id'],session.get('payment_intent'))
        terminal=card_status(request.app,s,old)
        if terminal:
            return result(terminal,old)
        if session['status']=='open' and int(self.clock())<old.session_expires_at:
            return result('CHECKOUT_OPEN',old,session['url'])
        return result('EXPIRED' if session['status']=='expired' else 'PROCESSING',old)


def receipt(app,settings,order,state,requested=True):
    from .stripe_delivery_store import FINALIZED, StripeDeliveryNotFound, get_stripe_delivery_store
    settlement = CardInbox(settings.payment_purchase_db_path).settlement(order.purchase_id)
    doc=dto(settings,order.vault_launcher_id,order.collection_id,state,order,requested,bool(settlement))
    include_old_delivery = state == 'REVIEW_REQUIRED' and doc.get("bankPayment",{}).get("status") == 'RETURNED'
    if not settlement or (state not in ('PROCESSING', 'DELIVERED') and not include_old_delivery):
        if state == 'DELIVERED':
            raise ValueError('Incomplete confirmed delivery')
        return doc
    ledger = get_stripe_delivery_store(settings.stripe_delivery_db_path)
    try:
        op = ledger.get(order.purchase_id)
    except StripeDeliveryNotFound:
        if state == 'DELIVERED':
            raise
        return doc
    if not matches_payment(order, settlement, op):
        if state == 'DELIVERED':
            raise ValueError('Incomplete confirmed delivery')
        return doc
    if state == 'PROCESSING' and doc.get('bankPayment', {}).get('status') not in ('FAILED', 'RETURNED', 'PENDING'):
        progress = paid_delivery_progress(order, op, ledger, int(time.time()))
        if progress:
            doc['deliveryProgress'] = progress
    if state=='DELIVERED' or include_old_delivery:
        if include_old_delivery and op.state != FINALIZED:
            return doc
        outputs=op.expected_deed_output_coin_ids
        if (op.state != FINALIZED
                or not op.finality or not op.finality.mature
                or op.finality.network != order.network or op.finality.height != op.confirmation_height
                or not op.confirmation_height or len(set(outputs))!=len(outputs)
                or len(outputs)!=len(order.deed_launcher_ids)):
            if include_old_delivery:
                return doc
            raise ValueError('Incomplete confirmed delivery')
        doc['delivery']=dict(confirmationHeight=op.confirmation_height,deedOutputCoinIds=list(outputs))
        deeds = confirmed_deeds(settings, order, op)
        if deeds:
            doc['delivery']['deeds'] = deeds
    return doc


def historical(request,settings,vault,collection,purchase,owner):
    return historical_for_owner(request,settings,vault,collection,purchase,owner.vault_record.auth_type,bytes(owner.vault_record.owner_pubkey))


def historical_for_owner(request,settings,vault,collection,purchase,auth_type,public_key):
    if not Path(settings.payment_purchase_db_path).is_file():
        raise HTTPException(404,'Vault card order unavailable')
    store=VaultCardStore(settings.payment_purchase_db_path)
    order=store.get(purchase)
    if (not order or (vault,collection,settings.network,settings.stripe_mode,settings.stripe_account_id,
                      settings.deployment_generation_id,auth_type,'0x'+public_key.hex())
            !=(order.vault_launcher_id,order.collection_id,order.network,order.mode,order.account_id,
               order.generation_id,order.owner_auth_type,order.owner_key)):
        raise HTTPException(404,'Vault card order unavailable')
    if settings.network=='mainnet':
        if order.generation_anchor_hash!=settings.generation_chain_anchor_hash:
            raise HTTPException(404,'Vault card order unavailable')
        order.check()
    state=card_status(request.app,settings,order)
    if not state:
        if store.dispatch(purchase):
            state='PROCESSING'
        else:
            state='EXPIRED' if int(time.time())>=order.expires_at else 'UNAVAILABLE'
    document = receipt(request.app,settings,order,state)
    return attach_closed_payment_window(document,store,order,int(time.time()))


async def call(request,response,settings,vault,collection,click=None,purchase=None):
    response.headers.update(PRIVATE)
    try:
        owner=verify_vault_session(settings,request,vault)
        if click and __import__('os').getenv('SOLSLOT_ONE_NATIVE_CARD')=='1':
            from .vault_card_field.on_demand_worker_window import retain_from_owner
            retain_from_owner(settings,request,click)
        if click:
            if len(request.headers.getlist('origin'))!=1:
                raise HTTPException(403,'Card request origin differs')
            _origin(request,settings)
        service=getattr(request.app.state,'vault_card_checkout',None)
        if purchase is not None:
            document=historical(request,settings,vault,collection,purchase,owner)
            if document['paymentReceived'] or document.get('bankPayment') or document.get('paymentWindowClosed') or document['state'] in ('DELIVERED','REFUNDED','REVIEW_REQUIRED','EXPIRED'):
                await add_chain_estimate(request.app, document)
                return document
            if (not service or not settings.vault_card_checkout_enabled
                    or not (stored:=service.store.by_release(service.native.release_id)) or stored.purchase_id!=purchase):
                return document
            if not click and not service.store.dispatch(purchase) and service.active_time():
                # Reading a saved, uncharged order must not compete with its reservation worker.
                funds = funding_journal(request.app)
                if funds is not None and not funds.get(purchase):
                    document['state'] = 'AWAITING_RESERVATION'
                    return document
        if service is None or not settings.vault_card_checkout_enabled:
            document,link=dto(settings,vault,collection),None
        else:
            customers,snapshot=owner_context(request,settings,vault)
            async with asyncio.timeout(105):
                async with service.lock:
                    document,link=await service.handle(request,vault,collection,click,customers,snapshot)
        if document['state']=='DELIVERED' and service:
            document=receipt(request.app,settings,service.store.get(document['purchaseId']),'DELIVERED')
        return dict(document,checkoutUrl=link) if click else document
    except HTTPException as exc:
        exc.headers={**(exc.headers or {}),**PRIVATE}
        raise
    except KNOWN_ERRORS as exc:
        LOG.warning('Vault card checkout unavailable (%s)',type(exc).__name__)
        raise HTTPException(503,'Current card order could not be verified',headers=PRIVATE) from None


@router.get('/{vault}/card/{collection}')
async def current_card(vault:Identity,collection:Identity,request:Request,response:Response,settings:Settings=Depends(get_settings),purchase:Hash|None=None):
    from .vault_card_field.on_demand_route import selects,serve
    if __import__("os").getenv("SOLSLOT_REGISTER_ON_DEMAND_BROWSER")=="1" and selects(request,purchase=purchase):return await serve(request,response,settings,vault,collection,purchase=purchase)
    return await call(request,response,settings,vault,collection,purchase=purchase)


@router.get('/{vault}/card-orders')
async def card_orders(vault:Identity, request:Request, response:Response, settings:Settings=Depends(get_settings),
                      before:Hash|None=None):
    response.headers.update(PRIVATE)
    try:
        owner = verify_vault_session(settings,request,vault)
        if not Path(settings.payment_purchase_db_path).is_file():
            raise HTTPException(503,'Order history is temporarily unavailable')
        orders = VaultCardStore.owner_orders(
            settings.payment_purchase_db_path, vault=vault, owner_key="0x"+bytes(owner.vault_record.owner_pubkey).hex(),
            auth_type=owner.vault_record.auth_type, generation=settings.deployment_generation_id,
            network=settings.network, account=settings.stripe_account_id, mode=settings.stripe_mode,before=before)
        page = dict(schema='solslot.vault-card-order-index.v1',generationId=settings.deployment_generation_id,
                    network=settings.network,vaultLauncherId=vault,orders=orders[:25])
        if len(orders)>25:
            page["nextCursor"] = orders[24]["purchase"]
        return page
    except HTTPException as exc:
        exc.headers = {**(exc.headers or {}),**PRIVATE}
        raise
    except LookupError:
        raise HTTPException(404,'Original order cursor unavailable',headers=PRIVATE) from None
    except KNOWN_ERRORS:
        raise HTTPException(503,'Order history is temporarily unavailable',headers=PRIVATE) from None


@router.post('/{vault}/card/{collection}/checkout')
async def open_card(vault:Identity,collection:Identity,body:CardClick,request:Request,response:Response,settings:Settings=Depends(get_settings)):
    from .vault_card_field.on_demand_route import selects,serve
    if __import__("os").getenv("SOLSLOT_REGISTER_ON_DEMAND_BROWSER")=="1" and selects(request,click=body):return await serve(request,response,settings,vault,collection,click=body,purchase=request.query_params.get("purchase"))
    return await call(request,response,settings,vault,collection,body)
