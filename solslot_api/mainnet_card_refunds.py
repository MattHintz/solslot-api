"""Reconcile the original mainnet card refund only after every reserved deed returned.

No HTTP surface, Chia writer or signing key. Uses the existing card refund and
receipt transitions; the private KOS worker owns the independent on-chain return.
"""
import asyncio
import json
import logging
import re
import sqlite3
import time
from contextlib import closing
from types import SimpleNamespace

from .vault_card_provider import VaultCardProvider, checked_session, metadata, require


def heartbeat(inbox,s,now,*,record=False):
    identity=(s.deployment_generation_id,s.stripe_account_id,s.vault_card_release_sha256)
    with closing(inbox.connect()) as db,db:
        if record:
            db.execute("CREATE TABLE IF NOT EXISTS mainnet_card_refund_health (generation TEXT,account TEXT,release TEXT,observed INTEGER,PRIMARY KEY(generation,account,release))")
            db.execute("INSERT INTO mainnet_card_refund_health VALUES (?,?,?,?) ON CONFLICT(generation,account,release) DO UPDATE SET observed=excluded.observed",(*identity,now))
        try: row=db.execute("SELECT observed FROM mainnet_card_refund_health WHERE generation=? AND account=? AND release=?",identity).fetchone()
        except sqlite3.OperationalError: return False
        return bool(row and type(row[0]) is int and 0<=now-row[0]<=45)


def refund_ready(inbox,s,now):
    return heartbeat(inbox,s,now)


async def confirm_return(app,s,inbox,o,paid,now):
    from .inventory_recovery import hx,release_peak,timeout_items
    from .inventory_status import validated_recovery_receipt
    from .inventory_timeout_submission import inspect_item
    from .payment_purchase_store import get_payment_purchase_store
    from .vault_card_native import VaultCardNative
    from .vault_stripe_protection import bound
    native=VaultCardNative.configured(s)
    scope=native.scope
    require((o.release_id,o.network,o.mode,o.account_id,o.generation_id,o.generation_anchor_hash,o.collection_id,o.vault_launcher_id,
             o.deed_launcher_ids,o.original_coin_ids)==(native.release_id,'mainnet','live',s.stripe_account_id,s.deployment_generation_id,
             s.generation_chain_anchor_hash,scope.collectionId,scope.vaultLauncherId,scope.deedLauncherIds,scope.originalCoinIds)
            and not o.bank_payment_configuration and now>=o.expires_at and paid['payment_id']==o.payment_intent_id,'Card refund scope changed')
    row=app.state.mainnet_card_funding.cards.get(o.purchase_id)
    if not row or row['state'] not in ('RETURNED','REFUNDED'): return False
    require(row['binding']==bound(o) and row['payment']==paid['payment_id'],'Different funded card order')
    ledger=get_payment_purchase_store(s.payment_purchase_db_path)
    snapshot=ledger.inventory_status_snapshot(o.purchase_id)
    original,items,_,evidence=snapshot
    require(original.rail=='stripe' and original.inventory_state=='RELEASED' and original.purchase_artifact==o.batch
            and original.artifact_hash==o.batch_hash and original.offer_artifact.get('vaultCardReleaseId')==o.release_id
            and tuple(i.deed_launcher_id for i in items)==o.deed_launcher_ids and tuple(i.reserved_coin_id for i in items)==o.reserved_coin_ids
            and validated_recovery_receipt(snapshot,network='mainnet')['kind']=='timeout-release','Invalid original deed return')
    require(json.loads(row['outcome'])==(paid['refund_id'] if row['state']=='REFUNDED' else evidence),'Funded return evidence changed')
    from .native_admin_identity import check_primary_network
    await check_primary_network(app.state.generation_admission.provider,'mainnet')
    node=app.state.generation_admission.provider.primary
    peak=await release_peak(node,'mainnet')
    returns=timeout_items(ledger,o.purchase_id)
    require(tuple(hx(i.reservation_spend.coin.name()) for i in returns)==o.original_coin_ids,'Different original deed coins')
    states=await asyncio.gather(*(inspect_item(node,original,i,peak,allow_reused=True) for i in returns))
    if not all(v=='CONFIRMED' for v in states) or await release_peak(node,'mainnet')!=peak:return False
    with app.state.generation_admission.request_context():
        return ledger.inventory_status_snapshot(o.purchase_id)==snapshot and inbox.settlement(o.purchase_id)==paid


class RefundProvider(VaultCardProvider):
    """The sole permitted write is the standard idempotent full refund on a bound order."""
    def __init__(self,s,*,inbox=None,transport=None):
        super().__init__(s,transport=transport)
        self.key=super()._credential()
        self.inbox=inbox
        self.original=None
        self.existing_refund=True
    def _credential(self): return self.key

    async def check_original(self,o,paid,now):
        self.original=None
        self.existing_refund=True
        from .vault_card_events import payment_evidence
        from solslot_puzzles.payment_artifacts_v3 import stripe_settlement_evidence_to_json
        intent,session,event=await asyncio.gather(self.retrieve_payment_intent(o.payment_intent_id),self.retrieve_session(o.session_id),self.retrieve_event(paid['event_id']))
        checked_session(o,session,expected_expiry=o.session_expires_at)
        charge=intent.get('latest_charge')
        if isinstance(charge,str): charge=await self._resource('charges',charge,'ch_[A-Za-z0-9]+')
        require(isinstance(charge,dict) and charge.get('object')=='charge' and re.fullmatch(r'ch_[A-Za-z0-9]+',charge.get('id',''))
                and charge.get('livemode') is True and charge.get('status')=='succeeded' and charge.get('disputed') is False
                and type(charge.get('amount')) is int and charge['amount']==o.amount_minor
                and intent.get('object')=='payment_intent' and intent.get('metadata')==metadata(o)
                and (event.get('data') or {}).get('object',{}).get('latest_charge')==charge['id']
                and event['data']['object'].get('livemode') is True and event['created']<o.session_expires_at,
                'Original charge or card event differs')
        # Read refund state separately, and reconstruct only the immutable paid-at-event evidence.
        amounts=(charge.get('amount_refunded'),charge.get('refunded'))
        require(type(amounts[0]) is int and type(amounts[1]) is bool and amounts in ((0,False),(o.amount_minor,True)),
                'Partial or inconsistent refund requires review')
        original_intent=dict(intent,latest_charge=dict(charge,refunded=False,amount_refunded=0))
        proof=payment_evidence(o,original_intent,session,event,now)
        require(stripe_settlement_evidence_to_json(proof)==json.loads(paid['evidence']),'Original settled evidence changed')
        self.original=(o,charge['id'],amounts[1],paid['refund_id'],now)
        await self._api('GET','/v1/refunds',params={'payment_intent':o.payment_intent_id,'limit':100})

    async def full_refund_confirmed(self,o,paid,refund,now):
        await self.check_original(o,paid,now)
        current=await self.retrieve_refund(refund['id'])
        return self.original[2] and current['id']==paid['refund_id'] and current['status']=='succeeded'

    def checked_refund(self,doc):
        o,c,_,saved,_=self.original
        require(doc.get('object')=='refund' and re.fullmatch(r're_[A-Za-z0-9]+',doc.get('id',''))
                and saved in (None,doc['id']) and doc.get('charge')==c and doc.get('payment_intent')==o.payment_intent_id
                and type(doc.get('amount')) is int and doc['amount']==o.amount_minor and doc.get('currency')==o.currency
                and (doc.get('metadata') or {}).get('rail')=='solslot_vault_card' and doc['metadata'].get('purchase_id')==o.purchase_id
                and doc.get('status') in ('succeeded','pending','requires_action'),'Conflicting refund requires review')
        return doc

    async def _api(self,method,path,*,params=None,data=None,key=None):
        if method=='GET' and data is None and key is None:
            if path=='/v1/refunds':
                o,_,refunded,saved,_=self.original
                require(params=={'payment_intent':o.payment_intent_id,'limit':100},'Unexpected Stripe refund search')
                r=await super()._api(method,path,params=params)
                require(r.get('object')=='list' and r.get('has_more') is False and isinstance(r.get('data'),list)
                        and len(r['data'])<=1 and (r['data'] or not (refunded or saved)), 'Refund history incomplete')
                for x in r['data']:self.checked_refund(x)
                self.existing_refund=bool(r['data'])
                return r
            if path.startswith('/v1/refunds/'):
                require(self.original is not None,'Missing original card payment')
                return self.checked_refund(await super()._api(method,path,params=params))
            require(re.fullmatch(r'/v1/(?:account|events/evt_[A-Za-z0-9]+|payment_intents/pi_[A-Za-z0-9]+|charges/ch_[A-Za-z0-9]+|checkout/sessions/cs_live_[A-Za-z0-9]+)',path),'Unsupported Stripe read')
            return await super()._api(method,path,params=params)
        require(self.original is not None and self.inbox is not None,'No bound refund')
        o,_,refunded,saved,now=self.original
        require((method,path,key)==('POST','/v1/refunds',self._key(o,'refund')) and not refunded and not saved and not self.existing_refund
                and params is None and data=={'payment_intent':o.payment_intent_id,'amount':str(o.amount_minor),
                    'metadata[rail]':'solslot_vault_card','metadata[purchase_id]':o.purchase_id},'Unsupported Stripe write')
        with closing(self.inbox.connect()) as db,db:
            db.execute('CREATE TABLE IF NOT EXISTS mainnet_card_refund_dispatch (purchase TEXT PRIMARY KEY,payment TEXT UNIQUE,first_at INTEGER)')
            db.execute('INSERT OR IGNORE INTO mainnet_card_refund_dispatch VALUES(?,?,?)',(o.purchase_id,o.payment_intent_id,now))
            row=db.execute('SELECT payment,first_at FROM mainnet_card_refund_dispatch WHERE purchase=?',(o.purchase_id,)).fetchone()
            require(row and row[0]==o.payment_intent_id and 0<=now-row[1]<23*3600,'Old refund dispatch must be reconciled')
        return self.checked_refund(await super()._api(method,path,data=data,key=key))


async def poll_refund(app,s):
    from .mainnet_card_reconciliation import journals
    from .vault_card_store import VaultCardStore
    from .vault_card_events import PAID,CardInbox,advance
    with journals(s,app.state.generation_admission):
        inbox=CardInbox(s.payment_purchase_db_path)
        provider=RefundProvider(s,inbox=inbox)
        await provider.account()
        now=int(time.time())
        o=VaultCardStore(s.payment_purchase_db_path).by_release(s.vault_card_release_sha256)
        if o and (paid:=inbox.settlement(o.purchase_id)) and not paid['refunded'] and now>=o.expires_at:
            with closing(inbox.connect()) as db:
                event=db.execute('SELECT * FROM vault_card_events WHERE event_id=? AND kind=? AND purchase_id=? AND payment_id=?',
                                 (paid['event_id'],PAID,o.purchase_id,paid['payment_id'])).fetchone()
            require(event and event['object_id']==paid['payment_id'],'Original paid event unavailable')
            state=SimpleNamespace(settings=s,generation_admission=app.state.generation_admission,mainnet_card_funding=app.state.mainnet_card_funding,
                                  stripe_delivery_worker=None,vault_card_checkout=SimpleNamespace(provider=provider))
            outcome=await advance(SimpleNamespace(state=state),s,inbox,dict(event),now)
            if outcome=='REVIEW':return outcome
        heartbeat(inbox,s,now,record=True)


async def run_refunds(app,s):
    while True:
        try:
            async with asyncio.timeout(90):
                await poll_refund(app,s)
        except Exception as exc:
            logging.getLogger(__name__).warning('Private card refund waiting: %s',type(exc).__name__)
        await asyncio.sleep(15)
