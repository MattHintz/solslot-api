"""Private, single-release mainnet card worker. No customer routes or general-purpose spend API."""
from __future__ import annotations

import asyncio
import hashlib
import os
import signal
import socket
import stat
import time
from contextlib import AsyncExitStack, asynccontextmanager, suppress
from pathlib import Path
from types import SimpleNamespace
from typing import Literal
from urllib.parse import urlsplit

from chia_rs import Coin
from chia.wallet.wallet_spend_bundle import WalletSpendBundle
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .config import Settings
from .generation_admission import initialize_handoff
from .inventory_recovery import release_peak
from .mainnet_card_reconciliation import journal_roles
from .mainnet_card_reservation import exact_outputs, h, original_card, original_card_journals, require
from .stripe_delivery_store import StripeDeliveryNotFound
from .stripe_delivery_worker import StripeDeliveryWorker
from .vault_card_basket import require_mainnet_card_bundle_cost
from .vault_card_native import Hash, VaultCardNative
from .vault_card_runtime import CardPrimary, _build_exact_worker, _local_fee_wallet
from .vault_card_store import VaultCardStore


class FundingPlan(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    schemaVersion: Literal["solslot.mainnet-card-fee-plan.v1"]
    network: Literal["mainnet"]
    generationId: Hash
    generationAnchorHash: Hash
    releaseId: Hash
    purchaseId: Hash
    feePuzzleHash: Hash
    feeCoinIds: tuple[Hash, ...] = Field(min_length=5,max_length=100)
    maximumTotalFeeMojos: int = Field(gt=0,lt=2**64,strict=True)

    def matches(self, s, order):
        require((self.generationId,self.generationAnchorHash,self.releaseId,self.purchaseId,self.feePuzzleHash,self.maximumTotalFeeMojos)
                == (order.generation_id,order.generation_anchor_hash,order.release_id,order.purchase_id,s.vault_card_fee_puzzle_hash,order.maximum_total_fee_mojos)
                and len(self.feeCoinIds) == len(set(self.feeCoinIds)) == len(order.deed_launcher_ids)+4
                and not set(self.feeCoinIds).intersection((*order.original_coin_ids,*order.reserved_coin_ids)),
                "Funding plan differs from original mainnet card order")


def read_plan(s):
    with os.fdopen(os.open(s.mainnet_card_fee_plan_file,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as fp:
        metadata=os.fstat(fp.fileno())
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_uid in (0,os.geteuid()) and not metadata.st_mode & 0o022
                and 0 < metadata.st_size <= 32768, "Protected mainnet fee plan unavailable")
        data=fp.read(32769)
    require(h(hashlib.sha256(data).digest()) == s.mainnet_card_fee_plan_sha256,"Mainnet card fee plan contents changed")
    return FundingPlan.model_validate_json(data)


def private_https(address):
    u=urlsplit(address or '')
    return bool(u.scheme=='https' and u.hostname and not (u.username or u.password or u.query or u.fragment))


class PrivateCardSettings(Settings):
    mainnet_card_fee_plan_file: str
    mainnet_card_fee_plan_sha256: Hash

    # Distinct executable and configuration, never selectable through the customer app.
    @model_validator(mode='after')
    def isolate_generation_runtime(self):
        from .validator_quorum import configured_validator_pubkeys
        if (self.network!='mainnet' or self.runtime_environment!='production' or self.stripe_mode!='live'
                or self.stripe_api_url!='https://api.stripe.com' or not self.vault_card_delivery_enabled
                or self.mainnet_confirmed_admin_only or self.mainnet_founder_enrollment_only or self.mainnet_card_reconciliation_only
                or not self.chia_primary_required or self.allowed_origins() or not self.protocol_fee_native_admission_enabled
                or self.faucet_seed_hex or self.faucet_mnemonic or self.faucet_master_sk_hex or self.vault_card_webhook_key_file
                or self.launch_owner_claim_token or self.generation_customer_purchase_fee_signer_key_path
                or not self.payment_kos_executor_public_key or not self.vault_card_fee_puzzle_hash
                or self.zkpassport_validator_threshold!=2 or len(self.zkpassport_validator_urls)!=3
                or len(set(self.zkpassport_validator_urls))!=3 or len(self.admin_jwt_secret or '')<32
                or not all(private_https(url) for url in (self.chia_primary_url,self.payment_kos_executor_url,*self.zkpassport_validator_urls))):
            raise ValueError("Independent mainnet card worker requires live genesis, mTLS and restricted fee credentials")
        if any(k.endswith('_enabled') and getattr(self,k) for k in type(self).model_fields if k not in {
                'security_headers_enabled','hsts_enabled','admin_operation_approvals_enabled','protocol_fee_native_admission_enabled',
                'protocol_fee_cost_tiers_enabled','vault_card_delivery_enabled'}):
            raise ValueError("Mainnet card worker cannot share another payment, issuer or administrator capability")
        paths=(self.stripe_restricted_key_file,self.chia_primary_ca_cert_path,self.chia_primary_client_cert_path,self.chia_primary_client_key_path,
               self.payment_kos_executor_private_key_file,self.payment_kos_executor_mtls_ca_path,self.payment_kos_executor_mtls_cert_path,
               self.payment_kos_executor_mtls_key_path,self.zkpassport_validator_mtls_ca_path,self.zkpassport_validator_mtls_cert_path,
               self.zkpassport_validator_mtls_key_path,self.vault_card_fee_seed_file,self.generation_chain_anchor_path,
               self.generation_preparation_path,self.vault_card_release_file,self.mainnet_card_fee_plan_file)
        if not all(p and Path(p).is_absolute() and Path(p).resolve()==Path(p) for p in paths):
            raise ValueError("Protected mainnet worker files must use absolute unaliased paths")
        if not self.stripe_account_id or not self.generation_chain_anchor_hash or not self.generation_preparation_hash or not self.vault_card_release_sha256:
            raise ValueError("Hash-pinned mainnet generation and release required")
        configured_validator_pubkeys(self)
        roles=journal_roles(self)
        if roles.get(self.payment_purchase_db_path)!='orders' or roles.get(self.stripe_delivery_db_path)!='kos-delivery':
            raise ValueError("Production worker needs fully scoped original journals")
        return self


class PrivateCardPrimary(CardPrimary):
    def __init__(self,provider,plan):
        super().__init__(provider)
        self.plan=plan

    async def get_coin_records_by_puzzle_hash(self,puzzle_hash,*,include_spent):
        require(not include_spent and puzzle_hash==self.plan.feePuzzleHash,"Fee selection outside original mainnet plan")
        rows=await asyncio.gather(*(self.provider.get_coin_record_by_name_primary(coin) for coin in self.plan.feeCoinIds))
        eligible=[]
        for coin_id,row in zip(self.plan.feeCoinIds,rows,strict=True):
            if row is None: continue
            coin=Coin.from_json_dict(row['coin'])
            require(h(coin.name())==coin_id and h(coin.puzzle_hash)==puzzle_hash,"Funding input differs from fee plan")
            if row.get('spent') is False and row.get('spent_block_index')==0 and type(row.get('confirmed_block_index')) is int and row['confirmed_block_index']>0:
                eligible.append(row)
        return eligible


def validate_reservation(worker,settings,order,native,purchases):
    require(type(worker) is PrivateCardWorker and type(settings) is PrivateCardSettings and worker.settings is settings
            and worker.provider is worker.admission.provider and worker.current_card_order() is not None
            and worker.current_card_order().purchase_id==order.purchase_id and purchases.path==settings.payment_purchase_db_path,
            "Missing isolated mainnet reservation writer")
    original_card(settings,order)
    from .vault_card_checkout import same_original
    require(same_original(order,worker.current_card_order()) and native.release_id==order.release_id,"Original saved buyer request differs")
    worker.plan.matches(settings,order)


async def verify_reservation_bundle(worker,order,purchases,saved,prepared):
    from .inventory_recovery import timeout_items
    validate_reservation(worker,worker.settings,order,worker.native,purchases)
    originals=WalletSpendBundle.from_json_dict(saved.inventory_bundle)
    items=timeout_items(purchases,order.purchase_id)
    require(tuple(h(i.reservation_spend.coin.name()) for i in items)==order.original_coin_ids
            and tuple(h(i.release_spend.coin.name()) for i in items)==order.reserved_coin_ids
            and tuple(originals.coin_spends)==tuple(i.reservation_spend for i in items)
            and set(originals.coin_spends).issubset(prepared.bundle.coin_spends)
            and len(prepared.bundle.coin_spends)==len(items)+1 and prepared.fee_coin_id in worker.plan.feeCoinIds,
            "Original reservation inputs or approved fee coin changed")
    fee,=(c for c in prepared.bundle.removals() if h(c.name())==prepared.fee_coin_id)
    require(h(fee.puzzle_hash)==worker.plan.feePuzzleHash,"Card fee input is not the dedicated company input")
    exact_outputs(prepared.bundle,fee,prepared.fee_mojos,[i.release_spend.coin for i in items])
    height,_=await release_peak(worker.provider.primary,'mainnet')
    require_mainnet_card_bundle_cost(prepared.bundle,height)


async def expired_session_evidence(settings,order,*,transport=None):
    from .mainnet_card_validator_reader import MainnetCardReaderProfile, _ReadOnlyProvider
    from .vault_card_provider import checked_session
    profile=MainnetCardReaderProfile(settings.stripe_account_id,settings.deployment_generation_id,
                                    settings.generation_chain_anchor_hash,Path(settings.stripe_restricted_key_file))
    require((order.network,order.mode,order.account_id,order.generation_id,order.generation_anchor_hash)
            == ('mainnet','live',profile.stripe_account_id,profile.generation_id,profile.generation_anchor_hash)
            and not order.bank_checkout_method and not order.bank_payment_configuration and order.session_id
            and type(order.session_expires_at) is int and 0<order.session_expires_at<=order.expires_at,
            "Missing original hosted production card order")
    provider=_ReadOnlyProvider(profile,transport=transport)
    await provider.account()
    session=await provider.retrieve_session(order.session_id)
    checked_session(order,session,expected_expiry=order.session_expires_at)
    if (session.get('status'),session.get('payment_status'))!=('expired','unpaid'):
        return None
    pid=session.get('payment_intent')
    intent=await provider.retrieve_payment_intent(pid) if pid else None
    # prepare_unpaid_release independently checks the intent is canceled and zero was captured.
    return {'session':session,'payment_intent':intent}


async def allocate_expired_undispatched(worker,order,now):
    """Resume a confirmed reservation after a crash before its fee allocation was saved."""
    from .inventory_recovery import timeout_items
    from .inventory_timeout_submission import canonical_time,inspect_item
    from .mainnet_card_reservation import verify_order
    from .vault_card_basket import funding_roles
    from .vault_card_checkout import same_original
    from .vault_card_events import CardInbox
    from .vault_card_reservations import reserve
    from .vault_stripe_protection import bound,records,unspent
    settings=worker.settings
    source=VaultCardStore(settings.payment_purchase_db_path)
    inbox=CardInbox(settings.payment_purchase_db_path)
    def fence():
        require(source.get(order.purchase_id)==order and not order.session_id and not order.payment_intent_id
                and source.fence_undispatched_order(order.purchase_id,now=now) and not inbox.settlement(order.purchase_id)
                and not inbox.review(order.purchase_id),"Original expired order is not fenced against payment")
    fence()
    native=worker.native
    evidence=await native.from_primary(worker.admission.anchor,worker.provider)
    require(same_original(order,evidence.order),"Original expired purchase changed")
    stage=await native.stage(evidence,worker.provider)
    if stage[0]!='CONFIRMED': return False
    store=records(worker)
    saved=await reserve(SimpleNamespace(app=worker.app),settings,native,evidence,store,stage)
    require(saved.inventory_state=='CONFIRMED',"Saved reservation is not confirmed")
    cap=verify_order(worker,order,store)
    node=worker.provider.primary
    async with worker.submitter.funding_guard:
        peak=await release_peak(node,'mainnet')
        if await canonical_time(node,peak)<order.expires_at: return False
        items=timeout_items(store,order.purchase_id)
        for i in items:
            if (await inspect_item(node,saved,i,peak)!='UNSPENT' or await node.get_mempool_items_by_coin_name(h(i.release_spend.coin.name()))):
                return False
        binding=bound(order)
        journal=worker.submitter.funding_store.cards
        if journal.get(order.purchase_id): return False
        coins={'receipt_parent':await worker._select_faucet_coin(len(items))}
        excluded={bytes(i.release_spend.coin.name()) for i in items}
        for role in funding_roles(binding)[1:]:
            excluded.update(bytes(c.name()) for c in coins.values())
            coins[role]=await worker.submitter._select_fee_coin(cap,excluded_coin_ids=excluded,selection_purpose=None)
        for coin in coins.values(): await unspent(worker,coin)
        require({h(c.name()) for c in coins.values()}<set(worker.plan.feeCoinIds) and len(coins)==len(set(coins.values()))
                and await release_peak(node,'mainnet')==peak,"Original funded inputs or chain observation changed")
        fence()
        journal.allocate(binding,worker.faucet.address_hex,cap,coins,[i.release_spend.coin for i in items])
        return True


class PrivateCardWorker(StripeDeliveryWorker):
    def _payment_profile_error(self):
        if type(self.settings) is not PrivateCardSettings or self.settings.network!='mainnet':
            return 'Dedicated production worker required'
        return None

    def current_card_order(self):
        with original_card_journals(self.settings,self.admission):
            order=VaultCardStore(self.settings.payment_purchase_db_path).by_release(self.native.release_id)
            if order:
                original_card(self.settings,order)
                self.plan.matches(self.settings,order)
                from .vault_stripe_protection import bound
                allocation=self.submitter.funding_store.cards.get(order.purchase_id)
                if allocation:
                    from .vault_card_basket import funding_roles
                    binding=bound(order)
                    coins=allocation['coins']
                    roles=funding_roles(binding)
                    names={h(coins[role].name()) for role in roles if role in coins}
                    require(set(coins)==(set(roles)|{f'deed_{i}' for i in range(len(order.reserved_coin_ids))})
                            and tuple(h(coins[f'deed_{i}'].name()) for i in range(len(order.reserved_coin_ids)))==order.reserved_coin_ids
                            and allocation['binding']==binding and allocation['till']==self.plan.feePuzzleHash
                            and len(names)==len(self.plan.feeCoinIds)-1 and names < set(self.plan.feeCoinIds),
                            "Original card funding allocation changed")
            return order

    def _can_observe_retained_card(self,op):
        return False

    def _rail_is_enabled(self,op):
        from .vault_stripe_protection import bound,card
        order=self.current_card_order()
        if (not order or order.purchase_id!=op.purchase_id or op.delivery_kind!='smartdeed' or op.payment_rail!='stripe'):
            return False
        row=card(self,order.purchase_id)
        return bool(row and row['binding']==bound(order) and row['payment']==op.evidence.get('paymentIntentId')
                    and row['state'] in ('PAID','DELIVERED'))

    async def reconcile_once(self,purchase_id=None):
        from .vault_card_checkout import same_original
        from .vault_card_events import CardInbox
        from .vault_card_reservations import reserve
        from .vault_card_window import card_intake_deadline
        from .vault_stripe_protection import allocate_current_card_coverage,card,prepare_card_refund,prepare_unpaid_release, records
        with original_card_journals(self.settings,self.admission):
            self._last_healthy_queue_pass=0.
            order=self.current_card_order()
            if not order or (purchase_id is not None and purchase_id!=order.purchase_id): return None
            now=int(time.time())
            row=card(self,order.purchase_id)
            result=None
            if row and row['state'] not in ('ALLOCATED','PAID','RETURNING','UNPAID_RETURNING'):
                return None
            if now>=order.expires_at and (not row or row['state']!='PAID' or not self.store_or_none(order.purchase_id)):
                if row and row['state'] in ('RETURNING','PAID'):
                    paid=CardInbox(self.settings.payment_purchase_db_path).settlement(order.purchase_id)
                    if paid and paid['payment_id']==order.payment_intent_id==row['payment']:
                        await prepare_card_refund(self.app,self.settings,order,row['payment'],now=now)
                elif not order.session_id and (not row or row['state'] in ('ALLOCATED','UNPAID_RETURNING')):
                    if not row:
                        await allocate_expired_undispatched(self,order,now)
                    await prepare_unpaid_release(self.app,self.settings,order,now=now,session_evidence=None)
                elif row and row['state'] in ('ALLOCATED','UNPAID_RETURNING') and order.session_id:
                    observed=await expired_session_evidence(self.settings,order)
                    if observed is not None:
                        await prepare_unpaid_release(self.app,self.settings,order,now=now,session_evidence=observed)
                return None
            if row and row['state']=='PAID':
                op=self.store_or_none(order.purchase_id)
                if op:
                    result=await super().reconcile_once(order.purchase_id)
                if now>=order.expires_at:
                    paid=CardInbox(self.settings.payment_purchase_db_path).settlement(order.purchase_id)
                    if paid and paid['payment_id']==order.payment_intent_id==row['payment']:
                        await prepare_card_refund(self.app,self.settings,order,row['payment'],now=now)
            elif not row and self.native.scope.validFrom<=now<card_intake_deadline(order.expires_at):
                evidence=await self.native.from_primary(self.admission.anchor,self.provider)
                require(same_original(order,evidence.order),"Vault, purchase, or original funding changed")
                store=records(self)
                self.native.retain(store,evidence,now)
                saved=await reserve(SimpleNamespace(app=self.app),self.settings,self.native,evidence,store,await self.native.stage(evidence,self.provider))
                if saved.inventory_state=='CONFIRMED':
                    self._last_healthy_queue_pass=time.monotonic()
                    try:
                        await allocate_current_card_coverage(self.app,self.settings,order,now=now)
                    except BaseException:
                        self._last_healthy_queue_pass=0.
                        raise
            if not result or not result.last_error:
                self._last_healthy_queue_pass=time.monotonic()
            return result

    def store_or_none(self,purchase_id):
        try: return self.store.get(purchase_id)
        except StripeDeliveryNotFound: return None


@asynccontextmanager
async def activate_private(app,settings,provider,*,readiness_listener=None):
    from .kos_exact_execution import KeyOfSolomonExactExecutor
    from .protocol_funding_store import ProtocolFundingStore
    require(type(settings) is PrivateCardSettings,"Require independent private worker settings")
    plan=read_plan(settings)
    primary=PrivateCardPrimary(provider,plan)
    admission=await initialize_handoff(settings,primary)
    native=VaultCardNative.configured(settings)
    async with AsyncExitStack() as services:
        while True:
            with original_card_journals(settings,admission):
                order=VaultCardStore(settings.payment_purchase_db_path).by_release(native.release_id)
            if order is not None: break
            await asyncio.sleep(5)
            await admission.refresh()
        with original_card_journals(settings,admission):
            original_card(settings,order)
            plan.matches(settings,order)
            executor=KeyOfSolomonExactExecutor(url=settings.payment_kos_executor_url,private_key_file=settings.payment_kos_executor_private_key_file,
                expected_public_key=settings.payment_kos_executor_public_key,timeout_seconds=settings.payment_kos_executor_timeout_seconds,
                mtls_ca_path=settings.payment_kos_executor_mtls_ca_path,mtls_cert_path=settings.payment_kos_executor_mtls_cert_path,
                mtls_key_path=settings.payment_kos_executor_mtls_key_path,network='mainnet',generation_id=order.generation_id)
            app.state.coinset=primary
            app.state.generation_admission=admission
            app.state.vault_card_checkout=SimpleNamespace(native=native)
            funds=ProtocolFundingStore(str(Path(settings.payment_purchase_db_path).with_name('funding.sqlite3')))
            services.callback(funds.close)
            app.state.protocol_funding_store=funds
            worker=_build_exact_worker(app,settings,executor,native,_local_fee_wallet(settings),primary=primary,worker_class=PrivateCardWorker)
            worker.app,worker.plan,worker.admission,worker.native=app,plan,admission,native
            app.state.stripe_delivery_worker=worker
        task=asyncio.create_task(admission.run())
        try:
            await worker.start()
            try:
                if readiness_listener is not None:
                    from .mainnet_card_checkout_health import attach_private_worker
                    server=await attach_private_worker(readiness_listener,app,settings,admission)
                    services.push_async_callback(server.wait_closed)
                    services.callback(server.close)
                yield worker
            finally:
                await worker.stop()
        finally:
            task.cancel()
            with suppress(asyncio.CancelledError): await task
            app.state.stripe_delivery_worker=None


async def run():
    from .chia_provider import ChiaProviderConfig, create_chia_provider
    settings=PrivateCardSettings()
    primary=create_chia_provider(ChiaProviderConfig(network='mainnet',primary_url=settings.chia_primary_url,
        fallback_url='https://api.coinset.org',primary_required=True,primary_ca_cert_path=settings.chia_primary_ca_cert_path,
        primary_client_cert_path=settings.chia_primary_client_cert_path,primary_client_key_path=settings.chia_primary_client_key_path))
    await primary.start()
    try:
        # Service manager creates / protects this one local socket; no HTTP listener exists.
        listener=socket.socket(fileno=os.dup(3))
        with listener:
            require(listener.family==socket.AF_UNIX and listener.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN)==1,
                    "Inherited local readiness listener required")
            async with activate_private(SimpleNamespace(state=SimpleNamespace()),settings,primary,readiness_listener=listener):
                stop=asyncio.Event()
                for sig in (signal.SIGTERM,signal.SIGINT): asyncio.get_running_loop().add_signal_handler(sig,stop.set)
                await stop.wait()
    finally:
        await primary.close()


if __name__=='__main__':
    asyncio.run(run())
