"""Only the retained, originally signed two-deed reservation or its two timeouts can reach the field sender."""
from __future__ import annotations
import asyncio,hashlib,time
from chia_rs import SpendBundle
from chia_rs.sized_bytes import bytes32
from solslot_puzzles.payment_artifacts_v3 import purchase_batch_from_json
from ..kos_exact_execution import ExactExecutionAction as Act, ExactExecutionRequest
from ..protocol_submission import PreparedProtocolBundle,ProtocolSubmissionError
from ..stripe_delivery_worker import _bound_outputs
from .. import vault_stripe_protection as original
from . import on_demand_binding as binding

def require(value):
    if not value:raise ValueError('Native handoff differs from the original retained order')

def retained_request(worker,b,role,raw,fee_id,bundle_id,*,clock=time.time):
    from . import authorization as terms
    from ..vault_card_store import VaultCardStore
    now=clock();o=VaultCardStore(worker.settings.payment_purchase_db_path).by_release(b['releaseId'])
    require(o is not None and o.network=='testnet11' and o.mode=='test' and not o.bank_payment_configuration)
    require((o.release_id,o.purchase_id,o.batch_hash,o.vault_coin_id,o.owner_key,list(o.original_coin_ids),list(o.reserved_coin_ids))==
            (b['releaseId'],b['purchaseId'],b['batchHash'],b['vaultCoinId'],b['ownerPublicKey'],b['originalCoinIds'],b['reservedCoinIds']))
    coins=terms.funding_coins();require(role in ('reservation','return_0','return_1') and original.hx(coins[role].name())==fee_id)
    db=original.records(worker);order=db.get(o.purchase_id);batch=purchase_batch_from_json(order.purchase_artifact)
    require((original.hx(batch.purchase_id),original.hx(batch.batch_hash),order.purchase_artifact)==(o.purchase_id,o.batch_hash,o.batch))
    items=original.timeout_items(db,o.purchase_id);require(len(items)==2 and tuple(i.launcher for i in items)==tuple(o.deed_launcher_ids))
    require(tuple(original.hx(i.reservation_spend.coin.name()) for i in items)==tuple(o.original_coin_ids) and tuple(original.hx(i.release_spend.coin.name()) for i in items)==tuple(o.reserved_coin_ids))
    pool=worker.submitter.funding_store
    if role=='reservation':
        require(order.inventory_state in ('PREPARED','SUBMITTED') and o.buyer_window_ends_at and
                b['scope']['validFrom']<=now<min(o.buyer_window_ends_at,o.payment_expires_at-1950))
        protocol=SpendBundle.from_json_dict(order.inventory_bundle)
        require(list(protocol.coin_spends)==[i.reservation_spend for i in items])
        saved=pool.lookup(o.network,original.hx(protocol.name()),dict(feeTill=worker.faucet.address_hex,purpose=None,backingMojos=0))
        require(saved and saved['protocolSpendBundle']==order.inventory_bundle)
        action,pur,artifact,ids=Act.RESERVE,batch.purchase_id,batch.batch_hash,tuple(o.reserved_coin_ids)
    else:
        ix=int(role[-1]);i=items[ix];a=batch.artifacts[ix];rows=db.inventory_items(o.purchase_id)
        require(len(rows)==2 and rows[ix].child_purchase_id==original.hx(a.purchase_id) and rows[ix].child_artifact_hash==original.hx(a.artifact_hash))
        row=pool.cards.get(o.purchase_id)
        require(o.expires_at<=now<b['recoveryExpiresAt'] and row and row['state'] in ('RETURNING','UNPAID_RETURNING'))
        protocol=original.planned_bundle(worker,row,role)
        require(list(protocol.coin_spends)==[i.release_spend] and list(protocol.additions())==[i.successor])
        saved=pool.cards.saved_stage(o.purchase_id,role,original.hx(protocol.name()))
        action,pur,artifact,ids=Act.RELEASE,a.purchase_id,a.artifact_hash,(original.hx(i.successor.name()),)
    bulk=SpendBundle.from_json_dict(raw);fee=sum(c.amount for c in bulk.removals())-sum(c.amount for c in bulk.additions())
    prepared=PreparedProtocolBundle(bulk,fee,fee_id)
    require(saved and raw==saved['spendBundle'] and all(saved.get(k)==v for k,v in prepared.to_json().items()) and
            prepared.spend_bundle_id==bundle_id and 0<fee<=min(o.maximum_fee_per_stage_mojos,b['scope']['maximumFeePerStageMojos']))
    require(set(bulk.removals())==set(protocol.removals())|{coins[role]} and len(bulk.coin_spends)==len(protocol.coin_spends)+1
            and all(spend in bulk.coin_spends for spend in protocol.coin_spends))
    if action==Act.RELEASE:
        domain=b'SOLSLOT_FIELD_CARD_RELEASE_V1\0'+bytes(artifact)+bytes(i.release_spend.coin.name())
    else:domain=b'SOLSLOT_FIELD_CARD_RESERVE_V1\0'+bytes(batch.purchase_id)+bytes(batch.batch_hash)+bytes(protocol.name())
    claim=bytes32(hashlib.sha256(domain).digest())
    return ExactExecutionRequest(action,bytes32(pur),bytes32(artifact),claim,_bound_outputs(raw,ids)),prepared

class BoundInventorySender:
    def __init__(self,worker,delegate,*,load=binding.load_binding,clock=time.time):
        self.worker,self.delegate,self.load,self.clock=worker,delegate,load,clock
    async def send(self,raw,*,required_coin_id,required_spend_bundle_id,timeout_seconds,poll_seconds):
        from . import authorization as field
        b=self.load();binding.check(b)
        require(self.worker.settings.vault_card_release_sha256==b['releaseId'] and 0<timeout_seconds<=180 and 0<poll_seconds<=30)
        roles=[role for role,coin in field.funding_coins().items() if original.hx(coin.name())==required_coin_id]
        require(len(roles)==1)
        req,prepared=retained_request(self.worker,b,roles[0],raw,required_coin_id,required_spend_bundle_id,clock=self.clock)
        r=await self.delegate.dispatch(req,prepared)
        if not r.get('accepted'):raise ProtocolSubmissionError('Exact handoff requires reconciliation',submission_attempted=True)
        # An accepted request may still be waiting at the official sender. Only a canonical/mempool observation qualifies.
        until=time.monotonic()+timeout_seconds
        while True:
            obs=await self.worker.provider.observe_exact_protocol_bundle(raw)
            if obs:return obs
            left=until-time.monotonic()
            if left<=0:raise ProtocolSubmissionError('Exact handoff awaits native confirmation',submission_attempted=True)
            await asyncio.sleep(min(left,poll_seconds))
