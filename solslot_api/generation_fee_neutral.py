"""Submit one of five exact, fee-neutral Testnet governance operations from its signed journal."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from hashlib import sha256
from uuid import UUID
import time

from chia_rs.sized_bytes import bytes32
from . import generation_fee_neutral_closeout as closeout
from solslot_api.generation_chain_evidence import resolve_generation_chain
from solslot_api.generation_coin_evidence import read_confirmed_coin
from solslot_api.generation_execution import MaintenanceRequest, prepare_maintenance
from solslot_api.generation_holder_ballots import assemble_holder_ballot
from solslot_api.generation_operations import canonical, bundle_id, MAX_FUNDED_DOCUMENT_BYTES
from solslot_api.protocol_admission import (admission_conditions, mempool_fee_floor, primary_admission_state,
                                            require_absolute_admission, require_relative_admission)
from solslot_api.protocol_submission import ProtocolSubmissionError

KINDS = ('OPEN_PROPOSAL','ANCHOR_VOTE','FINALIZE_VOTE','APPLY_STATUTES','UNLOCK_STAKES')
MODE = 'GOVERNANCE_FEE_NEUTRAL_V1'
ACTION = 'AE-SOLSLOT-EASTMORELAND-ZERO-FEE-JOINT-20261202-R1'
CAP = 1_000_000_000
CLAIM_SECONDS = 100

def need(check, msg):
    if not check:
        raise ValueError(msg)

@dataclass(frozen=True)
class JointFeeNeutralAuthority:
    """Server-installed immutable pins. No field may be populated from the submit request."""
    action: str
    generation_id: str
    proposal_id: str
    consent_id: str
    ballot_id: str
    bill_hash: str
    holdings: tuple[tuple[str,str,str], ...]  # approved SGT coin, vault launcher, original owner puzzle hash
    request_keys: tuple[str, ...]  # opening then four fixed maintenance keys
    nav_record: tuple
    open_before: int
    closes_at: int

    def __post_init__(self):
        need(self.action==ACTION, 'Unknown governance authority')
        need(len(self.holdings)==2 and all(len(set(v))==2 for v in zip(*self.holdings)), 'Two distinct owner records required')
        need(all(len(h)==3 for h in self.holdings) and len(self.request_keys)==5
             and len(set(self.request_keys))==5 and self.request_keys[0]=='ballot:'+self.ballot_id
             and type(self.open_before) is int and type(self.closes_at) is int and self.open_before+3600<=self.closes_at<=1796256000
             and len(self.nav_record)==7 and self.nav_record[1:]==(75000000000,75000000000,2,1796191200,1796277600,1), 'Incomplete fixed governance scope')
        for key in self.request_keys[1:]:
            parsed=UUID(key)
            need(parsed.version==4 and str(parsed)==key, 'Expected a fixed maintenance request UUIDv4')
        for v in (self.generation_id,self.proposal_id,self.consent_id,self.ballot_id,self.bill_hash,
                  self.nav_record[0], *(item for holder in self.holdings for item in holder)):
            need('0x'+bytes32.from_hexstr(v).hex()==v, 'Invalid governance identifier')

    @property
    def fingerprint(self):
        return '0x'+sha256(canonical(self.__dict__).encode()).hexdigest()

def _packages(state, a, now):
    consent=state.generation_consents.status(a.consent_id,now)
    holder=state.generation_ballots.status(a.ballot_id,now)
    req=holder['request']
    expected=[dict(coinId=c,vaultLauncherId=v) for c,v,_ in a.holdings]
    need(consent['kind']=='PUBLICATION_APPROVAL' and consent['stage']==holder['stage']=='READY'
         and consent['proposalId']==holder['proposalId']==req['proposalId']==a.proposal_id
         and consent['billHash']==a.bill_hash and consent['feeCapMojos']==str(CAP)
         and [r['slot'] for r in consent['signatures']]==[0,1]
         and holder['kind']==req['kind']=='OPEN_PROPOSAL' and req['generationId']==a.generation_id
         and req['consentPackageId']==a.consent_id and req['feeCapMojos']==CAP
         and req['selected']==expected and [r['coinId'] for r in holder['signatures']]==[c for c,_,_ in a.holdings]
         and holder['selectedWeight']==20000 and holder['requiredVotes']==15000 and holder['eligibleSupply']==30000,
         'The two saved publication and holder approvals must match')
    need(tuple(state.generation_consents.document(a.consent_id)['request']['statutes']['record'])==a.nav_record,
         'Signed valuation changed')

class _Rebuild:
    """Collect the ordinary builder's freshly validated output without updating its journal."""
    def __init__(self,generation):
        self.generation_id=generation
        self.operation=None

    def reviewed_request(self,*_):
        return None

    def prepare(self,operation,*_,**__):
        self.operation=operation
        return 'rebuilt'

    def status(self,_):
        return self.operation

def _saved(state,identity,body,a):
    journal=state.generation_operations
    need(journal.generation_id==state.generation_ballots.generation_id==state.generation_consents.generation_id==
         body.generation_id==a.generation_id and '0x'+state.generation_index.anchor.issuance.generation.hex()==a.generation_id,
         'Governance generation differs')
    row=journal.status(identity)
    doc=row['review']
    kind=row['kind']
    if isinstance(a, closeout.CloseoutAuthority):
        need(kind in closeout.KINDS, 'Only the final three operations are approved for closeout')
    cap=CAP if kind=='OPEN_PROPOSAL' else 0
    need(kind in KINDS and row['network']=='testnet11' and row['generationId']==a.generation_id
         and row['operationId']==identity and row['intentHash']==body.intent_hash and type(body.fee_cap_mojos) is int
         and body.fee_cap_mojos==cap and row['feeCapMojos']==str(cap)
         and doc['kind']==kind and doc['generationId']==a.generation_id and doc['feeCapMojos']==cap
         and doc['requestKey']==a.request_keys[KINDS.index(kind)],'Saved operation differs from scope')
    return row,journal.protocol_bundle(identity)

async def _exact_predecessor(state, a, kind):
    index=KINDS.index(kind)
    if not index:
        return
    journal=state.generation_operations
    prev=journal.request_status(a.request_keys[index-1])
    need(prev and prev['stage']=='CONFIRMED' and prev['kind']==KINDS[index-1],'Predecessor must confirm')
    retained=journal.saved_funding(prev['operationId'])
    orig=journal.protocol_bundle(prev['operationId'])
    need(retained and closeout.proven_receipt(journal,a,prev,orig) and prev['transactionId']==bundle_id(orig),
         'Predecessor was not this exact fee-neutral operation')
    observed=await state.coinset.observe_exact_protocol_bundle(orig.to_json_dict())
    need(observed and observed['status']=='CONFIRMED' and observed['confirmed_height']==prev['confirmedHeight'],
         'Predecessor primary-chain confirmation differs')

async def _rebuilt(state,a,row,bundle,clock):
    kind=row['kind']
    probe=_Rebuild(a.generation_id)
    anchor=state.generation_index.anchor
    provider=state.coinset
    if kind=='OPEN_PROPOSAL':
        need(row['review']['packageId']==a.ballot_id,'Wrong joint holder review')
        await assemble_holder_ballot(a.ballot_id,anchor=anchor,provider=provider,store=state.generation_ballots,
                                     consents=state.generation_consents,journal=probe,index=state.generation_index,clock=clock)
    else:
        await _exact_predecessor(state,a,kind)
        chain=await resolve_generation_chain(anchor,provider=provider)
        view=chain.public_status(int(clock()))
        req=MaintenanceRequest.model_validate(row['review'])
        active=view['proposal']
        if kind in ('ANCHOR_VOTE','FINALIZE_VOTE'):
            need(active and active['proposalId']==a.proposal_id and active['billHash']==a.bill_hash
                 and active['yesWeight']==20000 and active['requiredVotes']==15000,'Another vote is active')
        elif kind=='APPLY_STATUTES':
            need(req.proposal_id==a.proposal_id and tuple(req.statutes.record)==a.nav_record and any(
                r['proposalId']==a.proposal_id and r['billHash']==a.bill_hash for r in view['approvedActions']),
                'Wrong or unapproved valuation')
        else:
            records=[r for r in view['closedStakes'] if r['proposalId']==a.proposal_id]
            owners={c:o for c,_,o in a.holdings}
            need(len(records)==2 and not view['closedStakesTruncated'] and
                 {r['coinId'] for r in records}==set(req.stakes.coin_ids) and len(req.stakes.coin_ids)==2,
                 'Unlock must return both original complete stakes')
            found=set()
            for r in records:
                name=bytes32.from_hexstr(r['coinId'])
                rec=read_confirmed_coin(await provider.get_coin_record_by_name_primary(r['coinId']),name)
                parent='0x'+rec.coin.parent_coin_info.hex()
                need(rec.spent_height==0 and rec.coin.amount==r['amount']==10000
                     and parent in owners and owners[parent]==r['ownerPuzzleHash'], 'Wrong stake owner or amount')
                found.add(parent)
            need(found==set(owners),'Missing original holder')
        await prepare_maintenance(req,anchor=anchor,provider=provider,journal=probe,clock=clock)
    need(probe.operation and probe.operation.kind==kind and bytes(probe.operation.bundle())==bytes(bundle)
         and '0x'+probe.operation.commitment.hex()==row['intentHash'],'Saved native operation changed')

def _receipt(a,row,bundle):
    tx=bundle_id(bundle)
    return dict(schema=MODE,authority=a.fingerprint,proposalId=a.proposal_id,kind=row['kind'],
                originalId=tx,spendBundleId=tx,spendBundle=bundle.to_json_dict(),feeMojos='0',backingMojos='0',
                feeCoinId=None, **({'action': closeout.ACTION, 'originalAuthority': a.original.fingerprint}
                                 if isinstance(a, closeout.CloseoutAuthority) else {}))

def _claim(journal,identity,document,now):
    encoded=canonical(document)
    need(len(encoded.encode())<=MAX_FUNDED_DOCUMENT_BYTES,'Native transaction too large')
    with journal._db(write=True) as db:
        # Polling the original journal updates updated_at. Only a dispatch may
        # start the lease that governs another attempt to send these same bytes.
        db.execute("""CREATE TABLE IF NOT EXISTS generation_fee_neutral_dispatch (
            operation_id TEXT PRIMARY KEY REFERENCES generation_operations(operation_id),
            last_attempt INTEGER NOT NULL)""")
        row=journal._row(db,identity)
        need(row['original_id']==document['spendBundleId'],'Another native operation was saved')
        if row['funded_document'] is not None:
            need(row['funded_document']==encoded and row['transaction_id']==document['spendBundleId'],'Different submission already retained')
            prior=db.execute("SELECT last_attempt FROM generation_fee_neutral_dispatch WHERE operation_id=?", (identity,)).fetchone()
            need(prior is not None, 'Saved dispatch has no durable attempt record')
            if row['stage'] in ('CONFIRMED','EXPIRED_RECONCILED') or now-prior['last_attempt']<CLAIM_SECONDS:
                return False
        else:
            need(row['stage']=='PREPARED' and row['transaction_id'] is None,'Operation is already held')
        db.execute("""INSERT INTO generation_fee_neutral_dispatch (operation_id,last_attempt) VALUES (?,?)
                   ON CONFLICT(operation_id) DO UPDATE SET last_attempt=excluded.last_attempt""",(identity,now))
        db.execute("""UPDATE generation_operations SET funded_document=?,transaction_id=?,stage='DISPATCHING',
                      updated_at=?,error_code=NULL WHERE operation_id=?""",(encoded,document['spendBundleId'],now,identity))
    return True

def _waiting(journal,identity,now):
    with journal._db() as db:
        prior=db.execute('SELECT last_attempt FROM generation_fee_neutral_dispatch WHERE operation_id=?', (identity,)).fetchone()
        need(prior is not None,'Missing native dispatch lease')
        return now-prior['last_attempt']<CLAIM_SECONDS

async def _observe(provider,journal,row,bundle,clock):
    receipt=await provider.observe_exact_protocol_bundle(bundle.to_json_dict())
    if receipt is None:
        return False
    need(receipt['status'] in ('MEMPOOL','CONFIRMED') and receipt['provider']=='local-full-node',
         'Unexpected native receipt')
    journal.observed(row['operationId'],transaction_id=bundle_id(bundle),status=receipt['status'],
                     confirmed_height=receipt.get('confirmed_height'),now=int(clock()))
    return True

async def _admit(provider,bundle):
    info=await provider.get_network_info_primary()
    need(info.get('success') is True and info.get('network_name')=='testnet11','Primary Testnet11 required')
    async def read_peak():
        response=await provider.get_blockchain_state_primary()
        chain=response['blockchain_state']
        floor=chain['mempool_min_fees']['cost_5000000']
        need(response.get('success') is True and chain['sync'].get('synced') is True
             and chain['sync'].get('sync_mode',False) is False and type(floor) in (float,int) and floor==0,
             'Primary node is unavailable or enforces a positive minimum fee')
        return (chain['peak']['height'],bytes32.from_hexstr(chain['peak']['header_hash']))
    tip=await read_peak()
    head,_,_,peak=primary_admission_state(await provider.get_fee_estimate(target_times=[300],cost=1,require_primary=True))
    need(tip[0]==head,'Primary height changed before admission')
    conditions=admission_conditions(bundle,head,'testnet11')
    cost=int(conditions.cost)
    require_absolute_admission(conditions,height=head,peak_time=peak)
    await require_relative_admission(conditions,bundle,provider=provider,height=head,peak_time=peak)
    rm=bundle.removals()
    add=bundle.additions()
    need(len(rm)==len(set(rm)) and sum(c.amount for c in rm)==sum(c.amount for c in add) and conditions.reserve_fee==0,
         'Exact operation is not fee neutral')
    created={i.name() for i in add}
    external=[c for c in rm if c.name() not in created]
    need(external,'Missing confirmed native removals')
    for coin in external:
        cid='0x'+coin.name().hex()
        rec=read_confirmed_coin(await provider.get_coin_record_by_name_primary(cid),coin.name(),allow_zero=True)
        need(rec.coin==coin and not rec.spent_height and rec.confirmed_height<=head,'Native input is no longer spendable')
    # Exact observer requires one stable, synced primary. It checks every removal
    # for conflicting mempool / on-chain spends, including ephemeral inputs.
    need(await provider.observe_exact_protocol_bundle(bundle.to_json_dict()) is None,'Original transaction already observed')
    quote=await provider.get_fee_estimate(target_times=[300],cost=cost,require_primary=True)
    final,used,capacity,final_peak=primary_admission_state(quote)
    need(head==final and peak==final_peak and tip==await read_peak(),'Primary peak changed during admission')
    # An inclusion-speed suggestion is separate from the node's minimum for admission.
    # A zero-fee original can only enter when its precise cost fits without eviction.
    need(mempool_fee_floor(cost,used,capacity)==0,'Primary has insufficient room for the exact zero-fee cost')
    return '0x'+external[0].name().hex()

async def submit_fee_neutral(state,identity,body,authorization,*,clock=time.time):
    """Called only after the existing operator route authenticates the submitting administrator."""
    a=authorization
    journal=state.generation_operations
    row,bundle=_saved(state,identity,body,a)
    retained=journal.saved_funding(identity)
    document=_receipt(a,row,bundle)
    network=await state.coinset.get_network_info_primary()
    need(network.get('success') is True and network.get('network_name')=='testnet11','Primary Testnet11 required')
    if isinstance(a, closeout.CloseoutAuthority):
        need(closeout.START <= int(clock()) < closeout.END, 'The closeout dispatch window closed')
        await closeout.verify_originals(state, a)
    if retained:
        need(closeout.proven_receipt(journal,a,row,bundle),'A different funded transaction is already held')
        if await _observe(state.coinset,journal,row,bundle,clock):
            return journal.status(identity)
        need(retained == document, 'Observe the original claimed transaction before continuing')
        need(row['stage'] not in ('CONFIRMED','EXPIRED_RECONCILED'),'Original inclusion needs reconciliation')
        if _waiting(journal,identity,int(clock())):
            return journal.status(identity)
    def window():
        now=int(clock())
        need((not isinstance(a,closeout.CloseoutAuthority) or now >= closeout.START) and now<a.closes_at and (row['kind']!='OPEN_PROPOSAL' or now<a.open_before),
             'The approved governance dispatch window closed')
        return now
    _packages(state,a,window())
    async with asyncio.timeout(110):
        try:
            await _rebuilt(state,a,row,bundle,clock)
            coin=await _admit(state.coinset,bundle)
        except (ValueError,OSError,RuntimeError,TimeoutError):
            # A concurrent request may have submitted or confirmed these precise
            # bytes while the ordinary builder was reading their former inputs.
            if journal.saved_funding(identity)==document:
                if await _observe(state.coinset,journal,row,bundle,clock):
                    return journal.status(identity)
                current=journal.status(identity)
                if _waiting(journal,identity,int(clock())):
                    return current
            raise
        now=window()
        if not _claim(journal,identity,document,now):
            return journal.status(identity)
        # Bound all provider retries to the signed dispatch deadline.
        remaining=(a.open_before if row['kind']=='OPEN_PROPOSAL' else a.closes_at)-clock()
        try:
            need(remaining>0, 'The approved dispatch window closed')
            async with asyncio.timeout(min(remaining,80)):
                await state.coinset.push_tx_confirmed_in_primary_mempool(document['spendBundle'],required_coin_id=coin,
                    required_spend_bundle_id=bundle_id(bundle),timeout_seconds=8,poll_seconds=0.5)
                need(await _observe(state.coinset,journal,row,bundle,clock),'Original submission awaits confirmation')
        except (OSError,RuntimeError,TimeoutError,ValueError,KeyError) as exc:
            journal.fail(identity,'RECONCILIATION_REQUIRED',int(clock()))
            raise ProtocolSubmissionError('Check the saved native transaction before retrying') from exc
    return journal.status(identity)
