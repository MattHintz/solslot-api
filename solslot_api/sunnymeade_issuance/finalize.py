"""Pinned, read-only Sunnymeade governance reviews. Never returns native spend bytes."""
from __future__ import annotations
import asyncio
import time

from chia.consensus.default_constants import DEFAULT_CONSTANTS
from chia_rs import G2Element, MEMPOOL_MODE, get_flags_for_height_and_constants, validate_clvm_and_signature
from solslot_puzzles.generation_transactions import anchor_vote, finalize_vote, apply_statutes
from solslot_puzzles.protocol_statutes_v1 import CollectionStatute
from ..generation_chain_evidence import GenerationChainAnchor, current_evidence_unchanged, resolve_generation_chain
from ..generation_coin_evidence import read_confirmed_coin
from ..native_admin_identity import check_primary_network
from ..vault_card_progress import transaction_point
from . import issuer_review as ir, mint_observer as observer, mint_preflight as p
from .workflow import Host, Intent, _observe, _final_checks
from .mint_preflight import h, require

SCHEMA = 'solslot.sunnymeade.governance-review.v1'
VALUATION = p.digest('0x8f8fce99c53d9ee8c57eb8af7ca1f4c2cc9c008a8fee0c9c835e5b42b2a824ec')
DURATION = 259200


async def _point(provider,node,now):
    observer._primary(provider,node)
    await check_primary_network(provider,'mainnet')
    height,header=await observer._peak(provider)
    block,stamp=await transaction_point(node,height,h(header))
    require(0<=now-stamp<=600,'stale or future transaction-block time')
    return height,header,block,stamp


def _vote(active,bill,proposal):
    require(active is not None and active.proposal_id==proposal and active.bill==bill
            and active.voting_seconds==DURATION,'different or missing ballot')


def _finish(chain,active,stamp):
    gov=chain.governance.state
    require(active.opened_at and stamp>=active.voting_closes_at,'transaction block precedes closing time')
    require(active.required_votes<=active.yes_weight<=active.snapshot.eligible,'insufficient confirmed votes')
    tip=chain.governance.verified_tip(gov.sgt.governance_launcher_id,gov.inner())
    op,after=finalize_vote(gov,tip)
    require(after.active is None and active.proposal_id in after.closed.keys and
            gov.action_key(active.proposal_id,active.bill) in after.approved.keys,'unexpected closure')
    return op


def _document(op,vote,point,checked,stage,*,birth=None):
    height,header,block,stamp=point
    constants=DEFAULT_CONSTANTS
    flags=MEMPOOL_MODE|get_flags_for_height_and_constants(height,constants)
    require(op.aggregated_signature==G2Element() and h(op.generation)==p.GENERATION,
            'unexpected signed action')
    result,*_=validate_clvm_and_signature(op.bundle(),constants.MAX_BLOCK_COST_CLVM,constants,flags)
    require(0<result.cost<=constants.MAX_BLOCK_COST_CLVM and result.removal_amount==result.addition_amount
            and result.height_absolute<=height and result.seconds_absolute<=stamp
            and (result.before_height_absolute is None or height<result.before_height_absolute)
            and (result.before_seconds_absolute is None or stamp<result.before_seconds_absolute),
            'native window or conservation check failed')
    if op.kind=='FINALIZE_VOTE':
        require(result.seconds_absolute==vote.voting_closes_at,'native clock mismatch')
    if op.kind=='ANCHOR_VOTE':
        require(any(s.birth_seconds==birth and bytes(s.coin_id)==vote.clock_id for s in result.spends),
                'native ballot clock mismatch')
    return dict(schema=SCHEMA,readOnly=True,stage=stage,kind=op.kind,network='mainnet',
        generationId=p.GENERATION,collectionId=p.COLLECTION,proposalId=h(vote.proposal_id),
        billHash=h(vote.bill.get_tree_hash()),yesWeight=vote.yes_weight,requiredVotes=vote.required_votes,
        openedAt=birth or vote.opened_at,closesAt=(birth or vote.opened_at)+DURATION,
        checkedAt=checked,peakHeight=height,peakHeader=h(header),transactionHeight=block,
        transactionTimestamp=stamp,nativeCost=int(result.cost),protocolCommitment=h(op.commitment),
        inputIds=[h(s.coin.name()) for s in op.spends],outputIds=[h(t.coin.name()) for t in op.successors],
        newProtocolSignatures=0,feeIncluded=False)


async def _recheck(chain,provider,node,clock,start,point):
    require(await current_evidence_unchanged(chain,provider=provider),'authority changed')
    require(await _point(provider,node,int(clock()))==point,'primary chain changed')
    observer._primary(provider,node)
    require(0<=int(clock())-start<=30,'expired review')


async def _valuation(anchor,provider,clock,*,applying):
    require(type(anchor) is GenerationChainAnchor and h(anchor.issuance.generation)==p.GENERATION
            and anchor.administrator is not None and anchor.administrator.identity_vaults[0].network=='mainnet',
            'pinned Mainnet authority required')
    start=int(clock())
    node=provider.primary
    observer._primary(provider,node)
    await check_primary_network(provider,'mainnet')
    chain=await resolve_generation_chain(anchor,provider=provider)
    point=await _point(provider,node,int(clock()))
    head=observer._snapshot(chain,start,point[0],frozenset())
    gov,reg,st=head.governance,head.registry,head.witness.statutes
    require(gov.kernel_revision==4 and gov.nonce==1 and not gov.upgrade_reserved
            and not reg.pending and not reg.reopening and not reg.pause_mask
            and reg.generation==gov.sgt.generation==st.generation==anchor.issuance.generation
            and not head.witness.collections and st.revision==0 and h(head.mint.inner().get_tree_hash())==ir.MINT,
            'first valuation already applied or authority changed')
    mark=CollectionStatute(p.digest(p.COLLECTION),*ir.MARK[1:])
    bill,_,_=st.record_change('COLLECTION',(),mark)
    require(h(bill.get_tree_hash())==p.BILL,'valuation commitment changed')
    key=gov.action_key(VALUATION,bill)
    if applying:
        matches=[t for t in chain.governance.transitions if t.action=='FINALIZE'
                 and t.before.active and t.before.active.proposal_id==VALUATION]
        require(len(matches)==1 and gov.active is None and VALUATION in gov.closed.keys
                and key in gov.approved.keys,'valuation lacks a closed, unused approval')
        vote=matches[0].before.active
    else:
        vote=gov.active
    _vote(vote,bill,VALUATION)
    require(vote.opened_at==ir.CLOSE-DURATION and vote.voting_closes_at==ir.CLOSE
            and vote.snapshot.eligible==30000 and vote.required_votes==15000
            and vote.required_votes<=vote.yes_weight<=vote.snapshot.eligible,'unexpected clock or quorum')
    require(point[3]>=ir.CLOSE,'transaction block precedes closing time')
    if applying:
        require(int(clock())<mark.valid_until,'expired valuation')
        history=chain.economic_components[st.component_id]
        op,after,updated,records=apply_statutes(gov,chain.governance.verified_tip(reg.governance_id,gov.inner()),
            reg,chain.registry.verified_tip(reg.launcher_id,reg.inner()),st,
            history.verified_tip(st.launcher_id,st.inner()),VALUATION,'COLLECTION',(),mark)
        require(h(after.inner().get_tree_hash())==ir.GOV and h(updated.inner().get_tree_hash())==ir.STATUTES
                and key not in after.approved.keys and tuple(records)==(mark,),'unexpected valuation successor')
    else:
        op=_finish(chain,vote,point[3])
    doc=_document(op,vote,point,start,'APPLY_VALUATION' if applying else 'FINISH_VALUATION')
    await _recheck(chain,provider,node,clock,start,point)
    require(not applying or int(clock())<mark.valid_until,'valuation expired during verification')
    return doc,op


async def finish_valuation(*,anchor,provider,clock=time.time) -> dict:
    async with asyncio.timeout(30):
        return (await _valuation(anchor,provider,clock,applying=False))[0]


async def apply_valuation(*,anchor,provider,clock=time.time) -> dict:
    async with asyncio.timeout(30):
        return (await _valuation(anchor,provider,clock,applying=True))[0]


async def _birth(provider,node,vote,opening,point):
    raw=await provider.get_coin_record_by_name_primary(h(vote.clock_id))
    record=read_confirmed_coin(raw,vote.clock_id,allow_zero=True)
    height=record.confirmed_height
    require(record.coin.amount==0 and not record.spent_height and height<=point[2]
            and record.coin.parent_coin_info==opening.successor.parent_coin_info,
            'incorrect opening clock coin')
    at,stamp=await transaction_point(node,height)
    require(at==height and type(raw.get('timestamp')) is int and stamp==raw['timestamp']
            and opening.publication_issued_at<=stamp<opening.publication_expires_at
            and stamp<=point[3],'incorrect confirmed clock birth')
    return record.coin,stamp


async def _issuance(raw,host,intent,*,anchoring):
    require(type(host) is Host and type(intent) is Intent,'trusted host and retained consent required')
    provider,clock=host.provider,host.clock
    node=provider.primary
    def guard(chain,head,now):
        ir._authority(head,now)
        gov=head.governance
        bill=host.seal.edition.bill()
        _vote(gov.active,bill,intent.proposal)
        require(intent.source_sha256==host.seal.source_sha256 and intent.edition==host.seal.edition.commitment
                and intent.bill==bill.get_tree_hash() and intent.holdings_root==gov.active.snapshot.hash
                and intent.ledger_sequence==gov.active.ledger_sequence
                and intent.mint_coin==chain.economic_components[head.mint.component_id].current.coin.name()
                and gov.nonce==2 and intent.proposal not in gov.closed.keys
                and gov.action_key(intent.proposal,bill) not in gov.approved.keys,'issuance consent changed')
    _,chain,head=await _observe(raw,host,guard)
    gov=head.governance
    vote=gov.active
    matches=[t for t in chain.governance.transitions if t.action=='OPEN'
             and t.after.active.proposal_id==intent.proposal]
    require(len(matches)==1,'missing confirmed opening')
    before=matches[0]
    require(h(before.before.inner().get_tree_hash())==ir.GOV
            and before.successor.parent_coin_info==intent.governance_coin
            and before.publication_issued_at==intent.issued_at
            and before.publication_expires_at==intent.issued_at+86400
            and before.before.proposal_commitment(vote.bill,vote.snapshot,DURATION)==intent.proposal,
            'opening differs from retained review')
    point=await _point(provider,node,int(clock()))
    require(point[0]>=head.height,'primary height regressed')
    birth=vote.opened_at
    if anchoring:
        require(not birth,'opening already anchored')
        coin,birth=await _birth(provider,node,vote,before,point)
        tip=chain.governance.verified_tip(head.registry.governance_id,gov.inner())
        op,after=anchor_vote(gov,tip,coin,birth)
        require(after.active.voting_closes_at==birth+DURATION,'unexpected anchored deadline')
    else:
        require(intent.issued_at<=birth<before.publication_expires_at,'unanchored or expired opening')
        op=_finish(chain,vote,point[3])
    doc=_document(op,vote,point,head.checked_at,
                  'ANCHOR_ISSUANCE' if anchoring else 'FINISH_ISSUANCE',birth=birth)
    if anchoring:
        require((coin,birth)==await _birth(provider,node,vote,before,point),'opening clock changed')
    await _recheck(chain,provider,node,clock,head.checked_at,point)
    await _final_checks(host,node,head)
    guard(chain,head,int(clock()))
    return doc,op


async def anchor_issuance(source_json: bytes, *, host: Host, intent: Intent) -> dict:
    async with asyncio.timeout(30):
        return (await _issuance(source_json,host,intent,anchoring=True))[0]


async def finish_issuance(source_json: bytes, *, host: Host, intent: Intent) -> dict:
    async with asyncio.timeout(30):
        return (await _issuance(source_json,host,intent,anchoring=False))[0]
