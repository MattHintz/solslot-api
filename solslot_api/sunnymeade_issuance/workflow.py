"""Private R1. Never selects coins, signs, contacts wallets or submits."""
from __future__ import annotations
import asyncio
from dataclasses import dataclass, replace
import time
from typing import Callable

from chia.types.coin_spend import CoinSpend
from chia_rs import AugSchemeMPL, G1Element, G2Element
from chia_rs.sized_bytes import bytes32
from solslot_puzzles.generation_admin_transactions import (
    PreparedAdministratorAction, complete_administrator_action)
from solslot_puzzles.generation_ballots import CurrentHoldings, CustodyAuthorization, open_proposal
from solslot_puzzles.generation_governance import ADMIN_APPROVAL_SECONDS
from solslot_puzzles.generation_sgt import ledger_inner, transition_digest
from solslot_puzzles.generation_transactions import NativeOperation, mint_collection
from solslot_puzzles.generation_vault import authorization_hash, signing_digest
from solslot_puzzles.holdings import HoldingKind
from solslot_puzzles.eip712_helpers import MAINNET_GENESIS_CHALLENGE, normalize_eip712_member_signature
from ..generation_administrator_evidence import resolve_generation_administrators
from ..generation_chain_evidence import GenerationChainAnchor, current_evidence_unchanged
from ..generation_holding_evidence import verified_sgt_inputs
from . import issuer_review as issuer
from . import mint_observer as observer
from .custody import HolderCustodyAnchor, resolve_holder_custody
from .mint_preflight import require, h

SCHEMA = 'solslot.sunnymeade.issuance.v1'


@dataclass(frozen=True)
class Host:
    seal: issuer.Seal
    anchor: GenerationChainAnchor
    provider: object
    reservations: Callable[[], frozenset[bytes32]]
    clock: Callable[[], float] = time.time
    custodies: tuple[HolderCustodyAnchor, ...] = ()


@dataclass(frozen=True)
class Intent:
    source_sha256: bytes32
    edition: bytes32
    bill: bytes32
    proposal: bytes32
    holdings_root: bytes32
    ledger_sequence: int
    governance_coin: bytes32
    mint_coin: bytes32
    issued_at: int


@dataclass(frozen=True)
class Consent:
    intent: Intent
    action: PreparedAdministratorAction
    inputs: tuple[bytes32,...]


@dataclass(frozen=True)
class Sponsor:
    holding_id: bytes32
    vault_id: bytes32
    expires_at: int
    signature: bytes


@dataclass(frozen=True)
class Plan:
    intent: Intent
    operation: NativeOperation
    checked_at: int
    expires_at: int
    commitment: bytes32
    height: int


async def _observe(raw,host,guard):
    return await observer._observe(raw,seal=host.seal,anchor=host.anchor,provider=host.provider,
        reservations=host.reservations,clock=host.clock,verify_head=guard)


def _before(chain,head,now):
    issuer._current(head,now)


async def review(source_json: bytes, *, host: Host) -> issuer.Review:
    return (await _observe(source_json,host,_before))[0]


def _intent(seal,chain,head,issued):
    tree,seq=chain.holdings.state
    bill=seal.edition.bill()
    require(tree.root.eligible>0 and type(issued) is int and issued>=issuer.CLOSE,'invalid publication')
    return Intent(seal.source_sha256,seal.edition.commitment,bill.get_tree_hash(),
        head.governance.proposal_id(bill,tree),tree.root.hash,seq,chain.governance.current.coin.name(),
        chain.economic_components[head.mint.component_id].current.coin.name(),issued)


async def _final_checks(host, node, head):
    """Verification can continue after observation. Recheck after the last proof read."""
    await observer.check_primary_network(host.provider,'mainnet')
    observer._primary(host.provider,node)
    reserved=host.reservations()
    require(type(reserved) is frozenset and reserved==head.reserved_elsewhere,'changed funding holds')


async def _consent(raw,host,slot,issued=None):
    node=host.provider.primary
    _,chain,head=await _observe(raw,host,_before)
    frozen=host.anchor.administrator
    admins=await resolve_generation_administrators(frozen,provider=host.provider)
    authority=admins.authority.verified_tip(head.registry.administrator_id,admins.authority.state)
    identities=tuple(e.verified_tip(policy,authority.launcher_id) for e,policy in
                     zip(admins.identities,frozen.identity_vaults,strict=True))
    now=int(host.clock())
    issued=now if issued is None else issued
    require(issued<=now<issued+ADMIN_APPROVAL_SECONDS,'expired or future consent')
    intent=_intent(host.seal,chain,head,issued)
    action=PreparedAdministratorAction(head.mint.generation,frozen,authority,identities,
        chain.governance.current.coin.puzzle_hash,'PUBLICATION_APPROVAL',intent.proposal,issued,slot).validate()
    records=(*chain.current_records,*admins.current_records,*head.funding)
    pins=tuple(sorted(r.coin.name() for r in records))
    require(len(set(pins))==len(pins) and await _same(records,host.provider),'changed inputs')
    await _final_checks(host,node,head)
    now=int(host.clock())
    issuer._current(head,now)
    require(issued<=now<issued+ADMIN_APPROVAL_SECONDS,'expired or future consent')
    return Consent(intent,action,pins),chain,head,records


async def consent(source_json: bytes, *, host: Host, coadministrator_slot: int) -> Consent:
    async with asyncio.timeout(30):
        return (await _consent(source_json,host,coadministrator_slot))[0]


def _signature(selection,gov,vault,fields,item,proposal):
    out=replace(item.descriptor,kind=HoldingKind.LOCKED_HOLDER,lock_id=proposal)
    digest=transition_digest(gov.sgt,item.coin,'LOCK',(out,))
    args=(gov.sgt.generation,vault.coin.name(),item.coin.name(),digest,selection.expires_at)
    key=fields[1].as_atom()
    scheme=fields[2].as_int()
    require(type(selection.signature) is bytes,'missing holder signature')
    if scheme==3:
        signature=normalize_eip712_member_signature(signature=selection.signature,
            digest=bytes32(signing_digest(*args,network='mainnet')),compressed_pubkey=key)
        return signature,G2Element()
    require(scheme==1,'unknown custody')
    pk=G1Element.from_bytes(key)
    sig=G2Element.from_bytes(selection.signature)
    message=authorization_hash(*args)+vault.coin.name()+MAINNET_GENESIS_CHALLENGE
    require(pk!=G1Element() and sig!=G2Element() and AugSchemeMPL.verify(pk,message,sig),
            'wrong Mainnet holder authorization')
    return b'',sig


def _tips(chain,head):
    return (chain.governance.verified_tip(head.registry.governance_id,head.governance.inner()),
            chain.registry.verified_tip(head.registry.launcher_id,head.registry.inner()))


async def opening(source_json: bytes, *, host: Host, consent_record: Consent,
                  admin_signatures: dict[int,bytes], sponsors: tuple[Sponsor,...]) -> NativeOperation:
    """Assemble a reviewed publication from externally supplied authorizations."""
    async with asyncio.timeout(30):
        node=host.provider.primary
        expected,chain,head,records=await _consent(source_json,host,
            consent_record.action.coadministrator_slot,consent_record.intent.issued_at)
        require(expected==consent_record,'publication or input changed')
        action=expected.action
        signed=complete_administrator_action(action,admin_signatures)
        gov=head.governance
        tree,seq=chain.holdings.state
        require(type(sponsors) is tuple and 1<=len(sponsors)<=32 and
                all(type(s) is Sponsor and type(s.holding_id) is bytes32 and type(s.vault_id) is bytes32
                    and type(s.expires_at) is int for s in sponsors),'invalid sponsors')
        holdings=await verified_sgt_inputs(tuple(s.holding_id for s in sponsors),
            bindings=gov.sgt,tree=tree,provider=host.provider)
        catalog={c.launcher_id:c for c in host.custodies}
        require(len(catalog)==len(host.custodies),'ambiguous custody')
        auths,signatures,extra=[],[signed.aggregated_signature],[]
        for s,item in zip(sponsors,holdings,strict=True):
            c=catalog.get(s.vault_id)
            require(type(c) is HolderCustodyAnchor and c.generation==head.mint.generation
                    and c.pool_id==head.pool.launcher_id and c.owner==item.descriptor.owner
                    and int(host.clock())<s.expires_at<=action.issued_at+ADMIN_APPROVAL_SECONDS,
                    'invalid custody, holder or expiry')
            history=await resolve_holder_custody(c,provider=host.provider)
            vault=history.verified_tip(c.launcher_id,history.state)
            evm,bls=_signature(s,gov,vault,c.fields(history.state),item,expected.intent.proposal)
            auths.append(CustodyAuthorization(item,vault,s.expires_at,evm,network='mainnet'))
            signatures.append(bls)
            extra.append(history.current)
        gt,rt=_tips(chain,head)
        ledger=chain.holdings.verified_tip(gov.sgt.ledger_launcher_id,ledger_inner(gov.sgt,tree,seq))
        opened=open_proposal(gov,gt,head.registry,rt,CurrentHoldings(gov.sgt,tree,seq,ledger),
            host.seal.edition.bill(),action.administrator,signed.spends,action.issued_at,tuple(auths))
        require(opened.governance.active.proposal_id==expected.intent.proposal and
                await _same((*records,*extra),host.provider),'opening inputs changed')
        require(await verified_sgt_inputs(tuple(s.holding_id for s in sponsors),bindings=gov.sgt,
                tree=tree,provider=host.provider)==holdings,'holder inputs changed')
        await _final_checks(host,node,head)
        now=int(host.clock())
        issuer._current(head,now)
        require(action.issued_at<=now<min(s.expires_at for s in sponsors),'expired or future sponsorship')
        return opened.operation.with_aggregated_signature(AugSchemeMPL.aggregate(signatures))


def _approved(chain,head,now,seal,intent):
    issuer._authority(head,now)
    gov=head.governance
    ed=seal.edition
    bill=ed.bill()
    key=gov.action_key(intent.proposal,bill)
    require(type(intent) is Intent and intent.source_sha256==seal.source_sha256
            and intent.edition==ed.commitment and intent.bill==bill.get_tree_hash()
            and chain.economic_components[head.mint.component_id].current.coin.name()==intent.mint_coin
            and head.record.valid_after<=now<head.record.valid_until
            and intent.proposal in gov.closed.keys and key in gov.approved.keys,
            'mint is not closed, approved, current and unused')
    # Preserve a subsequent ballot during execution. A new vote cannot authorize this bill.
    matches=[t for t in chain.governance.transitions if t.action=='OPEN'
             and t.after.active.proposal_id==intent.proposal]
    closes=[t for t in chain.governance.transitions if t.action=='FINALIZE'
            and t.before.active.proposal_id==intent.proposal]
    require(len(matches)==len(closes)==1,'missing unique confirmed opening and closure')
    opened,closed=matches[0],closes[0]
    vote=closed.before.active
    require(h(opened.before.inner().get_tree_hash())==issuer.GOV
            and opened.successor.parent_coin_info==intent.governance_coin
            and opened.publication_issued_at==intent.issued_at
            and opened.publication_expires_at==intent.issued_at+ADMIN_APPROVAL_SECONDS
            and opened.after.active.bill==vote.bill==bill
            and opened.before.proposal_commitment(bill,vote.snapshot,259200)==intent.proposal
            and vote.snapshot.hash==intent.holdings_root and vote.ledger_sequence==intent.ledger_sequence
            and vote.voting_seconds==259200 and vote.yes_weight>=vote.required_votes
            and intent.issued_at<=vote.opened_at<opened.publication_expires_at
            and vote.voting_closes_at<=now and key in closed.after.approved.keys,
            'wrong proposal, interval, source or quorum')


def _assemble(chain,head,seal,intent,funding_spends):
    gt,rt=_tips(chain,head)
    m,st=head.mint,head.witness.statutes
    def tip(obj):
        return chain.economic_components[obj.component_id].verified_tip(obj.launcher_id,obj.inner())
    require(type(funding_spends) is tuple and len(funding_spends)==100 and
            all(type(s) is CoinSpend and s.coin==r.coin for s,r in
                zip(funding_spends,head.funding,strict=True)),'funding differs from sealed order')
    op,next_gov,after,items=mint_collection(head.governance,gt,head.registry,rt,m,tip(m),
        intent.proposal,seal.edition,funding_spends,valuation=head.witness,statutes_tip=tip(st))
    require(len(items)==after.issued_count==100 and len(op.spends)==204 and len(op.successors)==4
            and next_gov.active==head.governance.active
            and head.governance.action_key(intent.proposal,seal.edition.bill()) not in next_gov.approved.keys,
            'unexpected V6 transition')
    return Plan(intent,op,head.checked_at,head.record.valid_until,op.commitment,head.height)


async def issuance(source_json: bytes, *, host: Host, intent: Intent,
                   funding_spends: tuple[CoinSpend,...]) -> Plan:
    """Assemble unsigned exact reviewed inputs once the matching vote has closed."""
    def guard(chain,head,now):
        _approved(chain,head,now,host.seal,intent)
    async with asyncio.timeout(30):
        node=host.provider.primary
        _,chain,head=await _observe(source_json,host,guard)
        plan=_assemble(chain,head,host.seal,intent,funding_spends)
        require(await current_evidence_unchanged(chain,provider=host.provider)
                and await _same(head.funding,host.provider),'changed final inputs')
        await _final_checks(host,node,head)
        guard(chain,head,int(host.clock()))
        return plan


async def _same(records,provider):
    for offset in range(0,len(records),100):
        chunk=records[offset:offset+100]
        if await observer._funding(provider,tuple(r.coin.name() for r in chunk))!=chunk:
            return False
    return True
