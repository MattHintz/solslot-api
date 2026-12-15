"""Read-only, unsigned comparison for Sunnymeade's issuance-first sequence.

The observer and the independent source reviewer supply trusted data. No transport,
database, clock, signing method or transaction builder is used by this module.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from hashlib import sha256
from typing import Any, TypedDict

from chia.types.blockchain_format.program import Program
from chia_rs.sized_bytes import bytes32
from solslot_api.generation_chain_evidence import public_bill
from solslot_api.generation_collection_schedule import usable_window
from solslot_api.vault_chain_evidence import ConfirmedVaultCoin
from solslot_puzzles.generation_governance import Governance
from solslot_puzzles.generation_mint import GenerationMint, MainnetMintEdition, MintValuationWitness
from solslot_puzzles.generation_pool import GenerationPool
from solslot_puzzles.generation_registry import Registry, PauseScope
from solslot_puzzles.protocol_statutes_v1 import CollectionStatute

from . import mint_preflight as p

SCHEMA = 'solslot.sunnymeade.mint-review.v1'
CLOSE = 1797288057
# The first three hashes pin the original authority and the *projected* first
# statute/governance successors. They never establish that a vote has passed.
MINT = '0x79928f844ad60a5ad61da02748d069fc35a7f76773d541cfb773a1ddb45c4445'
STATUTES = '0xbfb12039d71768439c0dba9bb9d4a73ee5dcd02e54aed7afd961bcb400db1fb4'
GOV = '0xa344352b84cdd6bd938f22a5eec8dc7b007cfbeeb6ae409220e8eaae8efecd8d'
MARK = [p.COLLECTION,87_000_000_000,87_000_000_000,1,1797519600,1797606000,1]


class MintSummary(TypedDict):
    purpose: str
    collectionId: str
    editionHash: str
    deedCount: int


class PublicBill(TypedDict):
    kind: str
    billHash: str
    mainnetMint: MintSummary


class Review(TypedDict):
    schema: str
    mode: str
    source: dict[str,Any]
    sourceSha256: str
    valuation: list[int|str]
    bill: PublicBill


@dataclass(frozen=True)
class Seal:
    """External pins from the independent source review, never from browser JSON."""
    source_sha256: bytes32
    edition: MainnetMintEdition
    funding_puzzle: bytes32
    funding_limit_mojos: int


@dataclass(frozen=True)
class Snapshot:
    """Observer's matching primary-chain read, with ordered funding records."""
    network: str
    checked_at: int
    height: int
    governance: Governance
    registry: Registry
    pool: GenerationPool
    mint: GenerationMint
    witness: MintValuationWitness
    funding: tuple[ConfirmedVaultCoin,...]
    reserved_elsewhere: frozenset[bytes32]

    @property
    def record(self) -> CollectionStatute:
        only, = self.witness.collections
        return only


def canonical(value: Any) -> bytes:
    # Validated source has only ASCII keys/strings and exactly bounded integers.
    return json.dumps(value,sort_keys=True,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()


def _read(raw: bytes) -> dict[str,Any]:
    p.require(type(raw) is bytes and 1 <= len(raw) <= 65536, 'invalid review size')
    try:
        doc=json.loads(raw.decode('utf-8'),object_pairs_hook=p.unique)
    except (UnicodeError,ValueError,RecursionError) as exc:
        raise p.InvalidReview('invalid or ambiguous review') from exc
    p.require(type(doc) is dict,'expected object')
    return doc


def _authority(head: Snapshot, now: int) -> None:
    g,reg,m,st=head.governance,head.registry,head.mint,head.witness.statutes
    p.require(head.network=='mainnet' and type(now) is int and type(head.checked_at) is int
              and CLOSE <= head.checked_at <= now <= head.checked_at+30
              and type(head.height) is int and head.height > 0,'stale or future evidence')
    p.require(reg.launcher_id==m.registry_id==st.registry_id==g.registry_id
              and reg.generation==m.generation==st.generation==g.sgt.generation==head.pool.generation
              and p.h(m.generation)==p.GENERATION and reg.governance_id==m.governance_id==g.sgt.governance_launcher_id
              and g.mint_id==m.launcher_id and m.pool_id==head.pool.launcher_id
              and not g.upgrade_reserved and not reg.pending and not reg.reopening
              and not reg.pause_mask & (PauseScope.NEW_PROPOSALS|PauseScope.MINT|PauseScope.NEW_OFFERS)
              and all(o.component() in reg.components for o in (m,st,g,head.pool)),
              'wrong, paused or busy authority')
    p.require(m.inventory_version==6 and not m.issued_count and not m.issued.keys
              and head.pool.config().pool_puzzle_version==10
              and p.h(m.inner().get_tree_hash())==MINT
              and p.h(st.inner().get_tree_hash())==STATUTES,
              'expected the first applied valuation and unused mint')
    p.require([p.h(head.record.collection_id),*head.record.as_program_value()[1:]]==MARK,
              'different valuation witness')
    p.require(g.kernel_revision==4 and g.proposal_duration()==259200,'governance changed')
    usable_window(head.record,st,now=now,voting_seconds=0)


def _current(head: Snapshot, now: int) -> None:
    _authority(head,now)
    p.require(head.governance.active is None and p.h(head.governance.inner().get_tree_hash())==GOV,
              'another ballot is active or governance advanced')
    usable_window(head.record,head.witness.statutes,now=now,voting_seconds=259200)


def review_bill(source_json: bytes, *, seal: Seal, head: Snapshot, now: int) -> Review:
    """Re-derive the exact public bill. Never accept a submitted bill or simulate authority."""
    _current(head,now)
    return _checked(source_json,seal,head)


def _checked(source_json,seal,head):
    source=_read(source_json)
    ed=p.edition_for(head,source)
    source_hash=bytes32(sha256(canonical(source)).digest())
    p.require(type(seal.source_sha256) is bytes32 and source_hash==seal.source_sha256
              and type(seal.edition) is MainnetMintEdition
              and Program.to(ed.program())==Program.to(seal.edition.program()),
              'independent seal mismatch')
    p.require(type(seal.funding_puzzle) is bytes32 and seal.funding_puzzle!=bytes32.zeros
              and type(seal.funding_limit_mojos) is int and 0<seal.funding_limit_mojos<2**64
              and type(head.funding) is tuple and len(head.funding)==100
              and type(head.reserved_elsewhere) is frozenset
              and all(type(x) is bytes32 for x in head.reserved_elsewhere),
              'missing funding checks')
    for row,rec in zip(ed.rows,head.funding,strict=True):
        p.require(type(rec) is ConfirmedVaultCoin and type(rec.confirmed_height) is int
                  and 0 < rec.confirmed_height <= head.height
                  and type(rec.spent_height) is int and rec.spent_height==0
                  and 1 <= rec.coin.amount <= seal.funding_limit_mojos
                  and rec.coin.puzzle_hash==seal.funding_puzzle
                  and rec.coin.name()==row.launcher_parent
                  and row.launcher_parent not in head.reserved_elsewhere,
                  'funding input changed, spent or reserved')
    intent=public_bill(ed.bill())
    p.require(intent['kind']=='MINT_MAINNET_EDITION' and intent['mainnetMint']['purpose']=='MAINNET',
              'unexpected bill domain')
    return Review(schema=SCHEMA,mode='UNSIGNED_REVIEW',source=source,
                  sourceSha256=p.h(source_hash),valuation=list(MARK),bill=intent)


def verify_review(raw: bytes, *, seal: Seal, head: Snapshot, now: int) -> Review:
    """Rebuild every derived field against a fresh observer read before comparison."""
    doc=_read(raw)
    p.require(doc.get('schema')==SCHEMA and doc.get('mode')=='UNSIGNED_REVIEW',
              'only an unsigned source review can be compared')
    expected=review_bill(canonical(doc.get('source')),seal=seal,head=head,now=now)
    p.require(canonical(doc)==canonical(expected),'public review changed')
    return expected
