"""Unsigned Mainnet review from an existing trusted primary provider, never an HTTP endpoint."""
from __future__ import annotations
import asyncio
import time
from dataclasses import dataclass, replace
from hashlib import sha256
from typing import Callable

from chia_rs.sized_bytes import bytes32
from solslot_api.generation_chain_evidence import (
    GenerationChainAnchor, GenerationChainEvidence, current_evidence_unchanged, resolve_generation_chain,
)
from solslot_api.generation_coin_evidence import read_confirmed_coin
from solslot_api.generation_deed_swap import current_collections
from solslot_api.generation_mint_checks import primary_mint_coin_records
from solslot_api.native_admin_identity import check_primary_network
from solslot_puzzles.generation_mint import GenerationMint, MainnetMintEdition, MintValuationWitness
from solslot_puzzles.generation_pool import GenerationPool
from solslot_puzzles.generation_statutes import GenerationStatutes
from . import issuer_review as issuer
from . import mint_preflight as p


def _primary(provider, node):
    p.require(node is not None and provider.primary is node and
              provider.config.network == 'mainnet' and provider.config.primary_required is True,
              'missing or changed Mainnet primary')


async def _peak(provider) -> tuple[int,bytes32]:
    raw = await provider.get_blockchain_state_primary()
    chain = raw['blockchain_state']
    peak = chain['peak']
    p.require(raw.get('success') is True and chain['sync']['synced'] is True
              and chain['sync']['sync_mode'] is False and type(peak['height']) is int
              and peak['height'] > 0, 'invalid primary peak')
    return peak['height'],p.digest('0x'+peak['header_hash'].removeprefix('0x').lower())


@dataclass(frozen=True)
class Snapshot:
    """#208 readiness reader. Carries neither a freshness assertion nor spending holds."""
    governance: object
    registry: object
    mint: GenerationMint
    witness: MintValuationWitness


def _snapshot(chain: GenerationChainEvidence, checked: int, height: int | None = None,
              reserved: frozenset[bytes32] | None = None) -> Snapshot | issuer.Snapshot:
    readiness = height is None and reserved is None
    if readiness:
        height = checked
    p.require(type(height) is int and height > 0 and (readiness or type(reserved) is frozenset),
              'missing snapshot height or reservations')
    p.require(type(chain) is GenerationChainEvidence and chain.network=='mainnet',
              'expected Mainnet resolver evidence')
    components = chain.economic_components
    p.require(len(components)==3 and all(key==entry.state.component_id for key,entry in components.items()),
              'unexpected economic authorities')
    def history(kind):
        values = [entry for entry in components.values() if type(entry.state) is kind]
        p.require(len(values)==1,'missing or duplicate authority')
        return values[0]
    records=chain.current_records
    p.require(len({v.coin.name() for v in records})==6 and
              all(type(v.confirmed_height) is int and 0<v.confirmed_height<=height
                  and v.spent_height==0 for v in records),'invalid authority tips')
    statutes = history(GenerationStatutes)
    witness = MintValuationWitness(statutes.state,tuple(current_collections(statutes)))
    if readiness:
        history(GenerationPool)
        return Snapshot(chain.governance.state, chain.registry.state, history(GenerationMint).state, witness)
    head = issuer.Snapshot(chain.network,checked,height,chain.governance.state,chain.registry.state,
                           history(GenerationPool).state,history(GenerationMint).state,witness,(),reserved)
    return head


async def _funding(provider, identities: tuple[bytes32,...]):
    raw = await primary_mint_coin_records(tuple(p.h(v) for v in identities),provider=provider)
    records = tuple(read_confirmed_coin(value,identity)
                    for value,identity in zip(raw,identities,strict=True))
    p.require(all(not v.spent_height for v in records),'funding already spent')
    return records


async def _observe(source_json: bytes, *, seal: issuer.Seal, anchor: GenerationChainAnchor,
                         provider, reservations: Callable[[],frozenset[bytes32]],
                         clock: Callable[[],float], verify_head):
    """Rebuild one unsigned display, without selecting, reserving, mutating or signing.

    seal, anchor, provider, clock and the synchronous reservations reader are server-side
    dependencies. Only source_json is accepted from a reviewer. All failures propagate.
    """
    p.require(type(seal) is issuer.Seal and type(seal.edition) is MainnetMintEdition
              and type(seal.source_sha256) is bytes32 and type(anchor) is GenerationChainAnchor
              and p.h(anchor.issuance.generation)==p.GENERATION and anchor.administrator is not None
              and anchor.administrator.identity_vaults[0].network=='mainnet',
              'trusted Mainnet seal and anchor required')
    source = issuer._read(source_json)
    p.require(sha256(issuer.canonical(source)).digest()==seal.source_sha256
              and seal.edition.generation==anchor.issuance.generation
              and p.h(seal.edition.collection)==p.COLLECTION and len(seal.edition.rows)==100,
              'wrong independently sealed input')
    ids = tuple(row.launcher_parent for row in seal.edition.rows)
    p.require(len(set(ids))==100 and all(type(x) is bytes32 and x!=bytes32.zeros for x in ids),
              'invalid launcher identities')
    node = provider.primary
    _primary(provider,node)
    async with asyncio.timeout(30):
        start = int(clock())
        reserved = reservations()
        p.require(type(reserved) is frozenset and all(type(x) is bytes32 for x in reserved)
                  and reserved.isdisjoint(ids),'missing reservation evidence or conflicting hold')
        await check_primary_network(provider,'mainnet')
        chain = await resolve_generation_chain(anchor,provider=provider)
        peak = await _peak(provider)
        _primary(provider,node)
        head = _snapshot(chain,start,peak[0],reserved)
        verify_head(chain,head,start)
        # Reject changed sources and unavailable inputs before reading funding.
        edition = p.edition_for(head,source)
        p.require(edition.commitment==seal.edition.commitment,'independent edition changed')
        first = await _funding(provider,ids)
        p.require(await current_evidence_unchanged(chain,provider=provider),'authority changed')
        p.require(first==await _funding(provider,ids),'funding evidence changed')
        p.require(peak==await _peak(provider),'peak changed during funding verification')
        _primary(provider,node)
        latest = reservations()
        p.require(type(latest) is frozenset and latest==reserved,'reservations changed')
        # Recheck the source, typed seal, ordered records, terms, freshness and exclusive deadline.
        head = replace(head,funding=first)
        review = issuer._checked(source_json,seal,head)
        verify_head(chain,head,int(clock()))
        return review,chain,head
