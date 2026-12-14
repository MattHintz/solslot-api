"""Unsigned Mainnet review from an existing trusted primary provider, never an HTTP endpoint."""

from __future__ import annotations

from dataclasses import dataclass

from chia_rs.sized_bytes import bytes32
from solslot_puzzles.generation_governance import Governance
from solslot_puzzles.generation_mint import (
    GenerationMint,
    MintValuationWitness,
)
from solslot_puzzles.generation_pool import GenerationPool
from solslot_puzzles.generation_registry import Registry
from solslot_puzzles.generation_statutes import GenerationStatutes

from solslot_api.generation_chain_evidence import (
    GenerationChainEvidence,
)
from solslot_api.generation_deed_swap import current_collections

from . import mint_preflight as p


def _primary(provider, node):
    p.require(
        node is not None
        and provider.primary is node
        and provider.config.network == "mainnet"
        and provider.config.primary_required is True,
        "missing or changed Mainnet primary",
    )


async def _peak(provider) -> tuple[int, bytes32]:
    raw = await provider.get_blockchain_state_primary()
    chain = raw["blockchain_state"]
    peak = chain["peak"]
    p.require(
        raw.get("success") is True
        and chain["sync"]["synced"] is True
        and chain["sync"]["sync_mode"] is False
        and type(peak["height"]) is int
        and peak["height"] > 0,
        "invalid primary peak",
    )
    return peak["height"], p.digest(
        "0x" + peak["header_hash"].removeprefix("0x").lower()
    )


@dataclass(frozen=True)
class Snapshot:
    governance: Governance
    registry: Registry
    mint: GenerationMint
    witness: MintValuationWitness


def _snapshot(chain: GenerationChainEvidence, height: int) -> Snapshot:
    p.require(
        type(chain) is GenerationChainEvidence and chain.network == "mainnet",
        "expected Mainnet resolver evidence",
    )
    components = chain.economic_components
    p.require(
        len(components) == 3
        and all(key == entry.state.component_id for key, entry in components.items()),
        "unexpected economic authorities",
    )

    def history(kind):
        values = [entry for entry in components.values() if type(entry.state) is kind]
        p.require(len(values) == 1, "missing or duplicate authority")
        return values[0]

    records = chain.current_records
    p.require(
        len({v.coin.name() for v in records}) == 6
        and all(
            type(v.confirmed_height) is int
            and 0 < v.confirmed_height <= height
            and v.spent_height == 0
            for v in records
        ),
        "invalid authority tips",
    )
    statutes = history(GenerationStatutes)
    witness = MintValuationWitness(statutes.state, tuple(current_collections(statutes)))
    history(GenerationPool)
    return Snapshot(
        chain.governance.state,
        chain.registry.state,
        history(GenerationMint).state,
        witness,
    )
