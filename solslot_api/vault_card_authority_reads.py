"""Reuse verified issuance history on one node while checking its current authorities."""
import asyncio
from dataclasses import dataclass
import time

import httpx

from .generation_chain_evidence import (
    GenerationChainAnchor, GenerationChainEvidence, current_evidence_unchanged, resolve_generation_chain,
)
from .inventory_expiry_clock import parse_peak
from .stripe_delivery_finality import canonical_header


@dataclass(frozen=True)
class CheckoutAuthorityHistory:
    release: str
    anchor: GenerationChainAnchor
    height: int
    header_hash: str
    read_at: float
    chain: GenerationChainEvidence


async def checkout_authority_history(anchor, provider, release, network_info):
    node = getattr(provider, 'primary', None)
    if node is None or not hasattr(node, 'get_block_record_by_height'):
        return await resolve_generation_chain(anchor, provider=provider)

    unavailable = (TimeoutError, OSError, httpx.HTTPError, KeyError, ValueError, TypeError, RuntimeError, AttributeError)
    earlier = getattr(provider, '_vault_card_authority_history', None)
    if (isinstance(earlier, CheckoutAuthorityHistory) and earlier.release == release
            and earlier.anchor == anchor and 0 <= time.monotonic() - earlier.read_at < 120):
        try:
            async with asyncio.timeout(2):
                state, header = await asyncio.gather(provider.get_blockchain_state_primary(),
                                                     canonical_header(node, earlier.height))
                height, _ = parse_peak(network_info, state, 'testnet11')
        except unavailable:
            pass
        else:
            if height >= earlier.height and header == earlier.header_hash:
                try:
                    if await current_evidence_unchanged(earlier.chain, provider=provider):
                        return earlier.chain
                except unavailable:
                    # A reorganization can remove a formerly confirmed coin entirely.
                    # Replay the chain from issuance before accepting any replacement.
                    pass

    chain = await resolve_generation_chain(anchor, provider=provider)
    try:
        async with asyncio.timeout(2):
            height, header = parse_peak(network_info, await provider.get_blockchain_state_primary(), 'testnet11')
        if all(record.confirmed_height <= height for record in chain.current_records):
            provider._vault_card_authority_history = CheckoutAuthorityHistory(
                release, anchor, height, header, time.monotonic(), chain)
    except unavailable:
        pass
    return chain
