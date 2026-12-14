"""Pinned, read-only Sunnymeade governance reviews. Never returns native spend bytes."""

from __future__ import annotations

import asyncio
import time

from chia.consensus.default_constants import DEFAULT_CONSTANTS
from chia_rs import (
    MEMPOOL_MODE,
    G2Element,
    get_flags_for_height_and_constants,
    validate_clvm_and_signature,
)
from solslot_puzzles.generation_transactions import (
    apply_statutes,
    finalize_vote,
)
from solslot_puzzles.protocol_statutes_v1 import CollectionStatute

from ..generation_chain_evidence import (
    GenerationChainAnchor,
    current_evidence_unchanged,
    resolve_generation_chain,
)
from ..native_admin_identity import check_primary_network
from ..vault_card_progress import transaction_point
from . import issuer_review as ir
from . import mint_observer as observer
from . import mint_preflight as p
from .mint_preflight import h, require

SCHEMA = "solslot.sunnymeade.governance-review.v1"
VALUATION = p.digest(
    "0x8f8fce99c53d9ee8c57eb8af7ca1f4c2cc9c008a8fee0c9c835e5b42b2a824ec"
)
DURATION = 259200


async def _point(provider, node, now):
    observer._primary(provider, node)
    await check_primary_network(provider, "mainnet")
    height, header = await observer._peak(provider)
    block, stamp = await transaction_point(node, height, h(header))
    require(0 <= now - stamp <= 600, "stale or future transaction-block time")
    return height, header, block, stamp


def _vote(active, bill, proposal):
    require(
        active is not None
        and active.proposal_id == proposal
        and active.bill == bill
        and active.voting_seconds == DURATION,
        "different or missing ballot",
    )


def _finish(chain, active, stamp):
    gov = chain.governance.state
    require(
        active.opened_at and stamp >= active.voting_closes_at,
        "transaction block precedes closing time",
    )
    require(
        active.required_votes <= active.yes_weight <= active.snapshot.eligible,
        "insufficient confirmed votes",
    )
    tip = chain.governance.verified_tip(gov.sgt.governance_launcher_id, gov.inner())
    op, after = finalize_vote(gov, tip)
    require(
        after.active is None
        and active.proposal_id in after.closed.keys
        and gov.action_key(active.proposal_id, active.bill) in after.approved.keys,
        "unexpected closure",
    )
    return op


def _document(op, vote, point, checked, stage):
    height, header, block, stamp = point
    constants = DEFAULT_CONSTANTS
    flags = MEMPOOL_MODE | get_flags_for_height_and_constants(height, constants)
    require(
        op.aggregated_signature == G2Element() and h(op.generation) == p.GENERATION,
        "unexpected signed action",
    )
    result, *_ = validate_clvm_and_signature(
        op.bundle(), constants.MAX_BLOCK_COST_CLVM, constants, flags
    )
    require(
        0 < result.cost <= constants.MAX_BLOCK_COST_CLVM
        and result.removal_amount == result.addition_amount
        and result.height_absolute <= height
        and result.seconds_absolute <= stamp
        and (
            result.before_height_absolute is None
            or height < result.before_height_absolute
        )
        and (
            result.before_seconds_absolute is None
            or stamp < result.before_seconds_absolute
        ),
        "native window or conservation check failed",
    )
    if op.kind == "FINALIZE_VOTE":
        require(
            result.seconds_absolute == vote.voting_closes_at, "native clock mismatch"
        )
    return dict(
        schema=SCHEMA,
        readOnly=True,
        stage=stage,
        kind=op.kind,
        network="mainnet",
        generationId=p.GENERATION,
        collectionId=p.COLLECTION,
        proposalId=h(vote.proposal_id),
        billHash=h(vote.bill.get_tree_hash()),
        yesWeight=vote.yes_weight,
        requiredVotes=vote.required_votes,
        openedAt=vote.opened_at,
        closesAt=(vote.opened_at) + DURATION,
        checkedAt=checked,
        peakHeight=height,
        peakHeader=h(header),
        transactionHeight=block,
        transactionTimestamp=stamp,
        nativeCost=int(result.cost),
        protocolCommitment=h(op.commitment),
        inputIds=[h(s.coin.name()) for s in op.spends],
        outputIds=[h(t.coin.name()) for t in op.successors],
        newProtocolSignatures=0,
        feeIncluded=False,
    )


async def _recheck(chain, provider, node, clock, start, point):
    require(
        await current_evidence_unchanged(chain, provider=provider), "authority changed"
    )
    require(
        await _point(provider, node, int(clock())) == point, "primary chain changed"
    )
    observer._primary(provider, node)
    require(0 <= int(clock()) - start <= 30, "expired review")


async def _valuation(anchor, provider, clock, *, applying):
    require(
        type(anchor) is GenerationChainAnchor
        and h(anchor.issuance.generation) == p.GENERATION
        and anchor.administrator is not None
        and anchor.administrator.identity_vaults[0].network == "mainnet",
        "pinned Mainnet authority required",
    )
    start = int(clock())
    node = provider.primary
    observer._primary(provider, node)
    await check_primary_network(provider, "mainnet")
    chain = await resolve_generation_chain(anchor, provider=provider)
    point = await _point(provider, node, int(clock()))
    head = observer._snapshot(chain, point[0])
    gov, reg, st = head.governance, head.registry, head.witness.statutes
    require(
        gov.kernel_revision == 4
        and gov.nonce == 1
        and not gov.upgrade_reserved
        and not reg.pending
        and not reg.reopening
        and not reg.pause_mask
        and reg.generation
        == gov.sgt.generation
        == st.generation
        == anchor.issuance.generation
        and not head.witness.collections
        and st.revision == 0
        and h(head.mint.inner().get_tree_hash()) == ir.MINT,
        "first valuation already applied or authority changed",
    )
    mark = CollectionStatute(p.digest(p.COLLECTION), *ir.MARK[1:])
    bill, _, _ = st.record_change("COLLECTION", (), mark)
    require(h(bill.get_tree_hash()) == p.BILL, "valuation commitment changed")
    key = gov.action_key(VALUATION, bill)
    if applying:
        matches = [
            t
            for t in chain.governance.transitions
            if t.action == "FINALIZE"
            and t.before.active
            and t.before.active.proposal_id == VALUATION
        ]
        require(
            len(matches) == 1
            and gov.active is None
            and VALUATION in gov.closed.keys
            and key in gov.approved.keys,
            "valuation lacks a closed, unused approval",
        )
        vote = matches[0].before.active
    else:
        vote = gov.active
    _vote(vote, bill, VALUATION)
    require(
        vote.opened_at == ir.CLOSE - DURATION
        and vote.voting_closes_at == ir.CLOSE
        and vote.snapshot.eligible == 30000
        and vote.required_votes == 15000
        and vote.required_votes <= vote.yes_weight <= vote.snapshot.eligible,
        "unexpected clock or quorum",
    )
    require(point[3] >= ir.CLOSE, "transaction block precedes closing time")
    if applying:
        require(int(clock()) < mark.valid_until, "expired valuation")
        history = chain.economic_components[st.component_id]
        op, after, updated, records = apply_statutes(
            gov,
            chain.governance.verified_tip(reg.governance_id, gov.inner()),
            reg,
            chain.registry.verified_tip(reg.launcher_id, reg.inner()),
            st,
            history.verified_tip(st.launcher_id, st.inner()),
            VALUATION,
            "COLLECTION",
            (),
            mark,
        )
        require(
            h(after.inner().get_tree_hash()) == ir.GOV
            and h(updated.inner().get_tree_hash()) == ir.STATUTES
            and key not in after.approved.keys
            and tuple(records) == (mark,),
            "unexpected valuation successor",
        )
    else:
        op = _finish(chain, vote, point[3])
    doc = _document(
        op, vote, point, start, "APPLY_VALUATION" if applying else "FINISH_VALUATION"
    )
    await _recheck(chain, provider, node, clock, start, point)
    require(
        not applying or int(clock()) < mark.valid_until,
        "valuation expired during verification",
    )
    return doc


async def finish_valuation(*, anchor, provider, clock=time.time) -> dict:
    async with asyncio.timeout(30):
        return await _valuation(anchor, provider, clock, applying=False)


async def apply_valuation(*, anchor, provider, clock=time.time) -> dict:
    async with asyncio.timeout(30):
        return await _valuation(anchor, provider, clock, applying=True)
