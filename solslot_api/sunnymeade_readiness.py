"""Owner and designated coadministrator read model. No transaction routes."""

import asyncio
import time
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from solslot_puzzles.generation_mint import GenerationMint
from solslot_puzzles.generation_statutes import RECORDS, GenerationStatutes, keyed_root

from .admin_auth import AdminClaims, require_admin_jwt
from .config import Settings, get_settings
from .generation_chain_evidence import (
    current_evidence_unchanged,
    public_bill,
    resolve_generation_chain,
)
from .native_admin_identity import check_primary_network
from .sunnymeade_issuance import mint_observer as observer
from .sunnymeade_issuance import mint_preflight as p
from .sunnymeade_issuance.issuer_review import CLOSE, MARK
from .sunnymeade_issuance.route_reviews import CARDS, verify

REQUEST = "0xfa6cd499bcd10c0de6f2de5f4cfbc5fd64eff06372b97bac2fb6120c8bc7915e"
router = APIRouter(prefix="/admin/generation/sunnymeade")
HEADERS = {"Cache-Control": "private, no-store", "Vary": "Authorization"}


def snapshot(chain, now):
    gov, registry = chain.governance.state, chain.registry.state
    p.require(
        chain.network == "mainnet"
        and gov.kernel_revision == 4
        and p.h(gov.sgt.generation) == p.GENERATION
        and registry.generation == gov.sgt.generation
        and gov.proposal_duration() == 259200,
        "authority changed",
    )

    def component(kind):
        (history,) = (
            v for v in chain.economic_components.values() if type(v.state) is kind
        )
        p.require(
            history.state.generation == registry.generation
            and history.state.component() in registry.components,
            "component mismatch",
        )
        return history

    history = component(GenerationStatutes)
    mint = component(GenerationMint)
    state = history.state
    records = {k: () for k in RECORDS}
    applied = False
    for t in history.transitions:
        kind = t.statute_kind
        if kind:
            records[kind] = t.statute_records
            if (
                kind == "COLLECTION"
                and t.before.revision == 0
                and len(t.statute_records) == 1
            ):
                bill, _, _ = t.before.record_change(kind, (), t.statute_records[0])
                applied = p.h(bill.get_tree_hash()) == p.BILL
    for kind, (field, _) in RECORDS.items():
        p.require(
            keyed_root(records[kind]) == getattr(state, field),
            "incomplete statutes history",
        )
    applied = bool(
        applied
        and any(
            p.h(record.collection_id) == p.COLLECTION
            and list(record.as_program_value())[1:] == list(MARK[1:])
            for record in records["COLLECTION"]
        )
    )
    editions = [t.edition for t in mint.transitions if t.edition is not None]
    counts = {e.collection: len(e.rows) for e in editions}
    p.require(
        len(counts) == len(editions)
        and set(counts) == set(mint.state.issued.keys)
        and sum(counts.values()) == mint.state.issued_count,
        "incomplete mint history",
    )
    count = counts.get(p.digest(p.COLLECTION), 0)
    p.require(0 <= count <= 100, "unexpected edition size")
    routes = []
    proposals = set()
    for card in CARDS:
        intent = verify(card)
        p.require(
            intent.component_id == p.h(state.component_id)
            and intent.launcher_id == p.h(state.launcher_id)
            and card["generation"] == p.GENERATION
            and card["requiredInitialBill"] == p.BILL
            and card["anchorHash"] == "0x" + p.PINS["anchor.json"],
            "changed route authority",
        )
        target = intent.replacement()
        peers = [
            r
            for r in records["ROUTE"]
            if r.route_id == target.route_id or r.asset_id == target.asset_id
        ]
        active = (
            applied
            and peers == [target]
            and not (registry.pause_mask or registry.pending or registry.reopening)
        )
        routes.append(dict(assetId=card["binding"]["chiaAssetId"], active=bool(active)))
        if (
            applied
            and not peers
            and all(r in records["ROUTE"] for r in intent.entries())
        ):
            bill, _, _ = state.record_change("ROUTE", records["ROUTE"], target)
            proposals.add(p.h(bill.get_tree_hash()))
    vote = None
    if (a := gov.active) is not None:
        b = public_bill(a.bill)
        kind = "OTHER"
        if b["billHash"] == p.BILL:
            kind = "VALUATION"
        elif b["billHash"] in proposals:
            kind = "ROUTE"
        elif (
            b["kind"] == "MINT_MAINNET_EDITION"
            and b["mainnetMint"]["collectionId"] == p.COLLECTION
        ):
            kind = "ISSUANCE"
        vote = dict(
            kind=kind,
            proposalId=p.h(a.proposal_id),
            closesAt=a.voting_closes_at or None,
            yesWeight=a.yes_weight,
            requiredVotes=a.required_votes,
            eligibleSupply=a.snapshot.eligible,
        )
    return dict(
        schema=1,
        network="mainnet",
        generationId=p.GENERATION,
        collectionId=p.COLLECTION,
        checkedAt=now,
        readOnly=True,
        valuationApplied=applied,
        statutesRevision=state.revision,
        issuedCount=count,
        vote=vote,
        routes=routes,
    )


def next_stage(doc, chain, now):
    """A prior proposal can close even if no issuance dossier has been supplied."""
    from .sunnymeade_issuance import finalize

    vote = doc["vote"]
    if doc["issuedCount"]:
        return None
    if vote:
        closes = vote["closesAt"]
        if (
            vote["kind"] == "VALUATION"
            and vote["proposalId"] == p.h(finalize.VALUATION)
            and not doc["valuationApplied"]
            and closes == CLOSE
            and now >= closes
            and vote["yesWeight"] >= vote["requiredVotes"]
        ):
            return "FINISH_VALUATION"
        return None
    gov = chain.governance.state
    if (
        not doc["valuationApplied"]
        and CLOSE <= now < MARK[5]
        and not doc["statutesRevision"]
        and finalize.VALUATION in gov.closed.keys
    ):
        for t in chain.governance.transitions:
            if (
                t.action == "FINALIZE"
                and t.before.active
                and t.before.active.proposal_id == finalize.VALUATION
                and gov.action_key(finalize.VALUATION, t.before.active.bill)
                in gov.approved.keys
            ):
                return "APPLY_VALUATION"
    return None


async def _next(stage, anchor, provider):
    from .sunnymeade_issuance import finalize

    if stage == "FINISH_VALUATION":
        return await finalize.finish_valuation(anchor=anchor, provider=provider)
    if stage == "APPLY_VALUATION":
        return await finalize.apply_valuation(anchor=anchor, provider=provider)
    raise ValueError("Unknown stage")


async def observe(anchor, provider):
    node = provider.primary
    observer._primary(provider, node)
    p.require(p.h(anchor.issuance.generation) == p.GENERATION, "wrong anchor")
    async with asyncio.timeout(55):
        await check_primary_network(provider, "mainnet")
        chain = await resolve_generation_chain(anchor, provider=provider)
        peak = await observer._peak(provider)
        checked = int(time.time())
        observer._snapshot(chain, peak[0])
        doc = snapshot(chain, checked)
        stage = next_stage(doc, chain, checked)
        if stage:
            review = await _next(stage, anchor, provider)
            p.require(
                review["readOnly"] is True
                and review["stage"] == stage
                and (
                    not doc["vote"] or review["proposalId"] == doc["vote"]["proposalId"]
                )
                and review["generationId"] == p.GENERATION
                and review["collectionId"] == p.COLLECTION
                and 0 <= int(time.time()) - review["checkedAt"] <= 30,
                "changed next action",
            )
            doc["nextReview"] = review
        p.require(
            await current_evidence_unchanged(chain, provider=provider),
            "authority moved",
        )
        end = await observer._peak(provider)
        observer._primary(provider, node)
        p.require(end[0] > peak[0] or end == peak, "unstable peak")
        p.require(0 <= int(time.time()) - checked <= 30, "stale review")
        return doc


@router.get("/readiness")
async def readiness(
    request: Request,
    response: Response,
    settings: Annotated[Settings, Depends(get_settings)],
    claims: Annotated[AdminClaims, Depends(require_admin_jwt)],
):
    response.headers.update(HEADERS)
    if (
        request.scope["query_string"]
        or await request.body()
        or settings.network != "mainnet"
        or not settings.mainnet_confirmed_admin_only
        or settings.deployment_generation_id != p.GENERATION
        or settings.generation_chain_anchor_hash != "0x" + p.PINS["anchor.json"]
        or settings.generation_valuation_request_digest != REQUEST
        or claims.generation_id != p.GENERATION
        or type(claims.authority_slot) is not int
        or claims.authority_slot not in (0, 1)
    ):
        raise HTTPException(
            403, "Use the current Sunnymeade administrator session.", headers=HEADERS
        )
    try:
        state = request.app.state
        store = state.generation_consents
        p.require(
            store.network == "mainnet" and store.generation_id == p.GENERATION,
            "wrong journal",
        )
        return await observe(state.generation_index.anchor, state.coinset)
    except Exception:
        raise HTTPException(
            503, "A fresh verified Sunnymeade review is unavailable.", headers=HEADERS
        ) from None
