"""Authenticated, read-only status for the desk's one pinned collection valuation."""
import asyncio
import sqlite3
import time
from typing import Annotated

from chia_rs.sized_bytes import bytes32
from fastapi import APIRouter, Depends, HTTPException, Path, Request, Response
from solslot_puzzles.generation_governance import MINIMUM_SPONSORSHIP
from solslot_puzzles.generation_registry import PauseScope

from .admin_auth import AdminClaims, require_admin_jwt
from .config import Settings, get_settings
from .generation_chain_evidence import public_bill, resolve_generation_chain
from .generation_consents import (
    ConsentRequest, ReviewedInputChanged, consent_inputs_unchanged, h, reviewed_statutes_bill,
)

router = APIRouter(prefix='/admin/generation/consents', tags=['mainnet-valuation'])


def opening_state(chain, review, now):
    """Follow only the selected proposal; completed actions may have consumed their approval."""
    governance = chain.governance.state
    proposal_id = bytes32.from_hexstr(review['proposalId'])
    active = governance.active
    final = None
    if proposal_id in governance.closed.keys:
        final = next((step for step in chain.governance.transitions
                      if step.action == 'FINALIZE' and step.before.active and
                      step.before.active.proposal_id == proposal_id), None)
        if final is None:
            raise ValueError('Closed valuation lacks its confirmed finalization')
        active = final.before.active
    if active is None or active.proposal_id != proposal_id:
        return ('OTHER_VOTE_ACTIVE' if active else None), {}

    if (public_bill(active.bill) != review['proposal'] or active.voting_seconds != review['votingSeconds']
            or active.snapshot.eligible != review['eligibleSupply']
            or active.required_votes != review['requiredVotes']):
        raise ValueError('Confirmed proposal differs from its saved review')

    facts = {
        'openedAt': active.opened_at or None,
        'votingClosesAt': active.voting_closes_at if active.opened_at else None,
        'yesWeight': active.yes_weight, 'requiredVotes': active.required_votes,
        'eligibleSupply': active.snapshot.eligible, 'votingSeconds': active.voting_seconds,
    }
    if final:
        facts['approved'] = final.after.action_key(active.proposal_id, active.bill) in final.after.approved.keys
        return 'CLOSED', facts
    if not active.opened_at:
        return 'CONFIRMING_OPENING', facts
    return ('AWAITING_FINALIZATION' if now >= active.voting_closes_at else 'VOTING'), facts


async def sponsor_status(store, identity, body, document, chain, provider, clock, approval, now):
    if approval['stage'] == 'EXPIRED':
        return 'APPROVAL_EXPIRED', None, approval, now
    if approval['stage'] == 'AWAITING_APPROVALS':
        return 'AWAITING_APPROVALS', None, approval, now
    if approval['stage'] != 'READY' or {r['slot'] for r in approval['signatures']} != {0, body.coadministrator_slot}:
        raise ValueError('Missing required approvals')
    tree, _ = chain.holdings.state
    if chain.registry.state.pause_mask & PauseScope.NEW_PROPOSALS or tree.root.eligible < MINIMUM_SPONSORSHIP:
        return 'OPENING_BLOCKED', None, approval, now
    try:
        await consent_inputs_unchanged(document, provider)
    except ReviewedInputChanged:
        return 'INPUTS_CHANGED', None, approval, now

    # Recheck the signing window after the node round trips.
    now = int(clock())
    approval = store.status(identity, now)
    if approval['stage'] != 'READY':
        return 'APPROVAL_EXPIRED', None, approval, now
    inputs = {name: h(getattr(chain, name).current.coin.name()) for name in ('registry', 'governance', 'holdings')}
    if any(value != getattr(body.expected_inputs, name) for name, value in inputs.items()):
        return 'INPUTS_CHANGED', None, approval, now
    governance = chain.governance.state
    duration = governance.proposal_duration(body.voting_seconds)
    review = document['review']
    if type(duration) is not int or duration <= 0 or duration != review['votingSeconds']:
        raise ValueError('Reviewed voting duration changed')
    from . import committee_agenda as agenda
    if agenda.requested(body):
        bill = agenda.checked_opening(body, chain, review, now)
    elif now + duration >= body.statutes.replacement().valid_until:
        return 'OPENING_BLOCKED', None, approval, now
    else:
        bill = reviewed_statutes_bill(body, chain, now=now)
    proposal = governance.proposal_id(bill, tree, voting_seconds=duration)
    if public_bill(bill) != review['proposal'] or h(proposal) != review['proposalId']:
        raise ValueError('Reviewed bill or opening snapshot changed')
    # Selecting and authorizing eligible coins still belongs to their individual holders.
    handoff = {
        'kind': 'OPEN_PROPOSAL', 'generationId': body.generation_id, 'proposalId': review['proposalId'],
        'consentPackageId': identity, 'expectedInputs': {**inputs, 'components': {}},
        'minimumEligibleSgt': MINIMUM_SPONSORSHIP, 'feeCapMojos': str(body.fee_cap_mojos),
    }
    return 'READY_FOR_SPONSOR', handoff, approval, now


async def valuation_opening_status(store, identity, body, document, anchor, provider, *, clock=time.time):
    chain = await resolve_generation_chain(anchor, provider=provider)
    return await observed_valuation_status(store, identity, body, document, chain, provider, clock=clock)


async def observed_valuation_status(store, identity, body, document, chain, provider, *, clock=time.time):
    if chain.network != 'mainnet' or h(chain.governance.state.sgt.generation) != body.generation_id:
        raise ValueError('Reviewed generation differs from confirmed governance')
    review = document['review']
    now = int(clock())
    approval = store.status(identity, now)
    stage, facts = opening_state(chain, review, now)
    handoff = None
    if stage is None:
        stage, handoff, approval, now = await sponsor_status(
            store, identity, body, document, chain, provider, clock, approval, now)
    return {
        'network': 'mainnet', 'generationId': body.generation_id, 'packageId': identity,
        'requestDigest': body.digest, 'proposalId': review['proposalId'], 'checkedAt': now,
        'approvalStage': approval['stage'], 'stage': stage, 'openedAt': None, 'votingClosesAt': None,
        'yesWeight': None, 'requiredVotes': None, 'eligibleSupply': None, 'approved': None,
        'votingSeconds': review['votingSeconds'], 'sponsorHandoff': handoff, **facts,
    }


def pinned_publication(state, identity, settings, claims):
    disabled = HTTPException(403, detail={'code': 'VALUATION_REVIEW_NOT_ENABLED'})
    if (settings.network != 'mainnet' or not settings.mainnet_confirmed_admin_only
            or not settings.generation_valuation_request_digest or claims.generation_id != settings.deployment_generation_id):
        raise disabled
    store = getattr(state, 'generation_consents', None)
    index = getattr(state, 'generation_index', None)
    provider = getattr(state, 'coinset', None)
    if store is None or index is None or provider is None:
        raise ValueError('Missing confirmed valuation services')
    if store.network != 'mainnet' or store.generation_id != settings.deployment_generation_id:
        raise ValueError('Invalid storage binding')
    document = store.document(identity)
    body = ConsentRequest.model_validate(document['request'])
    from . import committee_agenda as agenda
    if (body.digest != settings.generation_valuation_request_digest or body.generation_id != store.generation_id
            or body.kind != 'PUBLICATION_APPROVAL' or not
            ((body.proposal_kind == 'STATUTES' and body.statutes and body.statutes.record_kind == 'COLLECTION')
             or agenda.selected(body, document['review']))
            or document['review']['requestDigest'] != body.digest or document['review']['network'] != 'mainnet'):
        raise disabled
    return store, index.anchor, provider, document, body


@router.get('/{identity}/opening-status')
async def opening_status(request: Request, response: Response, identity: Annotated[str, Path(pattern=r'^0x[0-9a-f]{64}$')],
                         settings: Annotated[Settings, Depends(get_settings)], claims: Annotated[AdminClaims, Depends(require_admin_jwt)]):
    response.headers['Cache-Control'] = 'private, no-store'
    try:
        store, anchor, provider, document, body = pinned_publication(request.app.state, identity, settings, claims)
        if claims.authority_slot not in (0, body.coadministrator_slot):
            raise HTTPException(403, detail={'code': 'VALUATION_REVIEW_NOT_ENABLED'})
        async with asyncio.timeout(65):
            return await valuation_opening_status(store, identity, body, document, anchor, provider)
    except (OSError, ValueError, KeyError, RuntimeError, sqlite3.Error) as exc:
        raise HTTPException(503, detail={'code': 'VALUATION_OPENING_EVIDENCE_UNAVAILABLE'},
                            headers={'Cache-Control': 'private, no-store'}) from exc
