"""Mainnet customer voting. No administrative roster, publication or payment capability."""
import asyncio
import json
import logging
import sqlite3
from dataclasses import dataclass, field
from hashlib import sha256
from typing import Literal

from chia.types.blockchain_format.program import Program
from chia_rs import SpendBundle
from chia_rs.sized_bytes import bytes32
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
import httpx
from pydantic import BaseModel, ConfigDict, Field
from solslot_puzzles.generation_vault import vault_inner
from solslot_puzzles.holdings import HoldingKind

from . import committee_agenda as agenda
from . import holder_fee
from .mainnet_valuation_export import QuoteAdvanced, QuoteInputUnavailable, QuoteOverCap
from .config import get_settings
from .credential_auth import VAULT_SESSION_COOKIE, verify_vault_session
from .generation_chain_evidence import current_evidence_unchanged, public_bill, resolve_generation_chain
from .generation_customer_routes import Hash, Identity, _runtime
from .generation_holder_ballots import (GenerationBallotStore, HolderBallotRequest, ballot_inputs_unchanged,
    build_holder_operation, h, prepare_holder_ballot, sign_holder_ballot)
from .generation_holder_evidence import HolderCustodyAnchor, preparation_custody_anchors
from .generation_storage import admit_retained_bytes
from .mainnet_registration_csrf import MainnetRegistrationCsrf
from .committee_admission import check_zero_fee
from .chia_provider import ChiaProviderError
from .protocol_submission import ProtocolSubmissionError

router = APIRouter(prefix='/customer/vaults/{launcher}/committee')


class Selection(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    proposalId: Hash
    coinId: Hash
    requestId: str = Field(pattern=r'^[a-zA-Z0-9-]{16,64}$')


class Support(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    packageId: Hash
    signature: str = Field(pattern=r'^0x(?:[a-fA-F0-9]{128}|[a-fA-F0-9]{130}|[a-fA-F0-9]{192})$')


class QueueVote(Support):
    """Holder chooses automatic submission with no debit, including a separately approved sponsor."""
    action: Literal['SUBMIT_WHEN_READY']
    maximumExternalFeeMojos: int = Field(ge=holder_fee.FEE, le=holder_fee.FEE)


class SaveOnly(Support):
    """Authenticate and retain the owner signature. Never submit from this request."""
    action: Literal['SAVE_SIGNED_VOTE']


class Resume(BaseModel):
    """Explicit owner intent. Never mix a saved review with a replacement signature."""
    model_config = ConfigDict(extra='forbid', strict=True)
    packageId: Hash
    action: Literal['RESUME_SIGNED_VOTE']


class SponsoredResume(BaseModel):
    """An explicit submission, tied to the fee displayed with this signed review."""
    model_config = ConfigDict(extra='forbid', strict=True)
    packageId: Hash
    action: Literal['RESUME_SPONSORED_VOTE']
    offerId: Hash
    feeMojos: int = Field(ge=holder_fee.FEE, le=holder_fee.FEE)


class HolderJournal(GenerationBallotStore):
    """Separate from operator ballots. Keep exact signed bytes before attempting delivery."""
    def __init__(self, path, generation):
        super().__init__(path, generation, network='mainnet')
        with self._db(write=True) as db:
            db.execute('''CREATE TABLE IF NOT EXISTS committee_dispatch (
                package TEXT PRIMARY KEY, governance TEXT UNIQUE NOT NULL, bundle BLOB NOT NULL,
                tx TEXT NOT NULL, expires INTEGER NOT NULL, created INTEGER NOT NULL)''')

    def reserve(self, package, governance, bundle, expires, now, *, sponsor=None, original=None, delivery_lease=None):
        raw = bytes(bundle)
        with self._db(write=True) as db:
            if now >= expires or len(raw) > 2_000_000:
                raise ValueError('Invalid delivery window or size')
            if delivery_lease is not None:
                intent = db.execute("""SELECT * FROM committee_delivery WHERE package=? AND governance=?
                    AND state='waiting' AND lease=? AND deadline=? AND due>?""",
                    (package, governance, delivery_lease, expires, now)).fetchone()
                if not intent or intent['offer'] != (sponsor.identity if sponsor else None):
                    raise ValueError('Delivery lease or sponsor changed')
            retained = db.execute('SELECT coalesce(sum(length(bundle)+1024),0) FROM committee_dispatch').fetchone()[0]
            admit_retained_bytes(db, retained, len(raw)+1024, self.MAX_RETAINED_BYTES)
            if sponsor is not None:
                if sponsor.expires != expires:
                    raise ValueError('Inconsistent expiry')
                holder_fee.reserve(db, package, sponsor, original, bundle)
            # Only one send per shared governance coin, even across worker restarts.
            db.execute('INSERT INTO committee_dispatch VALUES (?,?,?,?,?,?)',
                       (package, governance, raw, h(bundle.name()), expires, now))

    def saved(self, package):
        with self._db() as db:
            row = db.execute('SELECT * FROM committee_dispatch WHERE package=?', (package,)).fetchone()
        if not row:
            return None
        bundle = SpendBundle.from_bytes(row['bundle'])
        if h(bundle.name()) != row['tx']:
            raise ValueError('Saved transaction changed')
        return bundle

    def pending_for(self, governance):
        with self._db() as db:
            return db.execute('SELECT package,expires FROM committee_dispatch WHERE governance=?',
                              (governance,)).fetchone()

    def signed_for(self, coin, now):
        # Only request IDs for this opening holding. No key, signature or document in the response.
        with self._db() as db:
            return [r[0] for r in db.execute("""
                SELECT s.package_id FROM generation_ballot_signatures s
                JOIN generation_ballot_reviews r ON r.package_id=s.package_id
                LEFT JOIN committee_dispatch d ON d.package=s.package_id
                WHERE s.coin_id=? AND r.created_at>? AND r.created_at<=? AND d.package IS NULL
                ORDER BY s.signed_at DESC,s.package_id LIMIT 8""", (coin, now-86400, now))]

    def release_expired(self, governance, package, now):
        # Retain the original entry and its bytes after positive proof of expiry.
        with self._db(write=True) as db:
            db.execute("UPDATE committee_dispatch SET governance='expired-'||package "
                       "WHERE package=? AND governance=? AND expires<=?", (package, governance, now))


@dataclass
class Committee:
    preparation: object
    journal: HolderJournal
    accepting: bool = False
    delivery: object | None = None
    # Coalesce live requests. The durable uniqueness constraints remain authoritative.
    preparing: set[str] = field(default_factory=set, init=False, repr=False)


def custody_for(snapshot, anchor, preparation):
    launcher = bytes32.from_hexstr(snapshot['vault']['vaultLauncherId'])
    generation = anchor.issuance.generation
    if (snapshot['network'] != 'mainnet' or anchor.network != 'mainnet' or preparation.network != 'mainnet'
            or snapshot['generationId'] != h(generation) or preparation.generation_id != h(generation)
            or h(anchor.issuance.preparation_manifest_hash) != preparation.manifest_hash):
        raise ValueError('Generation changed')
    for frozen in preparation_custody_anchors(preparation):
        if frozen.launcher_id == launcher:
            return frozen
    # A registered customer's launch is reconstructed from authenticated registration evidence.
    # prepare_holder_ballot independently checks launcher, lineage, tip and current owner on-chain.
    pub = bytes.fromhex(snapshot['ownerPublicKey'][2:])
    pool = bytes32.from_hexstr(preparation.coordinates['pool'].launcher_id)
    bridge = bytes32.from_hexstr(preparation.bridge_policy_hash)
    inner = vault_inner(network='mainnet', vault_launcher_id=launcher, owner_pubkey=pub,
        auth_type={'chia_bls': 1, 'evm': 3}[snapshot['authType']], members_merkle_root=Program.to(pub).get_tree_hash(),
        pool_launcher_id=pool, zkpassport_bridge_policy_hash=bridge)
    return HolderCustodyAnchor(generation, launcher, inner, pool, bridge, 'mainnet')


def view(chain, owner, now):
    gov = chain.governance.state
    current = chain.holdings.state[0].holdings
    active = gov.active
    vote = None
    if active:
        tree, seq = chain.snapshots[active.proposal_id]
        if tree.root != active.snapshot or seq != active.ledger_sequence:
            raise ValueError('Opening changed')
        choices = []
        for coin, value in sorted(current.items()):
            if (value.owner_hash == owner and value.kind in (HoldingKind.HOLDER, HoldingKind.LOCKED_HOLDER)
                    and tree.holdings.get(coin) == value and (not value.lock_id or value.lock_id in gov.closed.keys)):
                choices.append({'coinId': h(coin), 'amount': value.amount,
                                'priorLock': h(value.lock_id) if value.lock_id else None})
        vote = dict(proposalId=h(active.proposal_id), proposal=public_bill(active.bill), proposalNonce=gov.nonce-1,
            votingSeconds=active.voting_seconds, snapshotRoot=h(active.snapshot.hash),
            openedAt=active.opened_at or None, votingClosesAt=active.voting_closes_at,
            eligibleSupply=active.snapshot.eligible, requiredVotes=active.required_votes, yesWeight=active.yes_weight,
            stage='OPENING' if not active.opened_at else 'ENDED' if now >= active.voting_closes_at else 'OPEN',
            holdings=choices, counted=sum(v.amount for v in current.values()
                if v.owner_hash == owner and v.lock_id == active.proposal_id))
    receipts = []
    for i, transition in enumerate(chain.holdings.transitions):
        for coin in transition.created:
            value = transition.tree.holdings.get(coin)
            if value and value.owner_hash == owner and value.kind == HoldingKind.LOCKED_HOLDER:
                receipts.append(dict(proposalId=h(value.lock_id), amount=value.amount, lockCoinId=h(coin),
                    confirmedHeight=chain.holdings.records[i+2].confirmed_height, stillLocked=coin in current))
    history = []
    for transition in reversed(chain.governance.transitions):
        if transition.action == 'FINALIZE':
            p = transition.before.active
            passed = p.yes_weight >= p.required_votes
            pending = gov.action_key(p.proposal_id, p.bill) in gov.approved.keys
            history.append(dict(proposalId=h(p.proposal_id), proposal=public_bill(p.bill),
                votingClosesAt=p.voting_closes_at, yesWeight=p.yes_weight, requiredVotes=p.required_votes,
                stage='FAILED' if not passed else 'APPROVED' if pending else 'APPLIED'))
    return dict(active=vote, history=history, receipts=receipts[::-1], checkedAt=now)


def inputs(chain):
    return {k: h(getattr(chain, k).current.coin.name()) for k in ('governance', 'registry', 'holdings')}


async def authenticated(launcher: Identity, request: Request, settings=Depends(get_settings)):
    if settings.network != 'mainnet' or not request.cookies.get(VAULT_SESSION_COOKIE):
        raise HTTPException(401)
    owner = verify_vault_session(settings, request, launcher)
    runtime = _runtime(request, settings)
    board = request.app.state.committee
    if not board or board.journal.generation_id != settings.deployment_generation_id:
        raise HTTPException(503)
    snap = await fresh_snapshot(runtime, launcher)
    if (snap['owner'].lower() != owner.owner_key.lower() or snap['authType'] != owner.auth_type
            or snap['vault']['vaultLauncherId'] != launcher):
        raise HTTPException(403)
    custody = custody_for(snap, runtime.index.anchor, board.preparation)
    return board, runtime, snap, custody


async def fresh_snapshot(runtime, launcher):
    if (founder := runtime.genesis_launcher(launcher)):
        await runtime.genesis_vaults.observe(runtime, founder)
    else:
        try:
            runtime.current_vault_snapshot(launcher)
        except ValueError as exc:
            if str(exc) != 'CURRENT_CUSTOMER_CUSTODY_OBSERVATION_UNAVAILABLE':
                raise
            # Only refresh this session's confirmed custody. No purchase or ID requirement.
            identity, _ = runtime.store.registered_vault(launcher)
            await runtime.observe_current_vault(identity)
    return runtime.current_vault_snapshot(launcher)


def unchanged(runtime, snap):
    current = runtime.current_vault_snapshot(snap['vault']['vaultLauncherId'])
    if any(current[k] != snap[k] for k in ('owner', 'authType', 'ownerPublicKey', 'vault', 'generationId')):
        raise HTTPException(409)


def personal(document, snap, require_tip=True):
    # The review response is flat. A retained journal document wraps the same review.
    review = document.get('review', document)
    row, = document['holders']
    context, wallet = row['context'], row['request']
    selected, = document['request']['selected']
    if (document['request']['kind'] != 'CAST_VOTE' or document['request']['feeCapMojos'] != 0
            or (require_tip and not _permitted_review(review, snap, document['request']))
            or context['network'] != 'mainnet' or context['generationId'] != snap['generationId']
            or selected['vaultLauncherId'] != snap['vault']['vaultLauncherId']
            or context['vault']['launcherId'] != selected['vaultLauncherId']
            or context['owner']['publicKey'] != snap['ownerPublicKey']
            or context['owner']['address'].lower() != snap['owner'].lower()
            or context['owner']['authType'] != {'chia_bls': 1, 'evm': 3}[snap['authType']]
            or wallet['sgtCoinId'] != selected['coinId'] or wallet['action'] != 'LOCK'):
        raise HTTPException(404)
    if require_tip and wallet['vaultCoinId'] != snap['vault']['currentCoinId']:
        raise HTTPException(409)
    return wallet['sgtCoinId']


async def read_chain(runtime):
    evidence = getattr(runtime.index, 'evidence', None)
    if evidence and await current_evidence_unchanged(evidence, provider=runtime.provider):
        return evidence
    return await resolve_generation_chain(runtime.index.anchor, provider=runtime.provider)


# Independently checked public hash, revision, previous values and snapshot.
# This change affects the valuation lifetime for the entire generation. Any
# new snapshot, different duration or other change needs a fresh review.
_NAV_BILL = '{"billHash":"0x2d930f903e3a2eb9df7d7f17f523651a8835f39a2afda656f815565fa98c0f44","kind":"PARAMETERS","parameters":{"componentId":"0xd4edf59c9e1f845753e9212a54e7d2e0c27c820b0f91ba611bc4ebdc4e38286c","launcherId":"0x8fd1818da983137bc71116494819983287f336d1e3b8f5f3a706a23d9da9e159","previousValuesHash":"0x461aa5555f89d92dec2f2933e235025e8d8d556b43dada8f5548751942c25665","revision":1,"values":[2592000,600,100,70,30,86400]}}'
_NAV_PROPOSAL = '0x10ebf6c186b563e1bfe546db57bb8068380bd05e6e0be9482902143e5f83f0be'
_NAV_GENERATION = '0x98b865c8e1a28b7f1fa1225826c3efb9e62a33b2282a7998b77eea2ded757b63'
_NAV_ROOT = '0xdaff1ea30bda611c140002202733c760864d38851e66b16bba845d7c941afb0d'


def _valuation_limit(bill, proposal_id):
    if proposal_id != _NAV_PROPOSAL:
        return False
    try:
        return json.dumps(bill, sort_keys=True, separators=(',', ':'), allow_nan=False) == _NAV_BILL
    except (ValueError, TypeError):
        return False


def _permitted_proposal(row, generation):
    bill = row['proposal']
    if not allowed(bill, row.get('proposalId')):
        return False
    if agenda.targeted(bill):
        return agenda.scoped(row, generation)
    if bill['kind'] != 'PARAMETERS':
        return True
    return (generation == _NAV_GENERATION
            and all(type(row.get(k)) is int for k in ('votingSeconds', 'eligibleSupply', 'requiredVotes'))
            and row.get('proposalNonce') == 1 and type(row['proposalNonce']) is int
            and row.get('snapshotRoot') == _NAV_ROOT and row.get('votingSeconds') == 259200
            and row.get('eligibleSupply') == 30000 and row.get('requiredVotes') == 15000)


def _permitted_review(row, snap, request):
    if not _permitted_proposal(row, snap['generationId']):
        return False
    if agenda.targeted(row['proposal']):
        return (row.get('network') == 'mainnet' and row.get('generationId') == snap['generationId']
                and request == row.get('request') and request.get('proposalId') == row['proposalId']
                and request.get('generationId') == snap['generationId'] and type(request.get('feeCapMojos')) is int)
    if row['proposal']['kind'] != 'PARAMETERS':
        return True
    return (row.get('network') == 'mainnet' and row.get('generationId') == _NAV_GENERATION
            and request == row.get('request') and request.get('proposalId') == _NAV_PROPOSAL
            and request.get('generationId') == _NAV_GENERATION and type(request.get('feeCapMojos')) is int)


def allowed(bill, proposal_id=None):
    if bill['kind'] == 'PARAMETERS':
        return _valuation_limit(bill, proposal_id)
    if bill['kind'] == 'GRANT':
        return agenda.reviewed(bill)
    if bill['kind'] == 'MINT_MAINNET_EDITION':
        return True
    if bill['kind'] != 'STATUTES':
        return False
    s = bill['statutes']
    if s['recordKind'] == 'COLLECTION':
        return True
    return agenda.reviewed(bill)


def compatible(doc, active, current, snap, holding, now):
    req, review = doc['request'], doc['review']
    if (req['proposalId'] != active['proposalId'] or review['proposalId'] != active['proposalId']
            or review['proposal'] != active['proposal'] or req != review['request']
            or review['selectedWeight'] != holding['amount']
            or any(review[k] != active[k] for k in ('snapshotRoot', 'votingSeconds', 'votingClosesAt',
                                                    'eligibleSupply', 'requiredVotes', 'proposalNonce'))
            or not doc['createdAt'] <= now < doc['expiresAt'] <= active['votingClosesAt']
            or any(req['expectedInputs'][k] != v for k, v in current.items())):
        return False
    try:
        return personal(doc, snap) == holding['coinId']
    except HTTPException:
        return False


def recoverable(board, active, current, snap, now):
    """Owner-scoped references only, including reviews saved by the previous site."""
    store = board.journal
    for holding in active['holdings']:
        for key in store.signed_for(holding['coinId'], now):
            doc = store.document(key)
            if not compatible(doc, active, current, snap, holding, now):
                continue
            # Revalidate the original signature with the same verification as a new submission.
            if store.status(key, now)['stage'] == 'READY':
                ref = dict(packageId=key, coinId=holding['coinId'], amount=holding['amount'],
                           proposalId=active['proposalId'], expiresAt=doc['expiresAt'])
                offer = holder_fee.current(key, doc, now)
                if offer is not None:
                    ref['externalFee'] = offer.public()
                yield ref
                break


async def relay_crowded(provider):
    # Match the private relay's headroom rule. Chain state reports cost and transaction
    # count separately. Unknown headroom grants nothing. The exact quote is still mandatory.
    try:
        async with asyncio.timeout(2):
            result = await provider.get_blockchain_state_primary()
        state = result['blockchain_state']
        if not isinstance(state, dict):
            return None
        used, capacity = state.get('mempool_cost'), state.get('mempool_max_total_cost')
        if (type(used) is int and type(capacity) is int and 0 <= used <= capacity
                and capacity >= 11_000_000_000 and state['sync']['synced'] is True
                and state['sync']['sync_mode'] is False):
            return capacity - used < 11_000_000_000
    except (ChiaProviderError, TimeoutError, httpx.HTTPError, OSError, ValueError, TypeError, KeyError):
        pass
    return None


@router.get('')
async def dashboard(context=Depends(authenticated)):
    board, runtime, snap, custody = context
    chain = await read_chain(runtime)
    result = view(chain, custody.owner, int(runtime.clock()))
    active = result['active']
    if active:
        active['supported'] = (_permitted_proposal(active, snap['generationId'])
                               and (not agenda.targeted(active['proposal']) or agenda.current(chain, active['proposal'])))
        pending = board.journal.pending_for(inputs(chain)['governance'])
        current = inputs(chain)
        active['busy'] = (current['governance'] in board.preparing or
                          bool(pending and pending['expires'] > result['checkedAt']))
        active['signedReviews'] = []
        if board.delivery and board.accepting:
            active['automaticDelivery'] = True
            queued = board.delivery.for_owner(active, current, snap, result['checkedAt'])
            if queued:
                active['deliveryPending'] = queued
                active['busy'] = True
        if active['supported'] and active['stage'] == 'OPEN':
            active['signedReviews'] = list(recoverable(board, active, current, snap, result['checkedAt']))
            if board.accepting and active['holdings'] and not active['busy']:
                active['canSaveSignature'] = True
                if await relay_crowded(runtime.provider):
                    active['zeroFeeHold'] = True
    unchanged(runtime, snap)
    return dict(**result, generationId=snap['generationId'], vaultLauncherId=h(custody.launcher_id),
                vaultCoinId=snap['vault']['currentCoinId'], network='mainnet', accepting=board.accepting)


@router.post('/review')
async def review(selection: Selection, context=Depends(authenticated)):
    board, runtime, snap, custody = context
    if not board.accepting:
        raise HTTPException(503)
    chain = await read_chain(runtime)
    active = chain.governance.state.active
    if (not active or not active.opened_at or h(active.proposal_id) != selection.proposalId
            or not _permitted_proposal(dict(proposal=public_bill(active.bill), proposalId=selection.proposalId,
                proposalNonce=chain.governance.state.nonce - 1, snapshotRoot=h(active.snapshot.hash),
                votingSeconds=active.voting_seconds, eligibleSupply=active.snapshot.eligible,
                requiredVotes=active.required_votes), snap['generationId'])):
        raise HTTPException(409)
    candidate = public_bill(active.bill)
    if agenda.targeted(candidate) and not agenda.current(chain, candidate):
        raise HTTPException(409)
    pending = board.journal.pending_for(inputs(chain)['governance'])
    if pending and pending['expires'] > int(runtime.clock()):
        raise HTTPException(409)
    expected = inputs(chain)
    key = sha256((h(custody.launcher_id)+selection.requestId).encode()).hexdigest()
    ballot = HolderBallotRequest.model_validate(dict(generationId=snap['generationId'], requestKey=key,
        kind='CAST_VOTE', proposalId=selection.proposalId, feeCapMojos=0, expectedInputs=expected,
        selected=[dict(coinId=selection.coinId, vaultLauncherId=h(custody.launcher_id))]))
    result = await prepare_holder_ballot(ballot, anchor=runtime.index.anchor, custodies=(custody,),
        provider=runtime.provider, store=board.journal, consents=None, clock=runtime.clock)
    personal(result, snap)
    if result['stage'] != 'AWAITING_HOLDER_SIGNATURES':
        raise HTTPException(409)
    unchanged(runtime, snap)
    return result


async def check_current_review(runtime, doc):
    p = doc['review']['proposal']
    if agenda.targeted(p):
        chain = await read_chain(runtime)
        active = chain.governance.state.active
        if (not active or h(active.proposal_id) != doc['review']['proposalId']
                or public_bill(active.bill) != p or not agenda.current(chain, p)):
            raise HTTPException(409)


@router.get('/reviews/{package}')
async def recheck(package: Identity, context=Depends(authenticated)):
    board, runtime, snap, _ = context
    doc = board.journal.document(package)
    personal(doc, snap)
    if not board.accepting or board.journal.saved(package):
        raise HTTPException(409)
    await check_current_review(runtime, doc)
    await ballot_inputs_unchanged(doc, runtime.provider)
    result = board.journal.status(package, int(runtime.clock()))
    if result['stage'] == 'READY':
        result = dict(result, stage='SIGNED')
    elif result['stage'] != 'AWAITING_HOLDER_SIGNATURES':
        raise HTTPException(409)
    unchanged(runtime, snap)
    return result


async def observe(board, runtime, snap, package):
    store = board.journal
    doc = store.document(package)
    original = personal(doc, snap, require_tip=False)
    bundle = store.saved(package)
    response = dict(packageId=package, proposalId=doc['request']['proposalId'], coinId=original,
                    amount=doc['review']['selectedWeight'], expiresAt=doc['expiresAt'])
    if not bundle:
        if board.delivery and (job := board.delivery.get(package)):
            if int(runtime.clock()) >= job['deadline']:
                return dict(**response, stage='EXPIRED')
            if job['state'] == 'waiting':
                return dict(**response, stage='UNCERTAIN', delivery='QUEUED')
        stage = store.status(package, int(runtime.clock()))['stage']
        return dict(**response, stage='SIGNED' if stage == 'READY' else stage)
    observed = await runtime.provider.observe_exact_protocol_bundle(bundle.to_json_dict())
    response.update(tx=h(bundle.name()), stage='UNCERTAIN')
    if not observed and int(runtime.clock()) >= doc['expiresAt']:
        response['stage'] = 'EXPIRED'
    if observed and observed['status'] == 'MEMPOOL':
        response.update(stage='SUBMITTED')
    if observed and observed['status'] == 'CONFIRMED':
        chain = await read_chain(runtime)
        custody = custody_for(snap, runtime.index.anchor, board.preparation)
        for row in view(chain, custody.owner, int(runtime.clock()))['receipts']:
            if (row['proposalId'] == response['proposalId'] and row['amount'] == response['amount']
                    and row['confirmedHeight'] == observed['confirmed_height']
                    and any(h(c.parent_coin_info) == original and h(c.name()) == row['lockCoinId']
                            for c in bundle.additions())):
                return dict(**response, **{'receipt': row}) | {'stage': 'COUNTED'}
    return response


@router.get('/receipts/{package}')
async def receipt(package: Identity, context=Depends(authenticated)):
    board, runtime, snap, _ = context
    result = await observe(board, runtime, snap, package)
    unchanged(runtime, snap)
    return result


# Record the failure class only. Never log a request, identifier, exception,
# network response, wallet, signature or sponsor document.
_support_log = logging.getLogger(__name__)
_support_reasons = frozenset({
    'VOTE_ASSEMBLY_UNAVAILABLE', 'VOTE_FEE_OFFER_UNAVAILABLE', 'VOTE_ADMISSION_UNAVAILABLE',
    'VOTE_NETWORK_MOVED', 'VOTE_NETWORK_PRICE', 'VOTE_INPUT_UNAVAILABLE',
    'VOTE_FEE_PREFLIGHT_UNAVAILABLE', 'VOTE_IN_PROGRESS', 'VOTE_REVIEW_CHANGED',
    'VOTE_REVIEW_UNAVAILABLE',
})


@router.post('/support')
async def support(body: SaveOnly | QueueVote | Support | Resume | SponsoredResume, context=Depends(authenticated)):
    board, runtime, snap, custody = context
    store, package, provider = board.journal, body.packageId, runtime.provider
    doc = store.document(package)
    coin = personal(doc, snap, require_tip=False)
    if store.saved(package):
        result = await observe(board, runtime, snap, package)
        unchanged(runtime, snap)
        return result
    if not board.accepting:
        raise HTTPException(503)
    personal(doc, snap)
    governance = doc['request']['expectedInputs']['governance']
    if isinstance(body, QueueVote) and not board.delivery:
        raise HTTPException(503)
    if board.delivery and not isinstance(body, SaveOnly):
        return board.delivery.accept(board, runtime, snap, body)
    if board.delivery and board.delivery.get(package):
        raise HTTPException(409, detail='VOTE_IN_PROGRESS')
    if governance in board.preparing:
        raise HTTPException(409, detail='VOTE_IN_PROGRESS')
    board.preparing.add(governance)
    try:
        await check_current_review(runtime, doc)
        sponsor = None
        if isinstance(body, (SaveOnly, Resume, SponsoredResume)):
            now = int(runtime.clock())
            if not isinstance(body, SaveOnly) and store.status(package, now)['stage'] != 'READY':
                raise HTTPException(409, detail='VOTE_REVIEW_UNAVAILABLE')
            chain = await read_chain(runtime)
            active = view(chain, custody.owner, now)['active']
            if (not active or active['stage'] != 'OPEN' or not _permitted_proposal(active, snap['generationId'])
                    or not any(compatible(doc, active, inputs(chain), snap, c, now)
                               for c in active['holdings'] if c['coinId'] == coin)):
                raise HTTPException(409, detail='VOTE_REVIEW_CHANGED')
            if isinstance(body, SaveOnly):
                # Same owner, terms, inputs, window and signature checks as an ordinary vote.
                # No quote, fee, reservation or broadcast. A repeat is an idempotent save.
                pending = store.pending_for(governance)
                if pending and pending['expires'] > now:
                    raise HTTPException(409, detail='VOTE_IN_PROGRESS')
                if any(r['coinId'] == coin and r['packageId'] != package
                       for r in recoverable(board, active, inputs(chain), snap, now)):
                    raise HTTPException(409, detail='VOTE_REVIEW_CHANGED')
                unchanged(runtime, snap)
                if not board.accepting or board.journal is not store or runtime.provider is not provider:
                    raise HTTPException(409, detail='VOTE_REVIEW_CHANGED')
                await sign_holder_ballot(package, coin, bytes.fromhex(body.signature[2:]), provider=provider,
                                         store=store, clock=runtime.clock)
                result = await observe(board, runtime, snap, package)
                unchanged(runtime, snap)
                return result
            if isinstance(body, SponsoredResume):
                sponsor = holder_fee.current(package, doc, now)
                if sponsor is None or sponsor.identity != body.offerId:
                    raise HTTPException(409, detail='VOTE_FEE_OFFER_UNAVAILABLE')
        else:
            # A previously saved signature can only be submitted via explicit resume.
            if store.status(package, int(runtime.clock()))['stage'] != 'AWAITING_HOLDER_SIGNATURES':
                raise HTTPException(409, detail='VOTE_REVIEW_UNAVAILABLE')
            await sign_holder_ballot(package, coin, bytes.fromhex(body.signature[2:]), provider=provider,
                                     store=store, clock=runtime.clock)
        return await _deliver(board, runtime, snap, doc, package, governance, coin, sponsor=sponsor)
    except HTTPException as exc:
        if isinstance(body, SponsoredResume):
            reason = exc.detail if type(exc.detail) is str and exc.detail in _support_reasons else 'VOTE_RECHECK'
            _support_log.warning('Sponsor review held %s', reason)
        raise
    finally:
        board.preparing.discard(governance)


async def _deliver(board, runtime, snap, doc, package, governance, coin, *, sponsor=None, delivery_lease=None):
    store, provider = board.journal, runtime.provider
    primary = provider.primary if sponsor is not None else None
    # Only transient reads can repeat. No retry around reservation or push.
    for attempt in range(2):
        try:
            op = await build_holder_operation(package, anchor=runtime.index.anchor, provider=provider,
                                              store=store, consents=None, index=runtime.index, clock=runtime.clock)
            break
        except (TimeoutError, httpx.TransportError, ConnectionError) as exc:
            if attempt or int(runtime.clock()) + 40 >= doc['expiresAt']:
                raise HTTPException(503, detail='VOTE_ASSEMBLY_UNAVAILABLE') from exc
            await asyncio.sleep(0.25)
            unchanged(runtime, snap)
            if not board.accepting or store.saved(package):
                raise HTTPException(409)
        except ChiaProviderError:
            raise HTTPException(503, detail='VOTE_ASSEMBLY_UNAVAILABLE') from None
    bundle = op.bundle()
    pending = store.pending_for(governance)
    if pending:
        if pending['expires'] > int(runtime.clock()):
            raise HTTPException(409)
        old = store.saved(pending['package'])
        if await provider.observe_exact_protocol_bundle(old.to_json_dict()) is not None:
            raise HTTPException(409)
    original = bundle
    try:
        if sponsor is None:
            proof = await check_zero_fee(bundle, provider, 300)
        else:
            try:
                bundle, proof = await holder_fee.preflight(original, sponsor, provider)
            except QuoteAdvanced as movement:
                # A single fresh quote inside this holder's click. No new spend or authorization.
                # All post-quote checks below still apply to the single returned result.
                await ballot_inputs_unchanged(doc, provider)
                unchanged(runtime, snap)
                now = int(runtime.clock())
                if (not board.accepting or board.journal is not store or runtime.provider is not provider
                        or provider.primary is not primary or store.saved(package)
                        or store.pending_for(governance) or pending
                        or now + 40 >= doc['expiresAt'] or store.status(package, now)['stage'] != 'READY'
                        or sponsor != holder_fee.current(package, doc, now)):
                    raise HTTPException(409, detail='VOTE_NETWORK_MOVED') from None
                bundle, proof = await holder_fee.preflight(original, sponsor, provider, retry_tip=movement.tip)
    except (QuoteAdvanced, QuoteInputUnavailable, QuoteOverCap) as exc:
        if sponsor is None:
            raise HTTPException(409, detail='ZERO_FEE_PREFLIGHT_UNAVAILABLE') from None
        reason = ('VOTE_NETWORK_MOVED' if isinstance(exc, QuoteAdvanced) else
                  'VOTE_NETWORK_PRICE' if isinstance(exc, QuoteOverCap) else 'VOTE_INPUT_UNAVAILABLE')
        raise HTTPException(409, detail=reason) from None
    except (ChiaProviderError, TimeoutError, httpx.HTTPError, OSError):
        # The private relay returns the same error for admission refusal and transport loss.
        # Do not assert a positive fee, authorize a fee, or consume the one-send record.
        raise HTTPException(503, detail='VOTE_ADMISSION_UNAVAILABLE') from None
    except (ValueError, ProtocolSubmissionError) as exc:
        detail = 'ZERO_FEE_PREFLIGHT_UNAVAILABLE' if sponsor is None else 'VOTE_FEE_PREFLIGHT_UNAVAILABLE'
        # Preserve the 409 detail for older clients. No wallet IDs or diagnostics
        # in the header. This never changes the status of an ambiguous send.
        if sponsor is not None and isinstance(exc, holder_fee.FeeReviewHeld):
            raise HTTPException(409, detail=detail, headers={'X-Solslot-Vote-Check': exc.stage}) from None
        raise HTTPException(409, detail=detail) from None
    expected = 0 if sponsor is None else holder_fee.FEE
    if proof['spendBundleId'] != h(bundle.name()) or proof['feeMojos'] != expected:
        raise HTTPException(409)
    if pending:
        store.release_expired(governance, pending['package'], proof['quotePeakTimestamp'])
    await ballot_inputs_unchanged(doc, provider)
    unchanged(runtime, snap)
    if not board.accepting:
        raise HTTPException(503)
    if store.status(package, int(runtime.clock()))['stage'] != 'READY':
        raise HTTPException(409)
    if sponsor is not None and (board.journal is not store or runtime.provider is not provider
                                or provider.primary is not primary):
        raise HTTPException(409, detail='VOTE_ADMISSION_UNAVAILABLE')
    if sponsor is not None and sponsor != holder_fee.current(package, doc, int(runtime.clock())):
        raise HTTPException(409, detail='VOTE_FEE_OFFER_UNAVAILABLE')
    try:
        store.reserve(package, governance, bundle, doc['expiresAt'], int(runtime.clock()),
                      sponsor=sponsor, original=original, delivery_lease=delivery_lease)
    except sqlite3.IntegrityError:
        if store.saved(package):
            return await observe(board, runtime, snap, package)
        raise HTTPException(409, detail='VOTE_IN_PROGRESS') from None
    try:
        await provider.push_tx_confirmed_in_primary_mempool(bundle.to_json_dict(), required_coin_id=coin,
            required_spend_bundle_id=h(bundle.name()), timeout_seconds=10, poll_seconds=0.5)
    except (RuntimeError, TimeoutError, OSError, httpx.HTTPError):
        return {'packageId': package, 'stage': 'UNCERTAIN', 'tx': h(bundle.name())}
    return {'packageId': package, 'stage': 'SUBMITTED', 'tx': h(bundle.name())}


def application(settings, *, lifespan=None):
    """Construct an isolated owner service. Never include the admin or registration routers."""
    if (settings.network != 'mainnet' or settings.generation_customer_public_origin != 'https://solslot.com'
            or settings.vault_session_cookie_path != '/protocol-api/mainnet/customer'
            or len(settings.vault_session_jwt_secret or '') < 32):
        raise ValueError('A dedicated Mainnet customer session is required')
    app = FastAPI(docs_url=None, openapi_url=None, redoc_url=None, lifespan=lifespan)
    app.dependency_overrides[get_settings] = lambda: settings
    app.state.committee = None
    from starlette.middleware.trustedhost import TrustedHostMiddleware
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=['solslot.com', 'localhost', '127.0.0.1'])
    app.include_router(router)
    app.add_middleware(MainnetRegistrationCsrf, secret=settings.vault_session_jwt_secret)

    @app.exception_handler(RequestValidationError)
    async def invalid(request, exc):
        return JSONResponse({'detail': 'INVALID_VOTE_REQUEST'}, status_code=422)

    @app.middleware('http')
    async def private(request, call_next):
        try:
            async with asyncio.timeout(100):
                result = await call_next(request)
        except (ValueError, KeyError, sqlite3.IntegrityError):
            result = JSONResponse({'detail': 'RECHECK_VOTE'}, status_code=409)
        except (TimeoutError, OSError, RuntimeError, httpx.HTTPError, sqlite3.Error):
            result = JSONResponse({'detail': 'VOTE_UNAVAILABLE'}, status_code=503)
        result.headers['Cache-Control'] = 'private, no-store'
        return result
    return app
