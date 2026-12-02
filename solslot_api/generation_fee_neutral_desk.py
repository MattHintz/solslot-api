"""Private committee access to a signed, fee-free Testnet governance round."""
from hashlib import sha256
import json
from uuid import UUID

from .generation_fee_neutral import JointFeeNeutralAuthority, KINDS, _packages
from . import generation_fee_neutral_closeout as closeout
from .generation_index import _bounded_file


def read_authority(settings):
    """Load immutable server-side pins from the operator-selected, hashed policy."""
    raw = _bounded_file(settings.generation_fee_neutral_policy_path, 8192)
    if '0x' + sha256(raw).hexdigest() != settings.generation_fee_neutral_policy_hash:
        raise ValueError('The approved committee policy changed')
    document = json.loads(raw)
    pins = closeout.unwrap(document)
    scope = JointFeeNeutralAuthority(
        action=pins['action'], generation_id=pins['generationId'], proposal_id=pins['proposalId'],
        consent_id=pins['consentPackageId'], ballot_id=pins['holderPackageId'], bill_hash=pins['billHash'],
        holdings=tuple(tuple(entry) for entry in pins['holdings']), request_keys=tuple(pins['requestKeys']),
        nav_record=tuple(pins['record']), open_before=pins['openBefore'], closes_at=pins['closesAt'],
    )
    for key in scope.request_keys[1:]:
        if str(UUID(key)) != key or UUID(key).version != 4:
            raise ValueError('Invalid maintenance review key')
    if pins is not document:
        return {**pins, 'startsAt': closeout.START}, closeout.CloseoutAuthority(scope)
    return pins, scope


def authority(settings, state, claims, now, checked=None):
    """Enforce the signed-in owner, both signature packages and the original custody roster."""
    if not getattr(settings, 'generation_fee_neutral_policy_path', None):
        return None
    pins, scope = checked or read_authority(settings)
    if (not pins['startsAt'] <= now < scope.closes_at or settings.network != 'testnet11'
            or settings.generation_execution_enabled or pins['requestDigest'] != settings.generation_valuation_request_digest
            or settings.deployment_generation_id != scope.generation_id or claims.auth_type != 'evm'
            or claims.generation_id != scope.generation_id or claims.authority_slot != 0):
        return None
    prep = state.generation_preparation.preparation
    if (prep.generation_id != scope.generation_id
            or prep.manifest_hash != '0x' + state.generation_index.anchor.issuance.preparation_manifest_hash.hex()):
        raise ValueError('The enrolled generation differs from its issuance')
    by_vault = {row.custody.launcher_id: row for row in prep.administrators}
    for _, vault, puzzle in scope.holdings:
        holder = by_vault[vault]
        if holder.initial_sgt != 10000 or holder.custody_auth_type != 3 or holder.sgt_owner_puzzle_hash != puzzle:
            raise ValueError('The SGT owner or allocation changed')
    if by_vault[scope.holdings[0][1]].custody_owner_public_key != claims.compressed_pubkey:
        return None
    if isinstance(scope, closeout.CloseoutAuthority):
        closeout.original_rows(state.generation_operations, scope)
    _packages(state, scope, now)
    return scope


def requires_operation(scope, row):
    if (not scope or not row or row['kind'] not in KINDS
            or (isinstance(scope, closeout.CloseoutAuthority) and row['kind'] not in closeout.KINDS)):
        return False
    review = row.get('review') or {}
    return (row['network'] == 'testnet11' and row['generationId'] == scope.generation_id
            and review.get('requestKey') == scope.request_keys[KINDS.index(row['kind'])])


def next_step(journal, scope, now):
    if isinstance(scope, closeout.CloseoutAuthority):
        if not closeout.START <= now < closeout.END:
            return None, None
        closeout.original_rows(journal, scope)
    for kind, key in zip(KINDS, scope.request_keys, strict=True):
        row = journal.request_status(key)
        if row is None:
            return (kind, None) if kind != 'OPEN_PROPOSAL' or now < scope.open_before else (None, None)
        eligibility = scope.original if isinstance(scope, closeout.CloseoutAuthority) and kind not in closeout.KINDS else scope
        if not requires_operation(eligibility, row):
            raise ValueError('The saved review differs from the approved sequence')
        if row['stage'] != 'CONFIRMED':
            if kind == 'OPEN_PROPOSAL' and now >= scope.open_before and not row['transactionId']:
                return None, None
            return kind, row
    return None, None


def maintenance_fields(view, kind, scope, now):
    """Return only the already approved economic action, on the current chain evidence."""
    if not view or view['generationId'] != scope.generation_id or view['network'] != 'testnet11':
        return None
    inputs = {key: view['chainEvidence'][key]['coinId'] for key in ('registry','holdings','governance')}
    inputs['components'] = {}
    fields = {'expectedInputs': inputs}
    proposal = view.get('proposal')
    if kind in ('ANCHOR_VOTE', 'FINALIZE_VOTE'):
        if (not proposal or proposal['proposalId'] != scope.proposal_id or proposal['billHash'] != scope.bill_hash
                or proposal['yesWeight'] != 20000 or proposal['eligibleSupply'] != 30000 or proposal['requiredVotes'] != 15000):
            return None
        if kind == 'ANCHOR_VOTE' and (proposal['openedAt'] or proposal['votingClosesAt']):
            return None
        if kind == 'FINALIZE_VOTE' and (not proposal['openedAt']
                or proposal['votingClosesAt'] != proposal['openedAt'] + 3600 or now < proposal['votingClosesAt']):
            return None
    elif kind == 'APPLY_STATUTES':
        if proposal or view.get('approvedActionsTruncated'):
            return None
        actions = [a for a in view['approvedActions'] if a['kind'] == 'STATUTES'
                   and a['proposalId'] == scope.proposal_id and a['billHash'] == scope.bill_hash]
        if len(actions) != 1:
            return None
        fact = actions[0]['statutes']
        if fact['recordKind'] != 'COLLECTION' or tuple(fact['record']) != scope.nav_record:
            return None
        component = fact['componentId']
        fields.update(proposalId=scope.proposal_id, statutes=dict(fact, currentRecords=view['statutesWitnesses'][component][fact['recordKind']]))
        inputs['components'] = {component: view['componentEvidence'][component]['coinId']}
    elif kind == 'UNLOCK_STAKES':
        rows = [r for r in view['closedStakes'] if r['proposalId'] == scope.proposal_id]
        if (proposal or view['closedStakesTruncated'] or len(rows) != 2
                or {r['ownerPuzzleHash'] for r in rows} != {h[2] for h in scope.holdings}
                or any(r['amount'] != 10000 for r in rows) or len({r['coinId'] for r in rows}) != 2):
            return None
        fields['stakes'] = {'coinIds': sorted(r['coinId'] for r in rows)}
    else:
        return None
    return fields


def cached_view(state, now):
    index = state.generation_index
    if not index.verified or index.evidence is None:
        return None
    stamp = index.store.status(now, verified_in_process=True)
    snapshot = stamp.get('snapshot')
    checked = stamp.get('lastCheckedAt')
    if (not index.verified or stamp['status'] != 'READY' or not isinstance(snapshot, dict)
            or type(checked) is not int or not 0 <= now - checked <= 90
            or snapshot.get('checkedAt') != checked or stamp.get('network') != 'testnet11'
            or snapshot.get('network') != 'testnet11'
            or snapshot.get('generationId') != stamp.get('generationId')):
        return None
    # The index task serializes its native Chia objects on their owning thread.
    return snapshot


def decorate(reply, state, scope, now):
    """Only annotate this owner's current operation. Reads never prepare or submit."""
    kind, row = next_step(state.generation_operations, scope, now)
    if not kind:
        return
    common = dict(proposalId=scope.proposal_id, holderPackageId=scope.ballot_id,
                  feeMojos='0', expiresAt=scope.closes_at)
    if row:
        for original in reply['operations']:
            if (original['operationId'] == row['operationId'] and original['stage'] == 'PREPARED'
                    and not original['transactionId'] and not original.get('sponsoredSubmission')):
                original['zeroFeeSubmission'] = dict(common, operationId=row['operationId'], intentHash=row['intentHash'])
        return
    if kind != 'OPEN_PROPOSAL':
        fields = maintenance_fields(cached_view(state, now), kind, scope, now)
        if fields:
            reply['zeroFeePreparation'] = dict(common, kind=kind, requestKey=scope.request_keys[KINDS.index(kind)],
                                                governanceCoinId=fields['expectedInputs']['governance'])


def require_prepare(body, state, scope, now):
    if isinstance(scope, closeout.CloseoutAuthority) and body.kind not in closeout.KINDS:
        raise ValueError('Only the final three operations are eligible for closeout')
    kind, row = next_step(state.generation_operations, scope, now)
    if row and row['review'].get('requestKey') == body.request_key:
        if row['review'] == body.document():
            return
        raise ValueError('The saved preparation has different terms')
    if (kind != body.kind or kind == 'OPEN_PROPOSAL' or body.request_key != scope.request_keys[KINDS.index(kind)]
            or body.generation_id != scope.generation_id or body.fee_cap_mojos != 0):
        raise ValueError('Only the next authorized zero-fee action can be prepared')
    fields = maintenance_fields(cached_view(state, now), kind, scope, now)
    expected = dict(generationId=scope.generation_id, requestKey=body.request_key, kind=kind, feeCapMojos=0, **(fields or {}))
    if not fields or body.model_dump(mode='json', by_alias=True, exclude_none=True) != expected:
        raise ValueError('Refresh the confirmed proposal and its signed terms')
