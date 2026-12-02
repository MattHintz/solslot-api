"""The committee grant is bound to the installed policy, enrolled owner and current chain state."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from types import SimpleNamespace as NS
from uuid import uuid4

import pytest

from solslot_api import generation_fee_neutral_desk as desk
from solslot_api.generation_fee_neutral import ACTION, KINDS
from solslot_api.generation_execution import MaintenanceRequest


def ident(n):
    return f'0x{n:064x}'


@pytest.fixture
def context(tmp_path):
    ballot = ident(4)
    selected = [[ident(10 + n), ident(20 + n), ident(30 + n)] for n in (1, 2)]
    policy = dict(action=ACTION, generationId=ident(1), proposalId=ident(2), consentPackageId=ident(3),
                  holderPackageId=ballot, billHash=ident(5), holdings=selected,
                  requestKeys=['ballot:' + ballot] + [str(uuid4()) for _ in range(4)],
                  record=[ident(6), 75000000000, 75000000000, 2, 1796191200, 1796277600, 1],
                  requestDigest=ident(7), startsAt=1796247960, openBefore=1796252400, closesAt=1796256000)
    path = tmp_path / 'policy.json'
    path.write_text(json.dumps(policy))
    settings = NS(generation_fee_neutral_policy_path=path,
                  generation_fee_neutral_policy_hash='0x' + sha256(path.read_bytes()).hexdigest(),
                  network='testnet11', deployment_generation_id=ident(1), generation_execution_enabled=False,
                  generation_valuation_request_digest=policy['requestDigest'])
    admins = [NS(custody=NS(launcher_id=v), custody_auth_type=3, initial_sgt=10000,
                 sgt_owner_puzzle_hash=p, custody_owner_public_key=f'owner{n}') for n, (_, v, p) in enumerate(selected)]
    prep = NS(generation_id=ident(1), manifest_hash=ident(9), administrators=admins)
    chain = dict(generationId=ident(1), network='testnet11',
                 chainEvidence={name: {'coinId': ident(n)} for n, name in enumerate(('registry','holdings','governance'), 71)},
                 proposal=dict(proposalId=ident(2),billHash=ident(5),yesWeight=20000,eligibleSupply=30000,
                               requiredVotes=15000, openedAt=None, votingClosesAt=None))
    index = NS(anchor=NS(issuance=NS(preparation_manifest_hash=bytes.fromhex(ident(9)[2:]))),
               verified=True, evidence=NS(public_status=lambda now: chain),
               store=NS(status=lambda now, **kw: dict(status='READY', generationId=ident(1), network='testnet11',
                                                       lastCheckedAt=now, snapshot=dict(chain, checkedAt=now))))
    rows = {}
    state = NS(generation_preparation=NS(preparation=prep), generation_index=index,
               generation_operations=NS(request_status=rows.get))
    claims = NS(auth_type='evm', generation_id=ident(1), authority_slot=0, compressed_pubkey='owner0')
    scope = desk.read_authority(settings)[1]
    return NS(settings=settings, state=state, claims=claims, rows=rows, chain=chain, scope=scope, policy=policy)


def test_signed_owners_and_hashed_operator_policy(context, monkeypatch):
    c = context
    checks = []
    monkeypatch.setattr(desk, '_packages', lambda *args: checks.append(args))
    assert desk.authority(c.settings, c.state, c.claims, c.policy['startsAt']) == c.scope
    c.claims.compressed_pubkey = 'owner1'
    assert desk.authority(c.settings, c.state, c.claims, c.policy['startsAt']) is None
    c.claims.compressed_pubkey = 'owner0'
    assert desk.authority(c.settings, c.state, c.claims, c.scope.closes_at) is None
    assert len(checks) == 1
    c.settings.generation_fee_neutral_policy_path.write_text('{}')
    with pytest.raises(ValueError, match='policy changed'):
        desk.read_authority(c.settings)


def test_opening_grant_and_next_clock_match_the_journal(context):
    c = context
    now = c.scope.open_before - 100
    opening = dict(operationId=ident(10), intentHash=ident(11), generationId=ident(1), network='testnet11',
                   kind=KINDS[0], stage='PREPARED', transactionId=None, review={'requestKey': c.scope.request_keys[0]})
    c.rows[c.scope.request_keys[0]] = opening
    res = dict(operations=[dict(opening)])
    desk.decorate(res, c.state, c.scope, now)
    assert res['operations'][0]['zeroFeeSubmission']['feeMojos'] == '0'
    result = dict(operations=[dict(opening)])
    desk.decorate(result, c.state, c.scope, c.scope.open_before)
    assert 'zeroFeeSubmission' not in result['operations'][0]
    opening.update(stage='CONFIRMED', transactionId=ident(12))
    res = dict(operations=[dict(opening)])
    desk.decorate(res, c.state, c.scope, now)
    assert res['zeroFeePreparation']['requestKey'] == c.scope.request_keys[1]
    fields = desk.maintenance_fields(c.chain, KINDS[1], c.scope, now)
    body = MaintenanceRequest.model_validate(dict(kind=KINDS[1], requestKey=c.scope.request_keys[1],
                generationId=c.scope.generation_id, feeCapMojos=0, **fields))
    desk.require_prepare(body,c.state,c.scope,now)
    with pytest.raises(ValueError):
        desk.require_prepare(body.model_copy(update={'fee_cap_mojos': 1}),c.state,c.scope,now)
    c.chain['proposal']['proposalId'] = ident(99)
    assert desk.maintenance_fields(c.chain,KINDS[1],c.scope,now) is None


def test_two_exact_unlock_outputs_and_elapsed_consensus_hour(context):
    c = context
    opened = c.scope.open_before - 200
    c.chain['proposal'].update(openedAt=opened,votingClosesAt=opened+3600)
    assert desk.maintenance_fields(c.chain, KINDS[2], c.scope, opened+3599) is None
    assert desk.maintenance_fields(c.chain, KINDS[2], c.scope, opened+3600)
    c.chain.update(proposal=None,closedStakesTruncated=False,
        closedStakes=[dict(proposalId=c.scope.proposal_id,ownerPuzzleHash=h[2],amount=10000,coinId=ident(41+n))
                      for n,h in enumerate(c.scope.holdings)])
    fields = desk.maintenance_fields(c.chain,KINDS[4],c.scope,opened+3600)
    assert fields['stakes']['coinIds'] == [ident(41),ident(42)]
    c.chain['closedStakes'][1]['amount'] = 9999
    assert desk.maintenance_fields(c.chain,KINDS[4],c.scope,opened+3600) is None

def test_confirmed_opening_can_be_read_on_the_api_worker(context):
    from chia.types.blockchain_format.program import Program

    c = context
    when = c.scope.open_before - 1
    # The generation monitor constructs a LazyNode on its own thread. Its
    # serialization here would panic in an actual synchronous FastAPI handler.
    program = Program.from_bytes(bytes(Program.to([1, 2, 3])))
    c.state.generation_index.evidence = NS(public_status=lambda now: program.get_tree_hash())
    c.rows[c.scope.request_keys[0]] = dict(operationId=ident(10), intentHash=ident(11), generationId=ident(1),
                                          network='testnet11', kind=KINDS[0], stage='CONFIRMED',
                                          transactionId=ident(12), review={'requestKey': c.scope.request_keys[0]})
    reply = {'operations': []}
    with ThreadPoolExecutor(max_workers=1) as worker:
        worker.submit(desk.decorate, reply, c.state, c.scope, when).result()
    assert reply['zeroFeePreparation']['governanceCoinId'] == c.chain['chainEvidence']['governance']['coinId']
    assert reply['zeroFeePreparation']['feeMojos'] == '0'


@pytest.mark.parametrize('change', ['unverified', 'no_evidence', 'stale', 'future', 'unready', 'absent',
                                     'wrong_time', 'wrong_generation', 'wrong_network', 'wrong_cache_network'])
def test_worker_uses_only_its_current_verified_snapshot(context, change):
    index = context.state.generation_index
    now = context.scope.open_before - 1
    stamp = index.store.status(now)
    index.store.status = lambda *args, **kwargs: stamp
    if change == 'unverified': index.verified = False
    elif change == 'no_evidence': index.evidence = None
    elif change == 'stale': stamp['lastCheckedAt'] = stamp['snapshot']['checkedAt'] = now - 91
    elif change == 'future': stamp['lastCheckedAt'] = stamp['snapshot']['checkedAt'] = now + 1
    elif change == 'unready': stamp['status'] = 'RECONCILING'
    elif change == 'absent': stamp['snapshot'] = None
    elif change == 'wrong_time': stamp['snapshot']['checkedAt'] -= 1
    elif change == 'wrong_generation': stamp['snapshot']['generationId'] = ident(99)
    elif change == 'wrong_network': stamp['snapshot']['network'] = 'mainnet'
    elif change == 'wrong_cache_network': stamp['network'] = 'mainnet'
    assert desk.cached_view(context.state, now) is None
