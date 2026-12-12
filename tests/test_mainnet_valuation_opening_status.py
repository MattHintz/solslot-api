"""The private valuation desk reports only the selected bill and never requests a signature."""
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

from chia.types.blockchain_format.program import Program
from chia_rs.sized_bytes import bytes32
from fastapi import HTTPException
from fastapi.testclient import TestClient
import pytest

from solslot_api import mainnet_valuation_status as status
from solslot_api.generation_consents import ConsentRequest, ReviewedInputChanged
from solslot_api.mainnet_confirmed_admin import allowed
from solslot_puzzles.generation_governance import OpenProposal
from solslot_puzzles.protocol_statutes_v1 import CollectionStatute, keyed_root
from tests.test_generation_consent_routes import context, GENERATION, PACKAGE, valuation_request


VOTING_SECONDS = 72 * 3600


def fixture(monkeypatch):
    c = context(monkeypatch)
    c.app.include_router(status.router)
    raw = valuation_request()
    valuation = CollectionStatute(bytes32.from_hexstr(PACKAGE), 87_000_000_000, 87_000_000_000,
                                  1, 1_000_000, 1_086_400, 1)
    raw['statutes']['record'] = [PACKAGE, *valuation.as_program_value()[1:]]
    raw['statutes']['nextRoot'] = '0x' + keyed_root((valuation,)).hex()
    raw['votingSeconds'] = VOTING_SECONDS
    body = ConsentRequest.model_validate(raw)
    proposal_id = bytes32.from_hexstr(PACKAGE)
    inputs = body.expected_inputs
    intent = body.statutes
    bill = Program.to([b'STATUTES', proposal_id, proposal_id, 0, b'COLLECTION', proposal_id,
                       intent.replacement().as_program_value(), bytes32.from_hexstr(intent.previous_root),
                       bytes32.from_hexstr(intent.next_root)])
    review = {'proposalId': PACKAGE, 'proposal': status.public_bill(bill), 'network': 'mainnet',
              'eligibleSupply': 30_000, 'requiredVotes': 15_000, 'votingSeconds': VOTING_SECONDS, 'requestDigest': body.digest}
    c.settings.network = c.store.network = 'mainnet'
    c.settings.mainnet_confirmed_admin_only = True
    c.settings.generation_valuation_request_digest = body.digest
    c.store.document.return_value = {'request': raw, 'review': review}
    c.store.status.return_value = {'stage': 'READY', 'signatures': [{'slot': 0}, {'slot': 1}]}
    gov = NS(active=None, closed=NS(keys=set()), sgt=NS(generation=bytes32.from_hexstr(GENERATION)),
             proposal_duration=lambda _: VOTING_SECONDS, proposal_id=lambda *_args, **_kwargs: proposal_id)
    def current(name):
        return NS(coin=NS(name=lambda: bytes32.from_hexstr(getattr(inputs, name))))
    c.chain = NS(network='mainnet', governance=NS(state=gov, current=current('governance'), transitions=[]),
                 registry=NS(state=NS(pause_mask=0), current=current('registry')),
                 holdings=NS(state=(NS(root=NS(eligible=30_000)), 0), current=current('holdings')))
    c.resolve = AsyncMock(return_value=c.chain)
    c.confirmed_inputs = AsyncMock()
    monkeypatch.setattr(status, 'resolve_generation_chain', c.resolve)
    monkeypatch.setattr(status, 'consent_inputs_unchanged', c.confirmed_inputs)
    monkeypatch.setattr(status, 'reviewed_statutes_bill', lambda *a, **kw: bill)
    c.endpoint = '/admin/generation/consents/' + PACKAGE + '/opening-status'
    c.now = [125]
    c.check = lambda: status.valuation_opening_status(c.store, PACKAGE, body, c.store.document.return_value,
                                                       object(), c.provider, clock=lambda: c.now[0])
    c.active = OpenProposal(proposal_id, bill, NS(eligible=30_000), 1, 10_000, bytes32.zeros, 120, VOTING_SECONDS)
    return c


@pytest.mark.asyncio
async def test_only_both_approved_current_inputs_yield_an_unsigned_handoff(monkeypatch):
    c = fixture(monkeypatch)
    result = await c.check()
    handoff = result['sponsorHandoff']
    assert result['stage'] == 'READY_FOR_SPONSOR' and result['openedAt'] is None
    assert handoff == {'kind': 'OPEN_PROPOSAL', 'generationId': GENERATION, 'proposalId': PACKAGE,
        'consentPackageId': PACKAGE, 'minimumEligibleSgt': 10_000, 'feeCapMojos': '1000',
        'expectedInputs': {**valuation_request()['expectedInputs'], 'components': {}}}
    c.chain.holdings.state[0].root.eligible = 9_999
    assert (await c.check())['stage'] == 'OPENING_BLOCKED'
    c.chain.holdings.state[0].root.eligible = 30_000
    c.chain.registry.state.pause_mask = status.PauseScope.NEW_PROPOSALS
    assert (await c.check())['stage'] == 'OPENING_BLOCKED'
    c.chain.registry.state.pause_mask = 0
    c.confirmed_inputs.side_effect = ReviewedInputChanged()
    assert (await c.check())['stage'] == 'INPUTS_CHANGED'
    c.confirmed_inputs.side_effect = TimeoutError()
    with pytest.raises(TimeoutError):
        await c.check()
    c.confirmed_inputs.side_effect = None
    c.now[0] = 1_086_400 - VOTING_SECONDS
    assert (await c.check())['stage'] == 'OPENING_BLOCKED'
    c.now[0] = 125
    c.store.status.side_effect = [c.store.status.return_value, {'stage': 'EXPIRED'}]
    result = await c.check()
    assert result['stage'] == 'APPROVAL_EXPIRED' and result['sponsorHandoff'] is None


@pytest.mark.asyncio
@pytest.mark.parametrize(('approval', 'stage'), [
    ('EXPIRED', 'APPROVAL_EXPIRED'), ('AWAITING_APPROVALS', 'AWAITING_APPROVALS'),
])
async def test_missing_current_approvals_do_not_prepare_sponsorship(monkeypatch, approval, stage):
    c = fixture(monkeypatch)
    c.store.status.return_value = {'stage': approval}
    result = await c.check()
    assert result['stage'] == stage and result['sponsorHandoff'] is None
    c.confirmed_inputs.assert_not_awaited()


@pytest.mark.asyncio
async def test_confirmed_open_anchor_deadline_and_finalization_survive_expired_review(monkeypatch):
    from dataclasses import replace
    c = fixture(monkeypatch)
    gov = c.chain.governance.state
    c.store.status.return_value = {'stage': 'EXPIRED'}
    gov.active = replace(c.active, proposal_id=bytes32(b'x' * 32))
    assert (await c.check())['stage'] == 'OTHER_VOTE_ACTIVE'
    gov.active = replace(c.active, opened_at=0)
    pending = await c.check()
    assert pending['stage'] == 'CONFIRMING_OPENING' and pending['votingClosesAt'] is None
    gov.active = c.active
    voting = await c.check()
    assert (voting['stage'], voting['openedAt'], voting['votingClosesAt']) == ('VOTING', 120, 120 + VOTING_SECONDS)
    assert (voting['yesWeight'], voting['requiredVotes'], voting['eligibleSupply']) == (10_000, 15_000, 30_000)
    c.now[0] = 120 + VOTING_SECONDS
    assert (await c.check())['stage'] == 'AWAITING_FINALIZATION'
    gov.closed.keys.add(c.active.proposal_id)
    gov.active = None
    after = NS(action_key=lambda *_: b'outcome', approved=NS(keys=set()))
    c.chain.governance.transitions = [NS(action='FINALIZE', before=NS(active=c.active), after=after)]
    closed = await c.check()
    assert closed['stage'] == 'CLOSED' and closed['approved'] is False and closed['sponsorHandoff'] is None
    c.confirmed_inputs.assert_not_awaited()


def test_exact_authenticated_read_route_never_exposes_foreign_reviews(monkeypatch):
    c = fixture(monkeypatch)
    assert allowed('GET', c.endpoint) and not allowed('POST', c.endpoint)
    assert not allowed('GET', c.endpoint + '/')
    with TestClient(c.app) as client:
        c.auth.side_effect = HTTPException(401)
        assert client.get(c.endpoint).status_code == 401
        c.auth.side_effect = None
        c.auth.return_value = c.claims
        c.settings.mainnet_confirmed_admin_only = False
        assert client.get(c.endpoint).status_code == 403
        c.settings.mainnet_confirmed_admin_only = True
        c.settings.generation_valuation_request_digest = '0x' + 'bb' * 32
        assert client.get(c.endpoint).status_code == 403
        c.settings.generation_valuation_request_digest = c.store.document.return_value['review']['requestDigest']
        c.claims.authority_slot = 2
        assert client.get(c.endpoint).status_code == 403
        c.resolve.assert_not_called()
        c.claims.authority_slot = 0
        c.resolve.side_effect = TimeoutError()
        assert client.get(c.endpoint).status_code == 503
        c.resolve.side_effect = None
        c.store.status.return_value = {'stage': 'AWAITING_APPROVALS'}
        result = client.get(c.endpoint)
        assert result.status_code == 200 and result.json()['stage'] == 'AWAITING_APPROVALS'
        assert 'no-store' in result.headers['Cache-Control']
        assert client.post(c.endpoint).status_code == 405
        c.prepare.assert_not_called()
        c.sign.assert_not_called()
