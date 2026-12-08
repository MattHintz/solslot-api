"""The signed schedule is optional on historical dossiers and mandatory at revision-2 issuance."""
from types import SimpleNamespace

from chia_rs.sized_bytes import bytes32
from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from solslot_api.generation_collection_schedule import mint_valuation, scheduled_governance
from solslot_api.generation_consents import ConsentRequest
from solslot_api.property_metadata import CollectionSwapValuation
from solslot_api.test_collection_metadata import TestPropertyDraftV1 as Draft
from solslot_puzzles.property_metadata import commit_metadata
from solslot_puzzles.protocol_statutes_v1 import CollectionStatute, keyed_root
from tests.test_generation_consent_routes import PACKAGE, context, request
from tests.test_testnet_collection_edition import edition

SCHEDULE = dict(navMicroUsd='75000000000',allocationCeilingMicroUsd='75000000000',navVersion=1,
                validAfter=2_000_000_000,validUntil=2_000_086_400)

@pytest.mark.parametrize('changes', [
    {'navMicroUsd':'75000000001'}, {'navMicroUsd':'0001'}, {'navMicroUsd':1},
    {'validUntil':SCHEDULE['validAfter']}, {'navVersion':True}, {'allocationCeilingMicroUsd':str(2**53)},
    {'validUntil':253402300800},
])
def test_cannot_seal_ambiguous_or_over_cap_terms(changes):
    with pytest.raises(ValidationError):
        CollectionSwapValuation.model_validate(SCHEDULE|changes)


def test_existing_shape_survives_and_schedule_changes_sealed_commitment():
    old=Draft.model_validate(edition()).model_dump(mode='json',by_alias=True,exclude_none=True)
    assert 'solsSwapValuation' not in old
    assert 'solsSwapValuation' not in Draft.model_validate(old).model_dump(by_alias=True)
    current=Draft.model_validate({**old,'solsSwapValuation':SCHEDULE}).model_dump(mode='json',by_alias=True,exclude_none=True)
    assert current.pop('solsSwapValuation')==SCHEDULE and current==old
    original=commit_metadata(old).metadata_root
    sealed=commit_metadata({**old,'solsSwapValuation':SCHEDULE}).metadata_root
    shifted=commit_metadata({**old,'solsSwapValuation':SCHEDULE|{'validUntil':SCHEDULE['validUntil']+1}}).metadata_root
    assert len({original,sealed,shifted})==3


def test_legacy_preserves_unconfigured_editions_and_explicit_schedule_requires_supported_generation():
    old=SimpleNamespace(governance=SimpleNamespace(state=SimpleNamespace()))
    assert mint_valuation(old,SimpleNamespace(),now=100,before_vote=False) is None
    with pytest.raises(ValueError,match='does not support'):
        mint_valuation(old,SimpleNamespace(sols_swap_valuation=object()),now=100,before_vote=False)
    assert scheduled_governance(SimpleNamespace(kernel_revision=3))
    assert scheduled_governance(SimpleNamespace(kernel_revision=4))
    for invalid in (True,5):
        with pytest.raises(ValueError,match='unsupported'):
            scheduled_governance(SimpleNamespace(kernel_revision=invalid))
    new=SimpleNamespace(governance=SimpleNamespace(state=SimpleNamespace(kernel_revision=2)))
    with pytest.raises(ValueError,match='seal the collection'):
        mint_valuation(new,SimpleNamespace(sols_swap_valuation=None),now=100,before_vote=False)


def test_future_and_expired_grants_require_exact_current_network_and_administrator(monkeypatch):
    c=context(monkeypatch)
    c.index.anchor.governance=SimpleNamespace(kernel_revision=2)
    start=SCHEDULE['validAfter']
    end=SCHEDULE['validUntil']
    record=CollectionStatute(bytes32.from_hexstr(PACKAGE),75_000_000_000,75_000_000_000,1,start,end,1)
    intent=dict(componentId=PACKAGE,launcherId=PACKAGE,revision=0,recordKind='COLLECTION',key=PACKAGE,
        record=[PACKAGE,75_000_000_000,75_000_000_000,1,start,end,1],
        previousRoot='0x'+keyed_root(()).hex(),nextRoot='0x'+keyed_root((record,)).hex(),currentRecords=[])
    body={**request(),'kind':'PUBLICATION_APPROVAL','proposalKind':'STATUTES','statutes':intent}
    del body['scope']
    c.settings.generation_valuation_request_digest=ConsentRequest.model_validate(body).digest
    now=SimpleNamespace(time=lambda:start-7*86400)
    monkeypatch.setattr('solslot_api.generation_consent_routes.time',now)
    url='/admin/generation/consents/collection-valuation/prepare'
    with TestClient(c.app) as client:
        assert client.post(url,json=body|{'feeCapMojos':1001}).status_code==403
        c.claims.authority_slot=2
        assert client.post(url,json=body).status_code==403
        c.claims.authority_slot=1
        c.settings.network='mainnet'
        assert client.post(url,json=body).status_code==403
        c.settings.network='testnet11'
        assert client.post(url,json=body).json()==c.saved
        now.time=lambda:end
        assert client.post(url,json=body).status_code==409
        c.prepare.assert_awaited_once()
        c.sign.assert_not_called()
