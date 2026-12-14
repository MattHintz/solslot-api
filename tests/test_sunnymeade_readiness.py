"""Isolated Desk dependencies. Verify GET, freshness, prior auth and privacy."""

from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from solslot_api import sunnymeade_readiness as r
from solslot_api.mainnet_confirmed_admin import allowed
from solslot_api.mainnet_valuation_service import create_app

PATH = "/admin/generation/sunnymeade/readiness"


def payload():
    return dict(
        schema=1,
        network="mainnet",
        generationId=r.p.GENERATION,
        collectionId=r.p.COLLECTION,
        checkedAt=r.CLOSE,
        readOnly=True,
        valuationApplied=True,
        statutesRevision=1,
        issuedCount=0,
        vote=None,
        routes=[
            dict(assetId=c["binding"]["chiaAssetId"], active=False) for c in r.CARDS
        ],
    )


def test_protected_reader(monkeypatch):
    app = create_app()
    gen = r.p.GENERATION
    settings = NS(
        network="mainnet",
        mainnet_confirmed_admin_only=True,
        deployment_generation_id=gen,
        generation_chain_anchor_hash="0x" + r.p.PINS["anchor.json"],
        generation_valuation_request_digest=r.REQUEST,
    )
    app.state.generation_consents = NS(network="mainnet", generation_id=gen)
    app.state.generation_index = NS(anchor=object())
    app.state.coinset = object()
    app.dependency_overrides[r.get_settings] = lambda: settings
    caller = NS(generation_id=gen, authority_slot=0)

    def auth():
        if caller.authority_slot is None:
            raise HTTPException(401)
        return caller

    app.dependency_overrides[r.require_admin_jwt] = auth
    fake = AsyncMock(return_value=payload())
    monkeypatch.setattr(r, "observe", fake)
    client = TestClient(app, base_url="http://localhost")
    assert (
        allowed("GET", PATH)
        and not allowed("POST", PATH)
        and not allowed("GET", PATH + "/")
    )
    for method in ["POST", "PUT", "PATCH", "DELETE"]:
        assert client.request(method, PATH).status_code == 404
    assert client.get(PATH + "?coin=bad").status_code == 403
    assert client.request("GET", PATH, content=b"{}").status_code == 403
    for slot, status in [(None, 401), (False, 403), (2, 403), (-1, 403)]:
        caller.authority_slot = slot
        assert client.get(PATH).status_code == status
    caller.authority_slot = 1
    for field in (
        "network",
        "generation_chain_anchor_hash",
        "deployment_generation_id",
        "generation_valuation_request_digest",
    ):
        before = getattr(settings, field)
        setattr(settings, field, "other")
        assert client.get(PATH).status_code == 403
        setattr(settings, field, before)
    fake.assert_not_called()
    for slot in (0, 1):
        caller.authority_slot = slot
        res = client.get(PATH)
        assert res.json() == payload() and "no-store" in res.headers["Cache-Control"]
    fake.side_effect = ValueError("fixture secret")
    failure = client.get(PATH)
    assert failure.status_code == 503 and "fixture secret" not in failure.text
    app.state.generation_consents.generation_id = "different"
    assert client.get(PATH).status_code == 503 and fake.await_count == 3


@pytest.mark.parametrize("card", r.CARDS)
def test_recheck_projection(card):
    assert (
        r.p.h(r.verify(card).replacement().asset_id) == card["binding"]["chiaAssetId"]
    )
    with pytest.raises(ValueError):
        r.verify({**card, "billHash": "0x" + "aa" * 32})


def test_operator_sequence():
    from solslot_api.sunnymeade_issuance.finalize import VALUATION

    v = dict(
        kind="VALUATION",
        proposalId=r.p.h(VALUATION),
        closesAt=r.CLOSE,
        yesWeight=20000,
        requiredVotes=15000,
    )
    model = payload() | dict(valuationApplied=False, statutesRevision=0, vote=v)
    decide = lambda t: r.next_stage(model, None, t)
    assert decide(r.CLOSE - 1) is None
    assert decide(r.CLOSE) == "FINISH_VALUATION"
    v["yesWeight"] = 14999
    assert decide(r.CLOSE) is None
    v.update(kind="ISSUANCE", closesAt=None)
    assert decide(r.CLOSE) is None

    v.update(closesAt=r.CLOSE + 259200, yesWeight=20000)
    assert r.next_stage(model, None, r.CLOSE + 259200) is None
    model.update(vote=None)
    gov = NS(
        closed=NS(keys={VALUATION}), approved=NS(keys=set()), action_key=lambda a, b: 1
    )
    event = NS(
        action="FINALIZE", before=NS(active=NS(proposal_id=VALUATION, bill="review"))
    )
    chain = NS(governance=NS(state=gov, transitions=[event]))
    assert r.next_stage(model, chain, r.CLOSE) is None
    gov.approved.keys.add(1)
    assert r.next_stage(model, chain, r.CLOSE) == "APPLY_VALUATION"
    assert r.next_stage(model, chain, r.MARK[5]) is None


@pytest.mark.parametrize(
    "updates",
    [
        {"issuedCount": 1},
        {"vote": {"kind": "OTHER", "closesAt": None}},
        {"statutesRevision": 2},
    ],
)
def test_no_action_outside_original_sequence(updates):
    from solslot_api.sunnymeade_issuance.finalize import VALUATION

    gov = NS(
        closed=NS(keys={VALUATION}), approved=NS(keys={1}), action_key=lambda a, b: 1
    )
    event = NS(
        action="FINALIZE", before=NS(active=NS(proposal_id=VALUATION, bill="review"))
    )
    chain = NS(governance=NS(state=gov, transitions=[event]))
    doc = payload() | dict(valuationApplied=False, statutesRevision=0) | updates
    assert r.next_stage(doc, chain, r.CLOSE) is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "case", ["steady", "stale", "same-height-reorg", "lost-authority", "wrong-primary"]
)
async def test_recheck_before_return(case, monkeypatch):
    node = object()
    provider = NS(primary=node, config=NS(network="mainnet", primary_required=True))
    anchor = NS(issuance=NS(generation=r.p.digest(r.p.GENERATION)))
    chain = object()
    mark = r.CLOSE - 1
    start = (777, r.p.digest(r.p.BILL))
    finish = (777, r.p.digest(r.p.COLLECTION)) if case == "same-height-reorg" else start
    peaks = AsyncMock(side_effect=[start, finish])
    times = iter([mark, mark + (31 if case == "stale" else 30)])
    monkeypatch.setattr(r, "time", NS(time=lambda: next(times)))
    monkeypatch.setattr(r, "check_primary_network", AsyncMock())
    monkeypatch.setattr(r, "resolve_generation_chain", AsyncMock(return_value=chain))
    monkeypatch.setattr(r.observer, "_peak", peaks)
    monkeypatch.setattr(r.observer, "_snapshot", lambda *args: None)
    doc = payload() | dict(checkedAt=mark, issuedCount=100)
    monkeypatch.setattr(r, "snapshot", lambda *args: doc)

    async def revalidate(value, **kwargs):
        assert value is chain and kwargs["provider"] is provider
        if case == "wrong-primary":
            provider.primary = object()
        return case != "lost-authority"

    monkeypatch.setattr(r, "current_evidence_unchanged", revalidate)
    if case == "steady":
        assert await r.observe(anchor, provider) == doc
    else:
        with pytest.raises(r.p.InvalidReview):
            await r.observe(anchor, provider)
