"""Network-isolated simulation. No real grant, transaction, signature, account or offer."""

import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from test_flow import h  # noqa: F401
from test_hosted import CHECK, NAV, START, USER, c, oauth, owner, simulate_hosted


@pytest.mark.parametrize("waiting", ["UNSIGNED", "AWAITING_REVIEW", "PROCESSING"])
@pytest.mark.parametrize(
    "last", ["selection_timeout", "read_timeout", "good", "bad-bls"]
)
async def test_readback(h, monkeypatch, waiting, last):  # noqa: F811
    simulate_hosted(h, monkeypatch, "bad-bls" if last == "bad-bls" else "ok")
    provider = oauth.graphql
    seen = []
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=h.app), base_url=oauth.ORIGIN
    ) as client:

        async def post(value):
            return await client.post(CHECK, headers=USER, data={"review": value})

        async def page():
            return (await client.get(owner.PATH, headers=NAV)).text

        assert "Review offer permissions" in await page()
        r = await client.post(START, headers=USER, data={"review": "offer"})
        h.q = parse_qs(urlsplit(r.headers["location"]).query)
        await client.get(
            oauth.CALLBACK,
            params={"state": h.q["state"][0], "iss": oauth.ISSUER, "code": "fixture"},
        )
        assert "Request one offer for review" in await page()
        db = h.app.state.chia_cloud
        (item,) = db.owner_checks.values()
        await post("prepare-offer")
        assert "Offer ready for owner review" in await page()
        assert item.offer.reviewed.binding and h.requests == 1
        deadline = item.offer.intent.expires
        clock = [deadline - 45]
        monkeypatch.setattr(
            c, "time", SimpleNamespace(time=lambda: clock[0], monotonic=time.monotonic)
        )

        async def read(token, doc, variables):
            data = await provider(token, doc, variables)
            if doc == oauth.LIST and len(seen) == 4 and last == "selection_timeout":
                clock[0] = deadline + 1
            if doc == c.READ:
                seen.append(variables["id"])
                if len(seen) < 5:
                    row = data["signatureRequest"]
                    row["status"] = waiting
                    row["transaction"].update(offer=None, state="UNSIGNED")
                elif last == "read_timeout":
                    clock[0] = deadline + 1
            return data

        monkeypatch.setattr(oauth, "graphql", read)
        for n, seconds in enumerate([45, 32, 17, 9], 1):
            clock[0] = deadline - seconds
            item.retry = 0  # emulate elapsed UI poll interval
            await post("check-offer")
            pending = await page()
            assert "Waiting for a signed offer" in pending
            assert "Check signature status" in pending
            assert "do not sign again" in pending
            assert "Verify approved offer" not in pending
            assert item.offer.last_status == waiting
            assert c.PENDING_LABELS[waiting] in pending
            assert h.requests == 1 and not h.revoked and not db.sessions
            assert seen == [item.request_id] * n
            assert h.token not in pending and "offer1" not in pending
        item.retry = 0
        clock[0] = deadline - 2
        await post("check-offer")
        expected = {
            "selection_timeout": "offer_changed",
            "read_timeout": "offer_review",
            "good": "offer_verified",
            "bad-bls": "offer_mismatch",
        }[last]
        final = await page()
        assert owner.RESULTS[expected][0] in final
        (outcome,) = db.owner_checks.values()
        assert outcome.outcome == expected
        if last.endswith("_timeout"):
            assert "The verification deadline passed" in final
            assert c.PENDING_LABELS[waiting] in final
        else:
            assert "The verification deadline passed" not in final
            assert c.PENDING_LABELS[waiting] not in final
        assert h.requests == h.revoked == 1 and not db.sessions and not h.messages
        assert seen == [item.request_id] * (4 if last == "selection_timeout" else 5)
        assert h.token not in final and "offer1" not in final


@pytest.mark.parametrize(
    "case",
    [
        "missing",
        "invalid",
        "bad_threshold",
        "disagrees",
        "partial",
        "none",
        "single",
        "two",
        "absent",
    ],
)
def test_individual(case):
    progress = {"signedCount": 1, "requiredCount": 1}
    row = {
        "messages": [{"signed": True}],
        "transaction": {"signatureProgress": progress},
    }
    if case == "missing":
        row.pop("messages")
    if case == "invalid":
        row["messages"][0]["signed"] = "sensitive"
    if case == "bad_threshold":
        progress["requiredCount"] = True
    if case == "disagrees":
        progress["signedCount"] = 0
    if case == "partial":
        progress["requiredCount"] = 2
    if case == "none":
        row["transaction"]["signatureProgress"] = None
    if case == "two":
        row["messages"] *= 2
    if case == "absent":
        progress["signedCount"] = 0
        row["messages"][0]["signed"] = False
    label = c.signature_progress(row)
    assert {
        "missing": "could not be confirmed",
        "invalid": "unavailable",
        "bad_threshold": "unavailable",
        "disagrees": "disagree",
        "partial": "1 of 2",
        "none": "No custody count",
        "single": "1 of 1",
        "two": "could not be confirmed",
        "absent": "0 of 1",
    }[case] in label
    assert "sensitive" not in label


@pytest.mark.parametrize(
    "case",
    [
        "unsigned",
        "signed",
        "processing",
        "cancelled",
        "wrong_id",
        "duplicate",
        "wrong_tx",
        "wrong_app",
        "revoke",
        "timeout",
        "missing",
        "unexpected",
        "stale",
        "wrong_deadline",
        "wrong_terms",
        "changed_selection",
        "other_scope",
    ],
)
async def test_receipt(monkeypatch, case):
    from test_inspection import example

    from solslot_api.cloud_sols import offer_inspection as check

    v, _, _ = example()
    stamp = int(time.time())
    spec = check.Window(
        stamp - 720,
        stamp - 705,
        stamp - 190,
        stamp + (-1 if case == "stale" else 120),
        check.READ_OFFERS if case == "other_scope" else check.READ,
        True,
    )
    tx = {
        "type": "CREATE_OFFER",
        "id": "WalletTransaction_status",
        "state": "SIGNED" if case == "signed" else "UNSIGNED",
        "initiatingApplicationName": "other" if case == "wrong_app" else "Solslot",
        "signatureProgress": None
        if case == "signed"
        else {"signedCount": 0, "requiredCount": 1},
    }
    rid = "SignatureRequest_opaque"
    node = tx | {
        "createdAt": owner.utc(spec.after + 1),
        "signatureRequest": {"id": rid},
    }
    calls = []

    async def fake(token, doc, variables):
        calls.append(doc)
        assert token == "fixture" and doc.startswith("query ")
        assert all(
            field not in doc
            for field in ("bech32", "messageProof", "coinSpends", "publicKey")
        )
        if doc == check.FIND:
            assert variables == {"id": v.wallet, "after": owner.utc(spec.after)}
            return {
                "wallet": {
                    "id": v.wallet,
                    "state": "READY",
                    "transactions": {
                        "edges": [{"node": node}] * (2 if case == "duplicate" else 1),
                        "pageInfo": {"hasNextPage": False},
                    },
                }
            }
        assert doc == check.RECEIPT and variables == {"id": rid}
        if case == "revoke":
            raise oauth.GrantLost
        if case == "timeout":
            raise oauth.Unavailable()
        row = {
            "id": rid if case != "wrong_id" else "secret",
            "wallet": {"id": v.wallet if case != "changed_selection" else "secret"},
            "status": {
                "signed": "SIGNED",
                "processing": "PROCESSING",
                "cancelled": "CANCELLED",
                "unexpected": "secret",
            }.get(case, "UNSIGNED"),
            "transaction": tx if case != "wrong_tx" else tx | {"id": "secret"},
            "messages": [{"signed": case == "signed"}],
            "autoSubmit": False,
            "splitDetails": None,
            "offerDetails": {
                "fee": "0",
                "nfts": [],
                "assets": [
                    {
                        "type": "OFFERED",
                        "amount": 2 if case == "wrong_terms" else 1,
                        "royalty": 0,
                        "asset": {"assetHash": None},
                    }
                ],
                "expiresAt": owner.utc(spec.expiry + int(case == "wrong_deadline")),
            },
        }
        return {"signatureRequest": None if case == "missing" else row}

    monkeypatch.setattr(oauth, "graphql", fake)
    text = await check.receipt("fixture", v, spec)
    assert ("Expired request" in text) == (
        case in ("unsigned", "signed", "processing", "cancelled")
    )
    if case == "unsigned":
        assert "0 of 1" in text
    if case == "signed":
        assert "message as signed" in text
    assert len(calls) == (
        0
        if case in ("other_scope", "stale")
        else 1
        if case in ("wrong_app", "duplicate")
        else 2
    )
    assert all(
        x not in text
        for x in [rid, v.wallet, "secret", "fixture", "verified", "WalletTransaction"]
    )
