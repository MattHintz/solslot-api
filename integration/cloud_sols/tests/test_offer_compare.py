"""A private comparison only. Both request variants must stop at a draft."""

import asyncio
import json
from dataclasses import replace
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from test_compatibility import NAV, USER
from test_flow import h  # noqa: F401
from test_owner import CHECK, START, simulation

from solslot_api.cloud_sols import oauth
from solslot_api.cloud_sols import offer_compare as compare
from solslot_api.cloud_sols import offer_control as control
from solslot_api.cloud_sols import owner_check as owner


def simulate_compare(host, mp):
    raw = oauth.graphql
    simulation(host, mp)
    read, transport = oauth.graphql, oauth.transport
    host.calls = []
    host.fault = ""
    mp.setattr(owner, "comparing", lambda ref: host.fault != "disabled")
    sig = {"id": "SignatureRequest_fixture", "status": "UNSIGNED"}

    def item():
        (it,) = host.app.state.chia_cloud.owner_checks.values()
        return it

    async def send(req):
        assert req.method == "POST" and str(req.url) == oauth.PROVIDER + "/graphql"
        op = json.loads(req.content)
        assert (
            op["query"] == control.MAKE
            and req.headers["authorization"] == "Bearer " + host.token
        )
        plan = op["variables"]["input"]
        original = item().offer.intent.variables(host.v.wallet)["input"]
        original["requested"] = [{"assetHash": compare.BASE_USDC, "amount": "1000"}]
        if host.calls:
            assert len(host.calls) == 1
            del original["extraConditions"]
            assert host.calls[0] == original | {
                "extraConditions": host.calls[0]["extraConditions"]
            }
        assert original == plan
        host.calls.append(plan)
        await asyncio.sleep(0)
        if host.fault == "lost":
            raise httpx.ReadTimeout("suppressed")
        payload = {"createOffer": {"signatureRequest": sig}}
        if host.fault in ("first", "mismatch", "signed", "failed-read") or (
            len(host.calls) > 1 and host.fault != "both"
        ):
            return httpx.Response(200, json={"data": payload})
        err = {
            "message": "suppressed",
            "path": ["createOffer"],
            "extensions": {"code": "UNAUTHORIZED"},
        }
        data = None
        if host.fault == "partial":
            data = payload
        if host.fault == "child":
            err["path"].append("signatureRequest")
        if host.fault == "bad":
            err["extensions"]["code"] = "BAD_USER_INPUT"
        return httpx.Response(200, json={"data": data, "errors": [err]})

    def route():
        if any(
            isinstance(c, owner.Challenge) and c.comparison and c.comparison.sending
            for c in host.app.state.chia_cloud.owner_checks.values()
        ):
            return httpx.AsyncClient(transport=httpx.MockTransport(send))
        return transport()

    async def query(token, doc, variables):
        if doc == control.compatibility.READ:
            return await raw(token, doc, variables)
        if doc == compare.EMPTY:
            assert variables == {"id": host.v.wallet}
            row = {"id": host.v.wallet, "state": "READY"}
            for name in ("offers", "transactions", "pinnedTransactions"):
                row[name] = {
                    "edges": [{}]
                    if (host.fault == name and host.calls)
                    or host.fault == "preexisting"
                    else []
                }
            if host.fault == "unreadable" and host.calls:
                raise oauth.GrantLost
            return {"wallet": row}
        if doc == compare.DRAFT:
            if host.fault == "failed-read":
                raise oauth.GrantLost
            assert variables == {"id": sig["id"]}
            return {
                "signatureRequest": sig
                | {
                    "wallet": {"id": host.v.wallet},
                    "transaction": {"id": "WalletTransaction_fixture"},
                    "status": "SIGNED" if host.fault == "signed" else "UNSIGNED",
                    "splitDetails": None,
                    "autoSubmit": False,
                    "offerDetails": {
                        "nfts": [],
                        "fee": "0",
                        "expiresAt": host.calls[-1]["expiresAt"],
                        "assets": [
                            {
                                "royalty": "0",
                                "type": "offered",
                                "amount": "1",
                                "asset": {"assetHash": None},
                            },
                            {
                                "royalty": "0",
                                "type": "requested",
                                "amount": "1000",
                                "asset": {
                                    "assetHash": "other"
                                    if host.fault == "mismatch"
                                    else compare.BASE_USDC
                                },
                            },
                        ],
                    },
                }
            }
        return await read(token, doc, variables)

    mp.setattr(oauth, "transport", route)
    mp.setattr(oauth, "graphql", query)


@pytest.mark.parametrize(
    "fault,count,outcome",
    [
        ("", 2, "compare_draft"),
        ("both", 2, "compare_denied"),
        ("first", 1, "compare_draft"),
        ("grant", 0, "changed"),
        ("disabled", 0, "changed"),
        ("preexisting", 0, "visibility"),
        ("stale", 1, "changed"),
        ("terms", 1, "visibility"),
        ("cancel", 1, "compare_end"),
        *[
            (f, 1, "unknown")
            for f in (
                "partial",
                "lost",
                "child",
                "bad",
                "transactions",
                "offers",
                "pinnedTransactions",
                "unreadable",
            )
        ],
        *[(f, 1, "compare_returned") for f in ("signed", "failed-read", "mismatch")],
    ],
)
async def test_comparison(h, monkeypatch, fault, count, outcome):  # noqa: F811
    simulate_compare(h, monkeypatch)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=h.app), base_url=oauth.ORIGIN
    ) as browser:

        async def page():
            return (await browser.get(owner.PATH, headers=NAV)).text

        async def click(value):
            return await browser.post(CHECK, headers=USER, data={"review": value})

        assert "Compare unsigned offers" in await page()
        r = await browser.post(START, headers=USER, data={"review": "offer"})
        h.q = parse_qs(urlsplit(r.headers["location"]).query)
        assert h.q["scope"] == ["wallet.read offer.read offer.create"]
        await browser.get(
            oauth.CALLBACK,
            params={"state": h.q["state"][0], "iss": oauth.ISSUER, "code": "fixture"},
        )
        assert "Request guarded draft" in await page()
        db = h.app.state.chia_cloud
        (it,) = db.owner_checks.values()
        for wrong in ("prepare-offer", "check-offer", "compare-standard", "request"):
            await click(wrong)
        assert not h.calls
        h.fault = fault
        if fault == "grant":
            it.grant = replace(it.grant, scopes=("wallet.read",))
        await asyncio.gather(click("compare-guarded"), click("compare-guarded"))
        if it.comparison.first_denied:
            assert "Request standard draft" in await page()
            await click("compare-standard")
            assert len(h.calls) == 1
            it.retry = 0
            if fault == "stale":
                it.grant = replace(it.grant, binding=b"")
            if fault == "terms":
                it.offer.intent = replace(
                    it.offer.intent, expires=it.offer.intent.expires - 1
                )
            await click("compare-guarded")
            if fault == "cancel":
                await click("cancel")
            else:
                await asyncio.gather(
                    click("compare-standard"), click("compare-standard")
                )
        await click("compare-guarded")
        await click("compare-standard")
        result = await page()
        assert owner.RESULTS["offer_" + outcome][0] in result
        assert all(
            x not in result
            for x in (
                h.token,
                "suppressed",
                "SignatureRequest_fixture",
                "Vault control verified",
                "Request standard draft",
            )
        )
        assert (
            len(h.calls) == count
            and h.tokens == h.revoked == 1
            and h.messages == h.signed == 0
            and not db.sessions
        )
