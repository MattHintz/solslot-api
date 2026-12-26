"""One default-primary request. Provider data stays inside the test process."""

import asyncio
import json
from dataclasses import replace
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from test_compatibility import NAV, USER
from test_flow import h  # noqa: F401
from test_offer_compare import simulate_compare
from test_owner import CHECK, START

from solslot_api.cloud_sols import oauth
from solslot_api.cloud_sols import offer_compare as compare
from solslot_api.cloud_sols import offer_control as control
from solslot_api.cloud_sols import offer_denial as denial
from solslot_api.cloud_sols import owner_check as owner


def simulate_denial(host, mp):
    simulate_compare(host, mp)
    mp.setattr(owner, "comparing", lambda ref: False)
    mp.setattr(owner, "diagnosing", lambda ref: host.fault != "disabled")
    orig, transport = oauth.graphql, oauth.transport

    async def query(token, doc, variables):
        assert token == host.token
        if doc not in (denial.ADDRESS, denial.GRANTABLE):
            return await orig(token, doc, variables)
        assert variables["id"] == host.v.wallet
        row = {"id": host.v.wallet, "state": "READY"}
        if doc == denial.ADDRESS:
            row["hasReceiveAddress"] = host.fault != "no-address"
            row["vaultAddresses"] = (
                []
                if host.fault == "unindexed"
                else [
                    {
                        "index": 0,
                        "puzzleHash": "00" * 32
                        if host.fault == "index-mismatch"
                        else host.v.primary.hex(),
                    }
                ]
            )
        else:
            assert variables["scopes"] == list(control.SCOPES)
            if host.fault == "unavailable":
                raise oauth.GrantLost
            row["grantableOAuthScopes"] = (
                [] if host.fault == "empty" else list(control.SCOPES)
            )
        return {"wallet": row}

    async def send(req):
        (item,) = host.app.state.chia_cloud.owner_checks.values()
        assert req.method == "POST" and str(req.url) == oauth.PROVIDER + "/graphql"
        assert req.headers["authorization"] == "Bearer " + host.token
        data = json.loads(req.content)
        assert data["query"] == control.MAKE
        input = data["variables"]["input"]
        assert input == {
            "walletId": host.v.wallet,
            "offered": [{"amount": "1"}],
            "requested": [{"assetHash": compare.BASE_USDC, "amount": "1000"}],
            "fee": "0",
            "splitInputCoins": False,
            "autoSubmit": False,
            "expiresAt": owner.utc(item.offer.intent.expires),
        }
        host.calls.append(input)
        await asyncio.sleep(0)
        if host.fault == "lost":
            raise httpx.ReadTimeout("suppressed")
        if host.fault == "badjson":
            return httpx.Response(502, text="suppressed")
        ok = {
            "createOffer": {
                "signatureRequest": {
                    "id": "SignatureRequest_fixture",
                    "status": "UNSIGNED",
                }
            }
        }
        if host.fault in ("first", "mismatch", "signed", "failed-read"):
            return httpx.Response(200, json={"data": ok})
        err = {
            "message": "Unauthorized",
            "extensions": {"code": "UNAUTHORIZED"},
            "path": ["createOffer"],
        }
        if host.fault == "scope":
            err["message"] = "Missing wallet.write permission for Wallet_suppressed"
            err["extensions"]["permissionKey"] = "OFFER_CREATE"
        if host.fault == "plan":
            err["extensions"] = {
                "code": "PLAN_LIMIT_MET",
                "plan": "ENTERPRISE",
                "featureFlag": "suppressed",
            }
        if host.fault == "child":
            err["path"].append("signatureRequest")
        return httpx.Response(
            200, json={"data": ok if host.fault == "partial" else None, "errors": [err]}
        )

    def route():
        if any(
            isinstance(it, owner.Challenge) and it.denial and it.denial.sending
            for it in host.app.state.chia_cloud.owner_checks.values()
        ):
            return httpx.AsyncClient(transport=httpx.MockTransport(send))
        return transport()

    mp.setattr(oauth, "graphql", query)
    mp.setattr(oauth, "transport", route)


@pytest.mark.parametrize(
    "fault,outcome,clue",
    [
        ("", "compare_denied", "generic refusal"),
        ("scope", "compare_denied", "Permission fields offer.create"),
        ("unindexed", "compare_denied", "without an indexed address"),
        ("empty", "compare_denied", "empty list"),
        ("unavailable", "compare_denied", "scope view unavailable"),
        ("first", "compare_draft", "draft response"),
        ("cancel", "compare_end", ""),
        ("disabled", "changed", ""),
        ("stale", "changed", ""),
        ("plan", "unknown", "PLAN_LIMIT_MET"),
        ("child", "unknown", "signature request response field"),
        ("partial", "unknown", "partial data"),
        ("badjson", "unknown", "response unreadable"),
        ("lost", "unknown", ""),
        *[
            (x, "visibility", "")
            for x in ("preexisting", "no-address", "index-mismatch")
        ],
        *[(x, "compare_returned", "") for x in ("signed", "failed-read", "mismatch")],
        *[
            (x, "unknown", "UNAUTHORIZED")
            for x in ("offers", "transactions", "pinnedTransactions", "unreadable")
        ],
    ],
)
async def test_single(h, monkeypatch, fault, outcome, clue):  # noqa: F811
    simulate_denial(h, monkeypatch)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=h.app), base_url=oauth.ORIGIN
    ) as browser:

        async def page():
            return (await browser.get(owner.PATH, headers=NAV)).text

        async def press(v):
            return await browser.post(CHECK, headers=USER, data={"review": v})

        assert "Check Chia offer access" in await page()
        r = await browser.post(START, headers=USER, data={"review": "offer"})
        h.q = parse_qs(urlsplit(r.headers["location"]).query)
        assert h.q["scope"] == ["wallet.read offer.read offer.create"]
        await browser.get(
            oauth.CALLBACK,
            params={"state": h.q["state"][0], "iss": oauth.ISSUER, "code": "fixture"},
        )
        assert "Request one unsigned draft" in await page()
        db = h.app.state.chia_cloud
        (item,) = db.owner_checks.values()
        for wrong in (
            "request",
            "prepare-offer",
            "check-offer",
            "compare-guarded",
            "compare-standard",
            "verify",
        ):
            await press(wrong)
        assert not h.calls and not h.messages
        h.fault = fault
        if fault == "stale":
            item.grant = replace(item.grant, scopes=("wallet.read",))
        if fault == "cancel":
            await press("cancel")
        await asyncio.gather(press("default-primary"), press("default-primary"))
        await press("default-primary")
        final = await page()
        assert owner.RESULTS["offer_" + outcome][0] in final and clue in final
        assert all(
            t not in final
            for t in (
                "suppressed",
                h.token,
                h.v.wallet,
                "Request one unsigned draft",
                "SignatureRequest_fixture",
                "control verified",
            )
        )
        assert h.revoked == h.tokens == 1 and not h.signed and not db.sessions
        assert len(h.calls) == int(
            outcome not in ("visibility", "changed", "compare_end")
        )


@pytest.mark.parametrize(
    "message,extension,expect",
    [
        (
            "Your plan does not permit this feature",
            {"requiredPlan": "pro"},
            "Plan names Pro",
        ),
        ("", {"reasonCode": "MISSING_ORGANIZATION_FEATURE"}, "organization field"),
        ("", {"requiredFeature": "CREATE_OFFER"}, "create offer field"),
        ("Wallet not found", {}, "resource missing or hidden"),
        ("Your client lacks wallet.write", {}, "Mentioned scopes wallet.write"),
        (
            "no permission",
            {"exception": {"missingScope": "offer.create"}},
            "Permission fields offer.create",
        ),
        ("missing access", {"permissionKey": "suppressed"}, "unrecognized field value"),
        ("invalid fromAddressIndex", {}, "address or index"),
        (
            "",
            {"requiredPermissionKey": {"key": "WALLET_READ"}},
            "Permission fields wallet.read",
        ),
        ("", {"featureFlag": "suppressed"}, "feature field"),
        ("", {}, "Reason clues unclassified message"),
    ],
)
def test_disclosure(message, extension, expect):
    e = {
        "message": message + " Wallet_suppressed <script>",
        "path": ["createOffer", "suppressed"],
        "extensions": extension | {"code": "suppressed"},
    }
    v = denial.classify(
        200, {"errors": [e], "data": {"createOffer": {"id": "suppressed"}}}
    )
    assert expect in v and "suppressed" not in v and "script" not in v
