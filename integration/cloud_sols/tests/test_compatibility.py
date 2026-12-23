"""Hosted consent boundaries, using only ephemeral credentials and the SDK fixture."""

import json
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from test_flow import h  # noqa: F401

from solslot_api.cloud_sols import compatibility as check
from solslot_api.cloud_sols import login, oauth
from solslot_api.cloud_sols import vault as v

P = oauth.PREFIX
NAV = {"Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate"}
USER = {
    **NAV,
    "Sec-Fetch-User": "?1",
    "Sec-Fetch-Site": "same-origin",
    "Origin": oauth.ORIGIN,
}
START = P + "/start?intent=compatibility"
FORM = {"review": "permissions"}


def install(h, monkeypatch):  # noqa: F811
    monkeypatch.setenv("SOLSLOT_CNI_LOGIN_GENERATION", oauth.GENERATION)
    h.app = login.application()
    received = []

    def route(req):
        assert (
            req.url.host == "api.vault.chia.net"
            and req.url.scheme == "https"
            and "cookie" not in req.headers
        )
        if req.url.path == "/api/auth/oauth2/token":
            r = h.send(
                httpx.Request("POST", oauth.PROVIDER + "/token", content=req.content)
            )
            if h.fault == "missing":
                d = r.json()
                del d["scope"]
                return httpx.Response(200, json=d)
            return r
        if req.url.path == "/api/auth/oauth2/revoke":
            assert parse_qs(req.content.decode()) == {
                "token": [h.token],
                "client_id": [oauth.CLIENT],
            }
            h.revoked += 1
            return httpx.Response(503 if h.fault == "revoke" else 200)
        assert (
            req.url.path == "/graphql"
            and req.headers["authorization"] == "Bearer " + h.token
        )
        op = json.loads(req.content)
        q, variables = op["query"], op["variables"]
        assert "mutation" not in q
        received.append(q)

        def answer(data):
            return httpx.Response(200, json={"data": data})

        if q == check.GRANTED:
            ready = {"id": h.v.wallet, "state": "READY"}
            if h.fault == "switched" and received.count(q) > 1:
                ready["id"] = "Wallet_other"
            if h.fault == "inactive":
                ready["state"] = "PENDING"
            rows = [ready]
            if h.fault == "multiple":
                rows.append({"id": "Wallet_other", "state": "READY"})
            return answer({"oAuthConsentedWallets": rows})
        assert variables == {"id": h.v.wallet}
        if q == check.READ:
            if h.fault == "read":
                return httpx.Response(200, json={"errors": [{}]})
            return answer(
                {
                    "wallet": {
                        "id": h.v.wallet,
                        "state": "READY",
                        "offers": {"pageInfo": {"hasNextPage": False}},
                    }
                }
            )
        if q in (login.UNINDEXED, login.SINGLE_RECEIVER):
            return h.send(req)
        assert q == check.LAUNCHER
        if h.fault == "details":
            return httpx.Response(200, json={"errors": [{}]})
        sim = h.send(
            httpx.Request(
                "POST",
                oauth.PROVIDER + "/graphql",
                headers={"authorization": "Bearer " + h.token},
                json={"query": v.SELECT, "variables": variables},
            )
        ).json()["data"]["wallet"]
        if h.fault == "standard":
            sim["custodyConfig"]["vaultCustodyConfig"] = None
        if h.fault == "pending":
            sim["custodyConfig"]["vaultCustodyConfig"]["vaultLauncherId"] = None
        if h.fault == "changed":
            sim["custodyConfig"]["vaultCustodyConfig"]["vaultLauncherId"] = "78" * 32
        if h.fault == "wrong":
            sim["id"] = "Wallet_ungranted"
        if h.fault == "offset":
            sim["vaultAddresses"][0]["index"] = 2
        if h.fault == "sole":
            sim["vaultAddresses"] = []
        return answer({"wallet": sim})

    monkeypatch.setattr(
        oauth,
        "transport",
        lambda: httpx.AsyncClient(transport=httpx.MockTransport(route)),
    )
    return received


@pytest.mark.parametrize(
    "fault,outcome",
    [
        ("", "matched"),
        ("sole", "matched"),
        ("standard", "standard"),
        ("multiple", "choose"),
        ("inactive", "choose"),
        ("denied", "denied"),
        ("details", "details"),
        ("read", "read"),
        ("pending", "pending"),
        ("switched", "unavailable"),
        ("changed", "primary"),
        ("offset", "primary"),
        ("network", "unavailable"),
        ("wrong", "unavailable"),
        ("scope", "unavailable"),
        ("missing", "unavailable"),
        ("revoke", "matched"),
    ],
)
async def test_receipt(h, monkeypatch, fault, outcome):  # noqa: F811
    received = install(h, monkeypatch)
    h.fault = fault
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=h.app), base_url=oauth.ORIGIN
    ) as b:
        page = await b.get(check.PATH, headers=NAV)
        assert page.status_code == 200 and "Check your Cloud Wallet" in page.text
        assert (
            "no-store" in page.headers["cache-control"]
            and "frame-ancestors 'none'" in page.headers["content-security-policy"]
        )
        r = await b.post(START, data=FORM, headers=USER)
        assert r.status_code == 303
        dest = urlsplit(r.headers["location"])
        assert (
            dest.netloc == "api.vault.chia.net"
            and dest.path == "/api/auth/oauth2/authorize"
        )
        h.q = parse_qs(dest.query)
        assert h.q["scope"] == ["wallet.read offer.read offer.create"] and h.q[
            "code_challenge_method"
        ] == ["S256"]
        args = {"state": h.q["state"][0], "iss": oauth.ISSUER, "code": "fixture"}
        if fault == "denied":
            args = {
                "state": args["state"],
                "iss": oauth.ISSUER,
                "error": "access_denied",
            }
        result = await b.get(oauth.CALLBACK, params=args)
        assert result.status_code == 303 and result.headers["location"] == check.PATH
        replay = await b.get(oauth.CALLBACK, params=args)
        assert replay.headers["location"].endswith("chia-invalid")
        receipt = await b.get(
            check.PATH, headers={**NAV, "Sec-Fetch-Site": "cross-site"}
        )
        assert check.RESULTS[outcome][0] in receipt.text
        assert h.v.wallet not in receipt.text and h.token not in receipt.text + str(
            result.headers
        )
        assert not h.app.state.chia_cloud.sessions and (
            await b.get(P + "/session")
        ).json() == {"connected": False}
        assert (
            oauth.SESSION not in b.cookies
            and h.tokens == h.revoked == int(fault != "denied")
            and h.signed == 0
        )
        assert ("did not confirm revocation" in receipt.text) == (fault == "revoke")
        if fault in ["scope", "missing", "denied"]:
            assert not received


@pytest.mark.parametrize(
    "broken",
    [
        {"sec-fetch-mode": "cors"},
        {"sec-fetch-user": "?0"},
        {"sec-fetch-dest": "iframe"},
        {"origin": "https://other.invalid"},
        {"sec-fetch-site": "cross-site"},
    ],
)
async def test_form(h, monkeypatch, broken):  # noqa: F811
    install(h, monkeypatch)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=h.app), base_url=oauth.ORIGIN
    ) as b:
        assert (
            await b.post(START, data=FORM, headers={**USER, **broken})
        ).status_code == 403
        assert (await b.post(START, json={}, headers=USER)).status_code == 400
        assert (
            await b.post(START, data={"review": "other"}, headers=USER)
        ).status_code == 400
        assert (
            await b.post(START + "&intent=sols", data=FORM, headers=USER)
        ).status_code == 403
        assert (await b.get(check.PATH)).status_code == 404
        assert (await b.post(P + "/action", json={}, headers=USER)).status_code == 404
        assert (
            await b.post(P + "/start?intent=sols", json={}, headers=USER)
        ).status_code == 400
        assert (
            await b.post(P + "/start?intent=login", data=FORM, headers=USER)
        ).status_code == 403
        assert (
            await b.post(P + "/start?intent=login", json={}, headers=USER)
        ).status_code == 200
        assert not h.tokens and not h.signed
