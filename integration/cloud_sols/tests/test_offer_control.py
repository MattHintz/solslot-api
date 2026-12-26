"""A real SDK vault witness, no provider connection or real coins."""

import json
import time
from dataclasses import replace
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from chia.types.blockchain_format.program import Program
from chia.wallet.trading.offer import OFFER_MOD_HASH, Offer
from chia.wallet.wallet_spend_bundle import WalletSpendBundle
from chia_rs import Coin, CoinSpend, G2Element
from chia_rs.sized_ints import uint64
from sdk import fixture, vault
from test_compatibility import NAV, USER
from test_flow import h  # noqa: F401
from test_owner import CHECK, START, simulation

from solslot_api.cloud_sols import oauth
from solslot_api.cloud_sols import offer_control as control
from solslot_api.cloud_sols import owner_check as owner


def sample(intent, fault="", *, additional=()):
    v, custody = vault()
    c = Coin(bytes([1]) * 32, v.primary, uint64(987))
    rows = [
        [51, OFFER_MOD_HASH, 1],
        [51, v.primary, 986, [v.primary]],
        *intent.extras(),
        [85, intent.expires],
    ]
    if fault == "change":
        rows[1][1] = bytes([2]) * 32
    if fault == "fee":
        rows[1][2] -= 1
    if fault == "no-return":
        rows.pop(3)
    if fault == "no-expiry":
        rows.pop()
    if fault == "stale":
        rows[-1][1] += 60
    if fault == "different":
        rows[2][1] = bytes([3]) * 32
    rows.extend(additional)
    p = Program.to((1, rows))
    ctrl, inner = [
        CoinSpend.from_bytes(bytes.fromhex(x))
        for x in fixture(
            bytes(p).hex(), c.parent_coin_info.hex(), str(c.amount), c.name().hex()
        ).split()
    ]
    wire = Offer({}, WalletSpendBundle([ctrl, inner], G2Element()), {}).to_bech32()
    coin = {
        "parentCoinInfo": c.parent_coin_info.hex(),
        "puzzleHash": c.puzzle_hash.hex(),
        "amount": str(c.amount),
    }
    spend = {
        "coin": coin,
        "puzzleReveal": bytes(inner.puzzle_reveal).hex(),
        "solution": bytes(inner.solution).hex(),
    }
    expires = owner.utc(intent.expires)
    delegated = Program.from_bytes(bytes(ctrl.solution)).at("rrff")
    details = {
        "autoSubmit": False,
        "splitDetails": None,
        "coinSpends": [spend],
        "vault": {
            "coinId": v.coin.name().hex(),
            "launcherId": v.launcher.hex(),
            "custodyHash": custody.hex(),
            "controlledVaults": [],
            "delegatedSpend": {"puzzle": bytes(delegated).hex(), "solution": "80"},
        },
        "offerDetails": {"fee": "0", "expiresAt": expires, "nfts": []},
    }
    approved = {
        "id": "WalletOffer_fixture",
        "isCreator": True,
        "isRequestOnly": False,
        "state": "OPEN",
        "wallet": {"id": v.wallet},
        "expiresAt": expires,
        "bech32": wire,
    }
    return details, approved


def test_spend():
    v, _ = vault()
    item = owner.Challenge("", v, "", "", time.monotonic() + 600)
    intent = control.Intent.make(item, bytes([1]) * 32)
    row, approved = sample(intent)
    review = control.proposal(v, intent, row)
    control.signed(v, intent, review, approved)
    assert review.funding.amount == 987
    for change in (
        {"autoSubmit": True},
        {"splitDetails": {}},
        {"coinSpends": []},
        {"coinSpends": row["coinSpends"] * 2},
    ):
        with pytest.raises(ValueError):
            control.proposal(v, intent, row | change)
    for fault in ("change", "fee", "no-return", "no-expiry", "stale", "different"):
        altered, wire = sample(intent, fault)
        with pytest.raises(ValueError):
            control.proposal(v, intent, altered)
        with pytest.raises(ValueError):
            control.signed(v, intent, review, wire)
    with pytest.raises(ValueError):
        control.signed(
            v, intent, review, approved | {"bech32": approved["bech32"][:-1]}
        )
    with pytest.raises(ValueError):
        control.signed(v, intent, review, approved | {"wallet": {"id": "Wallet_other"}})


def simulate(host, mp):
    raw_query = oauth.graphql
    simulation(host, mp)
    transport = oauth.transport
    query = oauth.graphql
    host.requests = 0
    host.fault = ""
    mp.setattr(owner, "offer_reference", lambda ref: host.fault != "disabled")
    sig = {
        "id": "SignatureRequest_fixture",
        "status": "UNSIGNED",
        "wallet": {"id": host.v.wallet},
        "transaction": {"id": "WalletTransaction_fixture"},
    }

    async def current(coin):
        assert coin.puzzle_hash == host.v.primary and coin.amount == 987
        if host.fault == "spent":
            raise ValueError

    def send(req):
        (item,) = host.app.state.chia_cloud.owner_checks.values()
        assert req.method == "POST" and str(req.url) == oauth.PROVIDER + "/graphql"
        op = json.loads(req.content)
        assert op == {
            "query": control.MAKE,
            "variables": item.offer.intent.variables(host.v.wallet),
        }
        data = op["variables"]["input"]
        assert (
            data["offered"] == [{"amount": "1"}]
            and data["fee"] == "0"
            and data["requested"] == []
        )
        assert (
            not data["splitInputCoins"]
            and not data["autoSubmit"]
            and len(data["extraConditions"]) == 2
        )
        host.requests += 1
        if host.fault == "lost":
            raise httpx.ReadTimeout("suppressed")
        if host.fault in ("root", "response", "partial", "unknown"):
            path = {
                "root": ["createOffer"],
                "response": ["createOffer", "signatureRequest", "status"],
                "partial": ["createOffer", "signatureRequest"],
                "unknown": ["suppressed", 0],
            }[host.fault]
            partial = (
                {"createOffer": {"signatureRequest": sig}}
                if host.fault == "partial"
                else None
            )
            return httpx.Response(
                200,
                json={
                    "data": partial,
                    "errors": [
                        {
                            "message": "suppressed",
                            "path": path,
                            "extensions": {"code": "UNAUTHORIZED"},
                        }
                    ],
                },
            )
        if host.fault == "rejected":
            return httpx.Response(
                200,
                json={
                    "errors": [
                        {
                            "message": "extraConditions suppressed",
                            "path": ["createOffer"],
                            "extensions": {"code": "BAD_USER_INPUT"},
                        }
                    ]
                },
            )
        assert "wallet{" not in control.MAKE and "transaction{" not in control.MAKE
        return httpx.Response(
            200,
            json={
                "data": {
                    "createOffer": {
                        "signatureRequest": {k: sig[k] for k in ("id", "status")}
                    }
                }
            },
        )

    def route():
        if not host.requests and any(
            isinstance(c, owner.Challenge) and c.attempted
            for c in host.app.state.chia_cloud.owner_checks.values()
        ):
            return httpx.AsyncClient(transport=httpx.MockTransport(send))
        return transport()

    async def read(token, doc, variables):
        if doc == control.compatibility.READ:
            assert host.requests == 0
            return await raw_query(token, doc, variables)
        if doc not in (control.PENDING, control.READ):
            return await query(token, doc, variables)
        (item,) = host.app.state.chia_cloud.owner_checks.values()
        assert (
            token == host.token
            and variables == {"id": sig["id"]}
            and host.requests == 1
        )
        if host.fault == "deny-readback":
            raise oauth.GrantLost
        if host.fault == "swap-wallet":
            return {"signatureRequest": sig | {"wallet": {"id": "Wallet_other"}}}
        if host.fault == "swap-tx":
            return {
                "signatureRequest": sig
                | {"transaction": {"id": "WalletTransaction_other"}}
            }
        details, wire = sample(item.offer.intent, host.fault)
        if doc == control.PENDING:
            return {"signatureRequest": sig | details}
        return {
            "signatureRequest": sig
            | {
                "status": "SUBMITTED",
                "transaction": sig["transaction"] | {"offer": wire},
            }
        }

    mp.setattr(control, "current", current)
    mp.setattr(oauth, "graphql", read)
    mp.setattr(oauth, "transport", route)


@pytest.mark.parametrize(
    "fault,outcome",
    [
        ("", "offer_verified"),
        ("root", "offer_unknown"),
        ("response", "offer_unknown"),
        ("unknown", "offer_unknown"),
        ("partial", "offer_unknown"),
        ("read", "offer_visibility"),
        ("deny-readback", "offer_review"),
        ("swap-wallet", "offer_review"),
        ("swap-after", "offer_review"),
        ("lost", "offer_unknown"),
        ("rejected", "offer_unknown"),
        ("spent", "offer_review"),
        ("no-return", "offer_review"),
        ("disabled", "offer_unknown"),
        ("grant", "offer_changed"),
        ("signed-change", "offer_mismatch"),
    ],
)
async def test_control(h, monkeypatch, fault, outcome):  # noqa: F811
    simulate(h, monkeypatch)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=h.app), base_url=oauth.ORIGIN
    ) as browser:

        async def post(value):
            return await browser.post(CHECK, headers=USER, data={"review": value})

        async def page():
            return (await browser.get(owner.PATH, headers=NAV)).text

        assert "Review offer permissions" in await page()
        r = await browser.post(START, headers=USER, data={"review": "offer"})
        h.q = parse_qs(urlsplit(r.headers["location"]).query)
        assert h.q["scope"] == ["wallet.read offer.read offer.create"]
        params = {"state": h.q["state"][0], "iss": oauth.ISSUER, "code": "fixture"}
        await browser.get(oauth.CALLBACK, params=params)
        assert "Request one offer for review" in await page()
        db = h.app.state.chia_cloud
        (item,) = db.owner_checks.values()
        assert item.offer and not item.message
        await post("request")
        assert not h.requests and not h.messages
        h.fault = fault
        if fault == "grant":
            item.grant = replace(item.grant, scopes=("wallet.read",))
        await post("prepare-offer")
        await post("prepare-offer")
        if fault in ("", "signed-change", "swap-after"):
            assert "Offer ready for owner review" in await page()
            h.fault = (
                "swap-tx"
                if fault == "swap-after"
                else ("change" if fault else "disabled")
            )
            item.retry = 0
            await post("check-offer")
        final = await page()
        assert owner.RESULTS[outcome][0] in final
        assert (
            "suppressed" not in final and "offer1" not in final and h.token not in final
        )
        assert h.revoked == 1 and not h.messages and not db.sessions
        assert h.requests == int(fault not in ("grant", "disabled", "read"))
        hints = {
            "root": "createOffer operation",
            "response": "signature request response field",
            "partial": "partial data",
            "unknown": "unknown field",
            "deny-readback": "denied the signature request readback",
        }
        if fault in hints:
            assert hints[fault] in final
        if fault in ("root", "response", "unknown", "partial"):
            assert "UNAUTHORIZED" in final and "Do not sign" in final
