"""An actual Mainnet-domain SDK proof, simulated provider and isolated chain."""

import asyncio
import os
import time
from dataclasses import replace
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from sdk import fixture
from test_compatibility import NAV, USER, install
from test_flow import h  # noqa: F401

from solslot_api.cloud_sols import oauth
from solslot_api.cloud_sols import owner_check as owner

START = oauth.PREFIX + "/start?intent=owner"
CHECK = oauth.PREFIX + "/select?intent=owner"
FORM = {"review": "owner"}
VERIFY = {"review": "verify"}


def simulation(host, mp):
    operations = install(host, mp)
    mp.setattr(
        owner, "SDK", Path(os.environ["CARGO_TARGET_DIR"]) / "release/verify_owner"
    )
    mp.setattr(owner, "Mainnet", lambda: host)
    original = oauth.graphql
    host.messages = 0

    async def query(token, document, variables):
        assert (
            token == host.token
            and "mutation" not in document
            and "offers(" not in document
        )
        if document != owner.READ:
            return await original(token, document, variables)
        host.messages += 1
        if host.fault == "access":
            raise oauth.GrantLost
        (item,) = [
            i
            for i in host.app.state.chia_cloud.owner_checks.values()
            if isinstance(i, owner.Challenge)
        ]
        assert variables == {"id": host.v.wallet, "after": item.after} and item.checking
        await asyncio.sleep(0.01)
        text = item.message + ("!" if host.fault == "other" else "")
        state = "SIGNED"
        proof = fixture(text)
        if host.fault == "pending-message":
            state = "UNSIGNED"
            proof = None
        if host.fault == "damaged":
            proof += "a"
        wallet = host.v.wallet if host.fault != "wallet" else "Wallet_other"
        sig = {"status": state, "wallet": {"id": wallet}, "messageProof": proof}
        nodes = [{"node": {"messageSignatureRequest": sig}}]
        if host.fault == "empty":
            nodes = []
        return {
            "wallet": {
                "id": host.v.wallet,
                "state": "READY",
                "transactions": {"edges": nodes},
            }
        }

    mp.setattr(oauth, "graphql", query)
    return operations


async def start(browser, host):
    intro = await browser.get(owner.PATH, headers=NAV)
    assert (
        "Check vault control" in intro.text
        and "no-store" in intro.headers["cache-control"]
    )
    r = await browser.post(START, headers=USER, data=FORM)
    assert r.status_code == 303
    dest = urlsplit(r.headers["location"])
    assert (
        dest.netloc == "api.vault.chia.net"
        and dest.path == "/api/auth/oauth2/authorize"
    )
    host.q = parse_qs(dest.query)
    assert host.q["scope"] == ["wallet.read"] and host.q["code_challenge_method"] == [
        "S256"
    ]
    params = {"state": host.q["state"][0], "iss": oauth.ISSUER, "code": "fixture"}
    callback = await browser.get(oauth.CALLBACK, params=params)
    assert callback.status_code == 303 and callback.headers["location"] == owner.PATH
    assert (
        (await browser.get(oauth.CALLBACK, params=params))
        .headers["location"]
        .endswith("chia-invalid")
    )
    page = await browser.get(owner.PATH, headers=NAV)
    assert (
        host.token not in page.text
        and host.v.wallet not in page.text
        and "vaultsig1" not in page.text
    )
    return page.text


@pytest.mark.parametrize(
    "fault,outcome",
    [
        ("", "verified"),
        ("sole", "verified"),
        ("other", "mismatch"),
        ("tip", "changed"),
        ("access", "access"),
        ("wallet", "access"),
        ("damaged", "mismatch"),
        ("revoke", "verified"),
        ("cancel", "denied"),
        ("multiple", "selection"),
        ("switched", "selection"),
        ("offset", "selection"),
        ("scope", "unavailable"),
        ("missing", "unavailable"),
        ("standard", "selection"),
        ("network", "selection"),
    ],
)
async def test_one_message(h, monkeypatch, fault, outcome):  # noqa: F811
    simulation(h, monkeypatch)
    h.fault = fault if fault != "tip" else ""
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=h.app), base_url=oauth.ORIGIN
    ) as browser:
        initial = await start(browser, h)
        assert h.messages == 0
        if outcome not in ["selection", "unavailable"]:
            assert owner.DOMAIN in initial and not h.revoked
            h.fault = fault
            body = VERIFY if fault != "cancel" else {"review": "cancel"}
            assert (
                await browser.post(START, headers=USER, data=FORM)
            ).status_code == 409
            a, b = await asyncio.gather(
                *(browser.post(CHECK, headers=USER, data=body) for _ in range(2))
            )
            assert a.status_code == b.status_code == 303
            assert (
                await browser.post(CHECK, headers=USER, data=VERIFY)
            ).status_code == 303
            assert h.messages == int(fault != "cancel")
        result = await browser.get(owner.PATH, headers=NAV)
        assert owner.RESULTS[outcome][0] in result.text
        assert (await browser.get(oauth.PREFIX + "/session")).json() == {
            "connected": False
        }
        assert ("did not confirm revocation" in result.text) == (fault == "revoke")
        assert (
            h.tokens == h.revoked == 1
            and not h.signed
            and not h.app.state.chia_cloud.sessions
        )
        assert all(
            type(v) is not owner.Challenge
            for v in h.app.state.chia_cloud.owner_checks.values()
        )
        assert owner.DOMAIN not in result.text and "vaultsig1" not in result.text


@pytest.mark.parametrize("fault", ["pending-message", "empty"])
async def test_pending_timeout(h, monkeypatch, fault):  # noqa: F811
    simulation(h, monkeypatch)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=h.app), base_url=oauth.ORIGIN
    ) as browser:
        await start(browser, h)
        h.fault = fault
        await browser.post(CHECK, headers=USER, data=VERIFY)
        assert (
            "No completed signature yet"
            in (await browser.get(owner.PATH, headers=NAV)).text
        )
        assert h.revoked == 0 and h.messages == 1
        db = h.app.state.chia_cloud
        key, item = next(iter(db.owner_checks.items()))
        item.expires = time.monotonic() - 1
        await browser.post(CHECK, headers=USER, data=VERIFY)
        owner.expire(db, key)
        await asyncio.sleep(0.01)
        assert not db.owner_checks and h.revoked == 1 and h.messages == 1


async def test_intent_isolated(h, monkeypatch):  # noqa: F811
    simulation(h, monkeypatch)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=h.app), base_url=oauth.ORIGIN
    ) as b:
        for user in (
            NAV,
            USER | {"Origin": "https://example.org"},
            USER | {"Sec-Fetch-Site": "cross-site"},
            USER | {"Sec-Fetch-User": "?0"},
        ):
            for url in (START, CHECK):
                assert (await b.post(url, headers=user, data=FORM)).status_code in [
                    403,
                    404,
                ]
        assert (
            await b.post(START, headers=USER, data={"review": "permissions"})
        ).status_code == 400
        assert (
            await b.post(CHECK, headers=USER, data=VERIFY | {"proof": "outside"})
        ).status_code == 400
        assert (await b.get(owner.PATH)).status_code == 404
        assert not h.tokens and not h.messages


async def test_sdk_domain_and_custody(h, monkeypatch):  # noqa: F811
    simulation(h, monkeypatch)
    text = owner.DOMAIN + "Offline."
    proof = fixture(text)
    await owner.verify_sdk(h.v, text, proof)
    for wallet, msg, sig in [
        (h.v, text + "!", proof),
        (h.v, "login", fixture("login")),
        (replace(h.v, primary=h.c), text, proof),
        (replace(h.v, launcher=h.c), text, proof),
        (
            replace(h.v, coin=type(h.v.coin)(h.v.launcher, h.c, h.v.coin.amount)),
            text,
            proof,
        ),
        (h.v, text, proof + "\n"),
        (h.v, text, proof * 50),
    ]:
        with pytest.raises(ValueError):
            await owner.verify_sdk(wallet, msg, sig)
