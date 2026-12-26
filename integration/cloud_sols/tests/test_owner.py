"""An actual Mainnet-domain SDK proof, simulated provider and isolated chain."""

import asyncio
import json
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
        if document == oauth.LIST:
            return {
                "oAuthConsentedWallets": [
                    {"id": host.v.wallet, "name": "Original Vault", "state": "READY"}
                ]
            }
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


async def start(browser, host, hosted=False):
    intro = await browser.get(owner.PATH, headers=NAV)
    assert (
        "Check vault control" in intro.text
        or (hosted and "Review permissions in Chia" in intro.text)
    ) and "no-store" in intro.headers["cache-control"]
    r = await browser.post(
        START, headers=USER, data={"review": "hosted"} if hosted else FORM
    )
    assert r.status_code == 303
    dest = urlsplit(r.headers["location"])
    assert (
        dest.netloc == "api.vault.chia.net"
        and dest.path == "/api/auth/oauth2/authorize"
    )
    host.q = parse_qs(dest.query)
    assert host.q["scope"] == [
        "wallet.read transfer.create" if hosted else "wallet.read"
    ] and host.q["code_challenge_method"] == ["S256"]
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


@pytest.mark.parametrize(
    "fault,outcome",
    [
        ("", "verified"),
        ("name", "changed"),
        ("present", "changed"),
        ("tip", "changed"),
        ("401", "refused"),
        ("wallet.sign", "sign_scope"),
        ("wallet.write", "write_scope"),
        ("denied", "refused"),
        ("lost", "uncertain"),
        ("bad-input", "input_refused"),
        ("partial", "uncertain"),
        ("autosubmit", "uncertain"),
        ("returned", "uncertain"),
        ("wrong", "uncertain"),
        ("signed", "uncertain"),
        ("other-id", "access"),
        ("other-text", "access"),
        ("other-proof", "mismatch"),
        ("withdrawn", "changed"),
    ],
)
async def test_request_once(h, monkeypatch, tmp_path, fault, outcome):  # noqa: F811
    simulation(h, monkeypatch)
    gate = tmp_path / "gate"
    monkeypatch.setattr(owner, "GATE", gate)
    query = oauth.graphql
    transport = oauth.transport
    calls = []
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=h.app), base_url=oauth.ORIGIN
    ) as b:
        with monkeypatch.context() as synthetic:
            synthetic.setattr(owner, "selected_reference", lambda ref: True)
            synthetic.setattr(owner, "armed", lambda item: False)
            page = await start(b, h, hosted=True)
        db = h.app.state.chia_cloud
        (item,) = db.owner_checks.values()
        ref = oauth.digest(item.reference).hex()
        assert "Request one signature" not in page
        request = {"review": "request"}

        async def submit():
            return await b.post(CHECK, headers=USER, data=request)

        assert (await submit()).status_code == 303 and not item.attempted
        assert (
            await b.post(
                CHECK, headers=USER, data=request | {"reference": item.reference}
            )
        ).status_code == 400
        assert (
            await b.post(CHECK, headers=USER, data=request | {"message": "outside"})
        ).status_code == 400
        gate.write_text(ref)
        gate.chmod(0o644)
        assert not owner.armed(replace(item, reference="different"))
        assert not owner.armed(replace(item, expires=time.monotonic() + 1))
        assert owner.armed(item) == (gate.stat().st_uid == 0)
        # Supply the trusted operator selection only inside this simulation.
        monkeypatch.setattr(
            owner,
            "armed",
            lambda c: c is item and not c.attempted and gate.read_text() == ref,
        )
        monkeypatch.setattr(
            owner,
            "selected_reference",
            lambda r: oauth.digest(r).hex() == gate.read_text(),
        )
        assert "Request one signature" in (await b.get(owner.PATH, headers=NAV)).text
        wid = item.vault.wallet
        text = item.message.encode("ascii").hex()
        sig = {
            "id": "SignatureRequest_fixture",
            "status": "AWAITING_REVIEW",
            "wallet": {"id": wid},
            "messageProof": None,
            "autoSubmit": False,
            "signMessageDetails": {"messages": ["0x" + text]},
        }

        async def read(token, doc, params):
            assert token == h.token
            if doc == oauth.LIST:
                if fault == "withdrawn":
                    gate.write_text("disabled")
                return {
                    "oAuthConsentedWallets": [
                        {
                            "id": wid,
                            "name": "other" if fault == "name" else "Original Vault",
                            "state": "READY",
                        }
                    ]
                }
            if doc == owner.REVIEW:
                assert params == {"id": wid, "after": item.after} and len(calls) == 1
                msg = item.message + (" " if fault == "other-proof" else "")
                result = sig | {"status": "SIGNED", "messageProof": fixture(msg)}
                if fault == "other-id":
                    result["id"] = "SignatureRequest_other"
                if fault == "other-text":
                    result["signMessageDetails"] = {"messages": [text + "00"]}
                return {
                    "wallet": {
                        "id": wid,
                        "state": "READY",
                        "transactions": {
                            "edges": [{"node": {"messageSignatureRequest": result}}]
                        },
                    }
                }
            return await query(token, doc, params)

        def respond(req):
            assert req.method == "POST" and str(req.url) == oauth.PROVIDER + "/graphql"
            assert (
                req.headers["authorization"] == "Bearer " + h.token
                and "cookie" not in req.headers
            )
            op = json.loads(req.content)
            assert op == {
                "query": owner.REQUEST,
                "variables": {"input": {"walletId": wid, "messages": ["0x" + text]}},
            }
            assert (
                "signVaultMessage(" in op["query"]
                and "signSignatureRequest" not in op["query"]
                and "submitSignatureRequest" not in op["query"]
            )
            calls.append(1)
            assert item.attempted and item.checking and len(calls) == 1
            if fault.startswith("wallet."):
                return httpx.Response(
                    403,
                    json={
                        "errors": [
                            {
                                "message": "suppressed detail",
                                "extensions": {
                                    "code": "FORBIDDEN",
                                    "requiredScope": fault,
                                },
                            }
                        ]
                    },
                )
            if fault == "401":
                return httpx.Response(401)
            if fault == "bad-input":
                return httpx.Response(
                    200,
                    json={
                        "errors": [
                            {
                                "path": ["signVaultMessage"],
                                "message": "Message signing is not enabled for this organization. suppressed detail",
                                "extensions": {"code": "BAD_USER_INPUT"},
                            }
                        ]
                    },
                )
            if fault == "lost":
                raise httpx.ReadTimeout("uncertain response")
            if fault in ("denied", "partial"):
                return httpx.Response(
                    200,
                    json={
                        "errors": [
                            {
                                "message": "suppressed detail",
                                "extensions": {
                                    "code": "FORBIDDEN"
                                    if fault == "denied"
                                    else "OTHER"
                                },
                            }
                        ]
                    },
                )
            result = sig | {"autoSubmit": fault == "autosubmit"}
            if fault == "returned":
                result["signMessageDetails"] = {"messages": [text, "ff"]}
            if fault == "wrong":
                result["wallet"] = {"id": "Wallet_other"}
            if fault == "signed":
                result["status"] = "SIGNED"
            return httpx.Response(
                200, json={"data": {"signVaultMessage": {"signatureRequest": result}}}
            )

        def route():
            if item.attempted and not calls:
                return httpx.AsyncClient(transport=httpx.MockTransport(respond))
            return transport()

        monkeypatch.setattr(oauth, "transport", route)
        monkeypatch.setattr(oauth, "graphql", read)
        h.fault = {"present": "pending-message", "tip": "tip"}.get(fault, "empty")
        assert all(
            r.status_code == 303
            for r in await asyncio.gather(*(submit() for _ in range(4)))
        )
        assert (await submit()).status_code == 303
        assert len(calls) == int(outcome != "changed")
        if item.request_id:
            prompt = (await b.get(owner.PATH, headers=NAV)).text
            assert (
                "Review the message in Chia" in prompt
                and "Request one signature" not in prompt
            )
            assert item.request_id not in prompt
            assert (await b.post(CHECK, headers=USER, data=VERIFY)).status_code == 303
        final = (await b.get(owner.PATH, headers=NAV)).text
        assert owner.RESULTS[outcome][0] in final
        if fault == "bad-input":
            assert "input hints feature disabled" in final
            assert "Chia accepted the token revocation" in final
            assert "revoke Transfer Create" in final
        if fault in ("wallet.sign", "wallet.write"):
            assert f"HTTP 403 · GraphQL · FORBIDDEN · permission {fault}" in final
        elif fault == "401":
            assert "HTTP 401 · HTTP · no error code · permission unspecified" in final
        elif fault == "denied":
            assert "HTTP 200 · GraphQL · FORBIDDEN · permission unspecified" in final
        elif fault == "lost":
            assert "No HTTP response · message request" in final
        elif outcome == "changed":
            assert "role='status'" not in final
        assert (
            "suppressed detail" not in final
            and item.reference not in final
            and "vaultsig1" not in final
        )
        assert h.revoked == 1 and not h.signed and not db.sessions


def requested_simulation(host, mp):
    """From an empty lookup to a custody signature after simulated owner review."""
    simulation(host, mp)
    host.fault = "empty"
    query = oauth.graphql
    transport = oauth.transport
    mp.setattr(owner, "selected_reference", lambda ref: True)
    host.requests = 0

    def row(item):
        return {
            "id": "SignatureRequest_browser",
            "status": "UNSIGNED",
            "wallet": {"id": host.v.wallet},
            "messageProof": None,
            "autoSubmit": False,
            "signMessageDetails": {"messages": [item.message.encode("ascii").hex()]},
        }

    async def browser_read(token, doc, variables):
        if doc == oauth.LIST:
            return {
                "oAuthConsentedWallets": [
                    {"id": host.v.wallet, "name": "Original Vault", "state": "READY"}
                ]
            }
        if doc == owner.REVIEW:
            (item,) = host.app.state.chia_cloud.owner_checks.values()
            assert (
                token == host.token
                and item.request_id
                and host.requests == 1
                and item.checking
            )
            signed = row(item) | {
                "status": "SIGNED",
                "messageProof": fixture(item.message),
            }
            return {
                "wallet": {
                    "id": host.v.wallet,
                    "state": "READY",
                    "transactions": {
                        "edges": [{"node": {"messageSignatureRequest": signed}}]
                    },
                }
            }
        return await query(token, doc, variables)

    def send(req):
        (item,) = host.app.state.chia_cloud.owner_checks.values()
        assert req.method == "POST" and str(req.url) == oauth.PROVIDER + "/graphql"
        assert json.loads(req.content) == {
            "query": owner.REQUEST,
            "variables": {
                "input": {
                    "walletId": host.v.wallet,
                    "messages": ["0x" + row(item)["signMessageDetails"]["messages"][0]],
                }
            },
        }
        host.requests += 1
        return httpx.Response(
            200, json={"data": {"signVaultMessage": {"signatureRequest": row(item)}}}
        )

    def route():
        if not host.requests and any(
            isinstance(c, owner.Challenge) and c.attempted
            for c in host.app.state.chia_cloud.owner_checks.values()
        ):
            return httpx.AsyncClient(transport=httpx.MockTransport(send))
        return transport()

    mp.setattr(oauth, "transport", route)
    mp.setattr(oauth, "graphql", browser_read)


def test_diagnostic():
    error = {
        "path": ["signVaultMessage"],
        "message": "private details with wallet.write <script> notAScope.no",
        "extensions": {
            "code": "INSUFFICIENT_SCOPE",
            "requiredScopes": ["wallet.sign", "private"],
            "permissionKey": {"private": 1},
        },
    }
    reply = {"errors": [error, None, {"extensions": {"code": ["FORBIDDEN"]}}]}
    assert (
        owner.diagnostic(200, reply)
        == "HTTP 200 · message request · INSUFFICIENT_SCOPE · permission wallet.sign · mentioned wallet.write"
    )
    error["path"].extend(["signatureRequest", "messageProof"])
    error["extensions"] = {"code": "private"}
    error["message"] = "<private>"
    assert (
        owner.diagnostic(200, reply)
        == "HTTP 200 · response field · unclassified · permission unspecified"
    )
    assert (
        owner.diagnostic(
            403,
            {},
            'Bearer error="insufficient_scope", scope="wallet.sign", account="private"',
        )
        == "HTTP 403 · HTTP · INSUFFICIENT_SCOPE · permission wallet.sign"
    )
    assert (
        owner.diagnostic(502, "private")
        == "HTTP 502 · HTTP · no error code · permission unspecified"
    )


@pytest.mark.parametrize(
    "fault",
    [
        "denied",
        "missing",
        "scope",
        "expired",
        "disabled",
        "changed",
        "offer",
        "reversed",
        "wrong-wallet",
    ],
)
async def test_operator_permit(h, monkeypatch, fault):  # noqa: F811
    simulation(h, monkeypatch)
    hosted = {"review": "hosted"}
    assert oauth.SCOPES["login"] == owner.PERMISSIONS == ("wallet.read",)
    assert "transfer.create" not in oauth.SCOPES["sols"]
    transport = httpx.ASGITransport(app=h.app)
    async with (
        httpx.AsyncClient(transport=transport, base_url=oauth.ORIGIN) as b,
        httpx.AsyncClient(transport=transport, base_url=oauth.ORIGIN) as outsider,
    ):
        assert (await b.post(START, headers=USER, data=hosted)).status_code == 403
        doc = await b.get(owner.PATH, headers=NAV)
        assert "transfer.create" not in doc.text
        db = h.app.state.chia_cloud
        (invite,) = db.owner_invites.values()
        assert invite.reference in doc.text
        assert (
            "HttpOnly" in doc.headers["set-cookie"]
            and "Secure" in doc.headers["set-cookie"]
        )
        monkeypatch.setattr(
            owner, "selected_reference", lambda ref: invite.reference == ref
        )
        assert "transfer.create" in (await b.get(owner.PATH, headers=NAV)).text
        assert (
            "transfer.create" not in (await outsider.get(owner.PATH, headers=NAV)).text
        )
        assert (
            await outsider.post(START, headers=USER, data=hosted)
        ).status_code == 403
        assert (
            await outsider.post(
                START, headers=USER, data=hosted | {"reference": invite.reference}
            )
        ).status_code == 400

        async def click():
            return await b.post(START, headers=USER, data=hosted)

        results = await asyncio.gather(*(click() for _ in range(8)))
        (r,) = [r for r in results if r.status_code == 303]
        assert all(r.status_code in (303, 403, 409) for r in results)
        assert (await click()).status_code == 409
        assert len(db.flows) == 1
        h.q = parse_qs(urlsplit(r.headers["location"]).query)
        assert h.q["scope"] == ["wallet.read transfer.create"]
        params = {"state": h.q["state"][0], "iss": oauth.ISSUER, "code": "fixture"}
        expected = "grant"
        if fault == "denied":
            params.pop("code")
            params["error"] = "access_denied"
            expected = "denied"
        elif fault == "disabled":
            monkeypatch.setattr(owner, "selected_reference", lambda ref: False)
            expected = "unavailable"
        elif fault in ("scope", "missing"):
            h.fault = fault
        elif fault == "wrong-wallet":
            original = oauth.graphql

            async def wrong(token, doc, params):
                if doc == oauth.LIST:
                    return {"oAuthConsentedWallets": [{"name": "Different"}]}
                return await original(token, doc, params)

            monkeypatch.setattr(oauth, "graphql", wrong)
            expected = "selection"
        else:
            send = h.send

            def revised(req):
                result = send(req)
                value = result.json()
                if fault == "expired":
                    value["expires_in"] = 0
                if fault == "changed":
                    value["scope"] = "wallet.read"
                if fault == "offer":
                    value["scope"] = "wallet.read offer.create offer.read"
                if fault == "reversed":
                    value["scope"] = "transfer.create wallet.read"
                return httpx.Response(200, json=value)

            monkeypatch.setattr(h, "send", revised)
        assert (await b.get(oauth.CALLBACK, params=params)).status_code == 303
        assert not db.flows and not db.sessions and not h.signed
        (item,) = db.owner_checks.values()
        if fault == "reversed":
            assert (
                isinstance(item, owner.Challenge) and owner.message_block(item) is None
            )
            assert (
                await b.post(CHECK, headers=USER, data={"review": "cancel"})
            ).status_code == 303
        else:
            assert item.outcome == expected
        assert h.revoked == h.tokens == int(fault not in ("denied", "disabled"))
        assert (await click()).headers["location"] == owner.PATH
        assert not db.flows
        assert "Review permissions" not in (await b.get(owner.PATH, headers=NAV)).text


@pytest.mark.parametrize(
    "sample,expected",
    [
        ("Feature not enabled for your organization", "feature disabled"),
        ("unsupported key type", "custody configuration"),
        ("Requires newer signer version", "signer compatibility"),
        ("Maximum 1024 bytes", "message size or count"),
        ("Invalid hex encoding", "message encoding"),
        ("Not supported for OAuth", "caller restriction"),
        ("This vault is not ready", "vault state"),
        ("Existing pending operation", "pending operation"),
        ("Wallet id missing", "wallet identifier"),
        ("private", "unspecified"),
    ],
)
def test_closed_input_diagnostics(sample, expected):
    raw = {
        "message": sample + " <script>private detail</script>",
        "extensions": {"code": "BAD_USER_INPUT", "raw": "secret field"},
        "path": ["signVaultMessage"],
    }
    value = {"errors": [raw]}
    status = owner.diagnostic(200, value)
    assert (
        expected in status
        and "private" not in status
        and "script" not in status
        and "secret" not in status
    )
    assert not owner.input_hint(
        value | {"data": {"signVaultMessage": {"signatureRequest": {}}}}
    )
    assert not owner.input_hint({"errors": [raw, raw]})
    assert not owner.input_hint(
        {"errors": [raw | {"path": ["signVaultMessage", "signatureRequest"]}]}
    )
    assert not owner.input_hint(
        {"errors": [raw | {"extensions": {"code": "FORBIDDEN"}}]}
    )
