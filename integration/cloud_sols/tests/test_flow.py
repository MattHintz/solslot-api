import base64
import hashlib
import json
import secrets
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from chia.util.bech32m import encode_puzzle_hash
from chia_rs import Coin
from chia_rs.sized_ints import uint64
from sdk import make_offer, vault
from test_market import published_book

from solslot_api.cloud_sols import login, market, oauth
from solslot_api.cloud_sols import vault as vault_api
from solslot_api.cloud_sols.app import Runtime, create
from solslot_api.mainnet_sols_browser import SESSION as BINDING
from solslot_api.mainnet_sols_browser import TOKEN, SolsBrowser
from tests.test_sunnymeade_sols import setup

P = oauth.PREFIX
A = P + "/action"


class Host:
    def __init__(self, monkeypatch, app, book):
        self.v, self.c = vault()
        self.orders = app
        self.book = book
        self.reader = published_book(app)
        self.r = Runtime(self, self.reader.source)
        self.app = create(self.r, lambda req: True)
        self.names = [self.v.wallet]
        self.fault = ""
        self.tx = None
        self.revoked = self.signed = self.tokens = self.used = self.opened = 0
        self.token = secrets.token_urlsafe()
        self.browser = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app),
            base_url=oauth.ORIGIN,
            headers={"origin": oauth.ORIGIN},
        )
        monkeypatch.setattr(
            oauth,
            "transport",
            lambda: httpx.AsyncClient(transport=httpx.MockTransport(self.send)),
        )

    async def check(self):
        return 100

    async def get_coin_record_by_name(self, name):
        return await self.reader.chain.get_coin_record_by_name(name)

    async def tip(self, launcher):
        assert launcher == self.v.launcher
        if self.fault == "tip":
            return Coin(self.v.coin.name(), self.v.coin.puzzle_hash, uint64(1))
        return self.v.coin

    def send(self, req):
        assert (
            req.url.scheme == "https"
            and req.url.host == "api.vault.chia.net"
            and "cookie" not in req.headers
        )
        if req.url.path == "/token":
            data = parse_qs(req.content.decode())
            assert data["client_id"] == [oauth.CLIENT] and data["redirect_uri"] == [
                oauth.CALLBACK
            ]
            assert (
                base64.urlsafe_b64encode(
                    hashlib.sha256(data["code_verifier"][0].encode()).digest()
                )
                .rstrip(b"=")
                .decode()
                == self.q["code_challenge"][0]
            )
            self.tokens += 1
            return httpx.Response(
                200,
                json={
                    "access_token": self.token,
                    "token_type": "Bearer",
                    "scope": self.q["scope"][0]
                    + (" wallet.write" if self.fault == "scope" else ""),
                    "expires_in": 900,
                },
            )
        if req.url.path == "/revoke":
            self.revoked += 1
            return httpx.Response(200)
        assert (
            req.url.path == "/graphql"
            and req.headers["authorization"] == "Bearer " + self.token
        )
        op = json.loads(req.content)
        q, d = op["query"], op["variables"]
        v = self.v
        row = {
            "id": "SignatureRequest_local",
            "wallet": {"id": v.wallet},
            "status": "SUBMITTED",
            "autoSubmit": False,
        }
        if q == oauth.LIST:
            r = {
                "oAuthConsentedWallets": [
                    {"id": k, "state": "READY", "name": "Fixture"} for k in self.names
                ]
            }
        elif q == login.PRIMARY:
            assert d == {}
            rows = [
                {
                    "index": 0,
                    "address": encode_puzzle_hash(v.primary, "xch"),
                    "puzzleHash": v.primary.hex(),
                }
            ]
            if self.fault in (
                "standard",
                "empty",
                "unindexed",
                "wrong-kind",
                "wrong-hash",
                "wrong-wallet",
                "no-receiver",
                "conflict",
                "no-proof",
                "unknown",
                "sole",
                "ambiguous",
            ):
                rows = []
            if self.fault == "network":
                rows[0]["address"] = encode_puzzle_hash(v.primary, "txch")
            if self.fault == "offset":
                rows[0]["index"] = 1
            if self.fault == "duplicate":
                rows.append(rows[0])
            r = {
                "oAuthConsentedWallets": [
                    {
                        "id": k,
                        "name": "Fixture",
                        "state": "READY",
                        "vaultAddresses": rows,
                    }
                    for k in self.names
                ]
            }
        elif q in (login.UNINDEXED, login.SINGLE_RECEIVER):
            assert d["id"] == v.wallet
            assert "custodyConfig" not in q
            typ = {
                "standard": "P2_DELEGATED_OR_HIDDEN",
                "wrong-kind": "CLAWBACK_V2",
                "conflict": "UNKNOWN",
                "unknown": "UNKNOWN",
            }.get(self.fault, "P2_SINGLETON")
            extra = {
                "address": encode_puzzle_hash(v.primary, "xch"),
                "type": typ,
                "puzzleHash": "0x"
                + ("ba" * 32 if self.fault == "wrong-hash" else v.primary.hex()),
            }
            if self.fault == "no-proof":
                del extra["puzzleHash"]
            detail = {
                "id": "Wallet_wrong" if self.fault == "wrong-wallet" else v.wallet,
                "state": "READY",
                "hasReceiveAddress": self.fault != "no-receiver",
            }
            if q == login.UNINDEXED:
                detail["address"] = (
                    None if self.fault in ("empty", "sole", "ambiguous") else extra
                )
            else:
                if self.fault == "conflict":
                    extra["puzzleHash"] = "0x" + "11" * 32
                count = {"empty": 0, "ambiguous": 2}.get(self.fault, 1)
                detail["addresses"] = {
                    "totalCount": count,
                    "edges": [{"node": extra}] * count,
                }
            r = {"wallet": detail}
        elif q == vault_api.SELECT:
            prefix = "txch" if self.fault == "network" else "xch"
            r = {
                "wallet": {
                    "id": v.wallet,
                    "state": "READY",
                    "custodyConfig": {
                        "vaultCustodyConfig": {"vaultLauncherId": v.launcher.hex()}
                    },
                    "vaultAddresses": [
                        {
                            "index": 0,
                            "address": encode_puzzle_hash(v.primary, prefix),
                            "puzzleHash": v.primary.hex(),
                        }
                    ],
                }
            }
        elif q == market.BALANCE:
            r = {
                "wallet": {
                    "id": v.wallet,
                    "state": "READY",
                    "asset": {
                        "assetHash": d["asset"],
                        "spendableAmount": 0 if self.fault == "poor" else 900000,
                    },
                }
            }
        elif q == market.MAKE:
            self.signed += 1
            row["status"] = "AWAITING_REVIEW"
            row["transaction"] = {"id": "WalletTransaction_test"}
            (self.qoffer,) = [
                x for x in self.qs if x.offer(v, int(__import__("time").time())) == d
            ]
            if self.fault == "lost":
                raise httpx.ReadTimeout("unknown")
            if self.fault == "automatic":
                row["autoSubmit"] = True
            r = {
                "createOffer": {
                    "offer": None
                    if self.fault != "early"
                    else {"id": "WalletOffer_early"},
                    "signatureRequest": row,
                }
            }
        elif q == market.READ:
            if self.fault == "cancel":
                row["status"] = "CANCELLED"
            if self.fault == "other":
                row["wallet"]["id"] = "Wallet_wrong"
            wire = make_offer(self.qoffer, change=50, substitute=self.fault == "change")
            spent = {
                "0x" + c.name().hex(): c
                for c in market.external_inputs(market.parse_signed_order(wire))
            }

            async def find(name):
                return {
                    "coin": spent[name].to_json_dict(),
                    "confirmed_block_index": 10,
                    "spent_block_index": 0,
                    "spent": False,
                }

            self.orders.state.coinset.get_coin_record_by_name_primary = find
            row["transaction"] = {
                "id": "WalletTransaction_test"
                if self.fault != "wrong_tx"
                else "WalletTransaction_mismatch",
                "offer": {
                    "id": "WalletOffer_local",
                    "wallet": {"id": v.wallet},
                    "state": "OPEN",
                    "isCreator": True,
                    "isRequestOnly": False,
                    "bech32": wire,
                },
            }
            if self.fault == "waiting":
                row["transaction"]["offer"] = None
                row["status"] = "AWAITING_REVIEW"
            if self.fault == "signed":
                row["status"] = "SIGNED"
            if self.fault == "signed_pending":
                row["status"] = "SIGNED"
                row["transaction"]["offer"] = None
            if self.fault == "missing":
                row["transaction"]["offer"] = None
            if self.fault == "unlisted":
                row["transaction"]["offer"]["state"] = "CANCELLED"
            if self.fault == "other_creator":
                row["transaction"]["offer"]["isCreator"] = False
            if self.fault == "request_only":
                row["transaction"]["offer"]["isRequestOnly"] = True
            if self.fault == "unknown":
                row["status"] = "UNKNOWN"
            if self.fault == "wrong_offer":
                row["transaction"]["offer"]["id"] = "WalletOffer_wrong"
            r = {"signatureRequest": row}
        else:
            raise AssertionError()
        return httpx.Response(200, json={"data": r})

    async def login(self, intent="sols", wrong=False):
        b = self.browser
        start = await b.post(P + "/start?intent=" + intent, json={})
        assert start.status_code == 200, start.text
        url = urlsplit(start.json()["authorize"])
        assert (
            url.hostname == "api.vault.chia.net"
            and url.path == "/api/auth/oauth2/authorize"
        )
        self.q = parse_qs(url.query)
        assert self.q["scope"] == [" ".join(oauth.SCOPES[intent])]
        args = {
            "state": self.q["state"][0],
            "iss": oauth.ISSUER if not wrong else "https://wrong.invalid",
            "code": "fixture",
        }
        r = await b.get(oauth.CALLBACK, params=args)
        assert r.status_code == 303
        assert self.token not in str(r.headers)
        replay = await b.get(oauth.CALLBACK, params=args)
        assert replay.headers["location"].endswith("#chia-invalid")
        return r.headers["location"].split("#")[-1]

    async def act(self, action, **body):
        return await self.browser.post(A, json={"do": action, **body})


@pytest.fixture
async def h(monkeypatch, tmp_path):
    api, _now, book = await setup(tmp_path, monkeypatch)
    host = Host(monkeypatch, api, book)
    host.qs = await host.r.market.quotes()
    async with host.browser:
        yield host


async def begin(h, i=0):
    assert await h.login() == "chia-connected"
    assert set(h.q["scope"][0].split()) == {"offer.read", "wallet.read", "offer.create"}
    session = (await h.browser.get(P + "/session")).json()
    assert session["selected"] == h.v.wallet and session["intent"] == "sols"
    opts = (await h.act("quotes")).json()
    assert (
        len(opts["choices"]) == 3 and opts["address"] == session["account"]["address"]
    )
    return opts["choices"][i]["ticket"]


@pytest.mark.parametrize("idx", [0, 1, 2])
async def test_checkout(h, idx):
    ticket = await begin(h, idx)
    req = await h.act("review", ticket=ticket)
    assert req.json()["step"] == "review_in_chia"
    assert (await h.act("review", ticket=ticket)).status_code == 409
    result = (await h.act("check")).json()
    assert (
        result["step"] == "confirm_order"
        and not h.book.waiting()
        and "offer" not in result
    )
    assert (await h.act("release", ticket=ticket)).status_code == 409
    wire = (await h.act("release", ticket=result["ticket"])).json()
    assert wire["orderId"] == result["orderId"] and not h.book.waiting()
    assert (await h.act("release", ticket=result["ticket"])).status_code == 409
    assert h.signed == 1
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=SolsBrowser(h.orders)),
        base_url=oauth.ORIGIN,
        headers={"origin": oauth.ORIGIN, "sec-fetch-site": "same-origin"},
    ) as b:
        payload = {"generationId": oauth.GENERATION, "offer": wire["offer"]}
        status = await b.get("/sols/batches/status")
        assert status.json()["enabled"] and BINDING in b.cookies
        assert "no-store" in status.headers["cache-control"]
        denied = await b.post("/sols/batches/review", json=payload)
        assert denied.status_code == 403 and not h.book.waiting()
        assert denied.headers["X-Solslot-Http-Boundary"] == "xsrf-v1"
        b.headers["X-XSRF-TOKEN"] = b.cookies[TOKEN]
        review = (await b.post("/sols/batches/review", json=payload)).json()
        assert (
            review["identityRequired"] is False and review["orderId"] == wire["orderId"]
        )
        assert review["paymentAsset"] == result["asset"] == list(market.TOKENS)[idx]
        assert review["destinationAddress"] == result["address"]
        assert review["expiresAt"] == result["expires"]
        assert (
            review["paymentAmount"] == result["paid"]
            and review["solsAmount"] == result["sols"]
        )
        key = "0x" + secrets.token_hex(32)
        payload.update(
            destination=review["destination"],
            paymentAsset=result["asset"],
            receiptKey=key,
        )
        for _ in range(2):
            order = (await b.post("/sols/batches/orders", json=payload)).json()
            assert (
                order["stage"] == "WAITING_FOR_MATCH"
                and order["destinationInnerHash"] == "0x" + h.v.primary.hex()
            )
        assert len(h.book.waiting()) == 1
        await h.orders.state.generation_sols_observer.run_once()
        (match,) = h.book.catalog()["suggestedMatches"]
        assert (
            match["orderIds"] == [wire["orderId"]]
            and match["paymentAsset"] == result["asset"]
        )
        assert match["sourceCount"] == 1 and match["paymentAmount"] == result["paid"]
        assert (await h.browser.post(P + "/disconnect", json={})).json()["revoked"]
        for expected, receipt in ((404, "0x" + "11" * 32), (200, key)):
            response = await b.get(
                "/sols/batches/orders/" + wire["orderId"],
                headers={"X-Solslot-Order-Receipt": receipt},
            )
            assert response.status_code == expected


@pytest.mark.parametrize(
    "fault",
    [
        "tip",
        "other",
        "change",
        "cancel",
        "automatic",
        "lost",
        "poor",
        "revoked",
        "order_closed",
        "switched",
    ],
)
async def test_stop(h, fault):
    if fault == "poor":
        h.fault = fault
        assert await begin(h) is None
        return
    ticket = await begin(h)
    if fault in ("automatic", "lost", "tip", "revoked", "order_closed", "switched"):
        h.fault = fault
        if fault == "revoked":
            h.names = []
        if fault == "order_closed":
            h.book.save_catalog(h.book.catalog() | {"ready": False})
        if fault == "switched":
            ticket = "0" * 43
        r = await h.act("review", ticket=ticket)
        assert r.status_code == 409 or r.json() == {"connected": False, "revoked": True}
        if fault in ("automatic", "lost"):
            assert (await h.act("review", ticket=ticket)).status_code == 409
            assert h.signed == 1
        else:
            assert not h.signed
    else:
        assert (await h.act("review", ticket=ticket)).status_code == 200
        h.fault = fault
        r = await h.act("check")
        if fault == "cancel":
            assert r.json()["step"] == "cancelled"
        else:
            assert r.status_code == 409
    assert not h.book.waiting()


async def test_separate_grants(h, monkeypatch):
    other = Host(monkeypatch, h.orders, h.book)
    async with other.browser:
        # Both sessions use the same worker. An unrelated disconnect must leave this one active.
        other.browser = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=h.app),
            base_url=oauth.ORIGIN,
            headers={"origin": oauth.ORIGIN},
        )
        monkeypatch.setattr(
            oauth,
            "transport",
            lambda: httpx.AsyncClient(transport=httpx.MockTransport(h.send)),
        )
        await h.login()
        monkeypatch.setattr(
            oauth,
            "transport",
            lambda: httpx.AsyncClient(transport=httpx.MockTransport(other.send)),
        )
        async with other.browser:
            await other.login()
            assert (await other.browser.post(P + "/disconnect", json={})).json()[
                "revoked"
            ]
        monkeypatch.setattr(
            oauth,
            "transport",
            lambda: httpx.AsyncClient(transport=httpx.MockTransport(h.send)),
        )
        assert (await h.browser.get(P + "/session")).json()["connected"]


async def test_closed(h):
    for intent in ["private-id", "smartdeed", "wallet.sign"]:
        assert (
            await h.browser.post(P + "/start?intent=" + intent, json={})
        ).status_code == 400
    h.book.save_catalog(h.book.catalog() | {"ready": False})
    assert (await h.browser.get(P + "/availability")).json() == {"open": False}
    assert (await h.browser.post(P + "/start?intent=sols", json={})).status_code == 503
    assert (
        await h.browser.post(
            P + "/start?intent=sols",
            headers={"origin": "https://other.invalid"},
            json={},
        )
    ).status_code == 403
    assert not h.tokens and not h.signed


async def test_multivault(h):
    h.names.append("Wallet_other")
    await h.login()
    assert (await h.browser.get(P + "/session")).json()["selected"] is None
    assert (await h.act("quotes")).status_code == 409
    assert (await h.browser.post(P + "/select", json={"wallet": h.v.wallet})).json()[
        "selected"
    ] == h.v.wallet
    assert (await h.act("quotes")).json()["choices"]


async def test_issuer_callback_and_gate(h, monkeypatch):
    from solslot_api.cloud_sols.app import application

    monkeypatch.delenv("SOLSLOT_CNI_SOLS_GENERATION", raising=False)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application()), base_url=oauth.ORIGIN
    ) as client:
        assert (await client.get(P + "/session")).status_code == 404
    assert await h.login(wrong=True) == "chia-invalid"
    assert not h.tokens
    assert (await h.browser.get(P + "/session")).json() == {"connected": False}


async def test_receipt_not_released_if_market_closes(h):
    ticket = await begin(h)
    assert (await h.act("review", ticket=ticket)).status_code == 200
    step = (await h.act("check")).json()
    h.book.save_catalog(h.book.catalog() | {"ready": False})
    r = await h.act("release", ticket=step["ticket"])
    assert r.status_code == 409 and "offer" not in r.json() and not h.book.waiting()


async def test_separate_tickets(h):
    ticket = await begin(h)
    q = (await h.act("quotes")).json()
    assert (await h.act("review", ticket=ticket)).status_code == 409
    assert not h.signed
    assert (await h.act("review", ticket=q["choices"][2]["ticket"])).status_code == 200
    one = (await h.act("check")).json()
    two = (await h.act("check")).json()
    assert one["orderId"] == two["orderId"] and one["ticket"] != two["ticket"]
    assert (await h.act("release", ticket=one["ticket"])).status_code == 409
    h.fault = "tip"
    assert (await h.act("release", ticket=two["ticket"])).status_code == 409


async def test_no_store_and_cookie_scope(h):
    assert await h.login() == "chia-connected"
    response = await h.browser.get(P + "/session")
    assert "no-store" in response.headers["cache-control"]
    assert response.headers["referrer-policy"] == "no-referrer"
    assert h.token not in response.text and h.token not in str(response.headers)
    r = await h.browser.post(
        P + "/action", json={"do": "quotes"}, headers={"sec-fetch-site": "cross-site"}
    )
    assert r.status_code == 403


@pytest.mark.parametrize("fault", ["waiting", "early", "wrong_tx", "wrong_offer"])
async def test_offer_created_only_after_approval(h, fault):
    ticket = await begin(h)
    if fault == "early":
        h.fault = fault
        assert (await h.act("review", ticket=ticket)).status_code == 409
        return
    assert (await h.act("review", ticket=ticket)).json()["step"] == "review_in_chia"
    if fault == "wrong_offer":
        receipt = (await h.act("check")).json()
        h.fault = fault
        assert (await h.act("release", ticket=receipt["ticket"])).status_code == 409
    elif fault == "wrong_tx":
        h.fault = fault
        assert (await h.act("check")).status_code == 409
    else:
        h.fault = fault
        assert (await h.act("check")).json()["step"] == "review_in_chia"
        h.fault = ""
        assert (await h.act("check")).json()["step"] == "confirm_order"
    assert not h.book.waiting()


@pytest.mark.parametrize(
    "fault", ["missing", "unlisted", "other_creator", "request_only", "unknown"]
)
async def test_no_usable_maker_offer(h, fault):
    ticket = await begin(h)
    assert (await h.act("review", ticket=ticket)).json()["step"] == "review_in_chia"
    h.fault = fault
    result = await h.act("check")
    assert result.status_code == 409
    assert "offer1" not in result.text and not h.book.waiting()


async def test_signature_to_recorded_offer(h):
    ticket = await begin(h)
    assert (await h.act("review", ticket=ticket)).json()["step"] == "review_in_chia"
    h.fault = "signed_pending"
    assert (await h.act("check")).json()["step"] == "review_in_chia"
    h.fault = "signed"
    confirm = (await h.act("check")).json()
    assert confirm["step"] == "confirm_order" and "offer" not in confirm
    h.fault = ""
    result = (await h.act("release", ticket=confirm["ticket"])).json()
    assert result["step"] == "ready_to_list" and result["orderId"] == confirm["orderId"]
    assert not h.book.waiting() and h.signed == 1


async def test_login_without_market(h, monkeypatch):
    monkeypatch.setenv("SOLSLOT_CNI_LOGIN_GENERATION", oauth.GENERATION)
    app = login.application()
    h.book.save_catalog(h.book.catalog() | {"ready": False})
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        headers={"origin": oauth.ORIGIN},
        base_url=oauth.ORIGIN,
    ) as b:
        h.browser = b
        assert (await b.get(P + "/availability")).json() == {
            "network": "mainnet",
            "login": True,
            "open": False,
        }
        assert (await b.post(P + "/start?intent=sols", json={})).status_code == 400
        assert await h.login("login") == "chia-connected"
        assert h.q["scope"] == ["wallet.read"]
        s = (await b.get(P + "/session")).json()
        assert s["intent"] == "login" and s["connected"] and s["selected"] == h.v.wallet
        assert s["account"] == {"address": encode_puzzle_hash(h.v.primary, "xch")}
        assert (await h.act("quotes")).status_code == 404
        assert (await b.post(P + "/disconnect", json={})).json()["revoked"]
        assert (await b.get(P + "/session")).json() == {"connected": False}
        assert not h.signed and not h.book.waiting() and h.revoked == 1


async def test_login_scope_and_origin(h, monkeypatch):
    monkeypatch.setenv("SOLSLOT_CNI_LOGIN_GENERATION", oauth.GENERATION)
    h.fault = "scope"
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=login.application()),
        headers={"origin": oauth.ORIGIN},
        base_url=oauth.ORIGIN,
    ) as b:
        h.browser = b
        for origin in ("https://staging.solslot.com", "https://untrusted.invalid"):
            assert (
                await b.post(
                    P + "/start?intent=login", json={}, headers={"origin": origin}
                )
            ).status_code == 403
        assert await h.login("login") != "chia-connected"
        assert not (await b.get(P + "/session")).json()["connected"]
        assert h.revoked == 1 and not h.signed


@pytest.mark.parametrize(
    "fault",
    [
        "offset",
        "standard",
        "unindexed",
        "network",
        "empty",
        "duplicate",
        "grant-change",
        "wrong-kind",
        "wrong-hash",
        "wrong-wallet",
        "no-receiver",
        "conflict",
        "no-proof",
        "unknown",
        "sole",
        "ambiguous",
    ],
)
async def test_login_real_address_variants(h, monkeypatch, fault):
    monkeypatch.setenv("SOLSLOT_CNI_LOGIN_GENERATION", oauth.GENERATION)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=login.application()),
        headers={"origin": oauth.ORIGIN},
        base_url=oauth.ORIGIN,
    ) as b:
        h.browser = b
        assert await h.login("login") == "chia-connected"
        h.fault = fault
        if fault == "grant-change":
            h.names.append("Wallet_other")
        result = await b.get(P + "/session")
        if fault in ("offset", "standard", "unindexed", "unknown", "sole"):
            assert result.status_code == 200
            assert result.json()["account"] == {
                "address": encode_puzzle_hash(h.v.primary, "xch")
            }
        else:
            assert result.status_code == (
                401 if fault in ("grant-change", "wrong-wallet") else 503
            )
            assert result.json() == {"connected": False}
            assert h.revoked == 1
            assert (await b.post(P + "/start?intent=login", json={})).status_code == 200
        assert not h.signed and not h.book.waiting()


async def test_readonly_fresh_selection(h, monkeypatch):
    monkeypatch.setenv("SOLSLOT_CNI_LOGIN_GENERATION", oauth.GENERATION)
    h.names.append("Wallet_other")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=login.application()),
        headers={"origin": oauth.ORIGIN},
        base_url=oauth.ORIGIN,
    ) as b:
        h.browser = b
        assert await h.login("login") == "chia-connected"
        initial = (await b.get(P + "/session")).json()
        assert (
            initial["connected"]
            and not initial["selected"]
            and initial["account"] is None
        )
        assert "address" not in str(initial["wallets"])
        chosen = (await b.post(P + "/select", json={"wallet": h.v.wallet})).json()
        assert chosen["selected"] == h.v.wallet
        assert chosen["account"] == {"address": encode_puzzle_hash(h.v.primary, "xch")}
        assert not h.signed and not h.book.waiting()


def test_login_read_failures_do_not_log_provider_data(monkeypatch):
    syslog = pytest.importorskip("syslog")
    monkeypatch.setenv("INVOCATION_ID", "test")
    events = []
    monkeypatch.setattr(syslog, "syslog", lambda _, msg: events.append(msg))
    with pytest.raises(oauth.Unavailable), login.checking(login.ReadStage.MAINNET):
        raise oauth.Unavailable("sensitive provider body and address")
    assert events == ["solslot-login-read address_format invalid"]
