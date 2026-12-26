import os
import time
from pathlib import Path

import pytest
from sdk import vault
from test_flow import h  # noqa: F401
from test_offer_control import sample

from solslot_api.cloud_sols import oauth, owner_check
from solslot_api.cloud_sols import offer_control as c
from solslot_api.cloud_sols import offer_inspection as inspect


def example(fault=""):
    v, _ = vault()
    check = owner_check.Challenge("", v, "", "", time.monotonic() + 600)
    intent = c.Intent.make(check, bytes([2]) * 32)
    row, _ = sample(intent, fault)
    return v, intent, row


def test_schema():
    if not os.environ.get("READBACK_SCHEMA"):
        pytest.skip(
            "Optional offline schema snapshot. CI uses integration/cloud_sols/schema.py"
        )
    from graphql import build_schema, parse, validate

    schema = build_schema(Path(os.environ["READBACK_SCHEMA"]).read_text())
    for doc in (
        inspect.FIND,
        inspect.DETAIL,
        inspect.RECEIPT,
        inspect.signature_profile.MESSAGES,
        inspect.signature_profile.CUSTODY,
    ):
        assert "mutation" not in doc
        assert not validate(schema, parse(doc))


@pytest.mark.parametrize(
    "fault,text",
    [
        ("", "shape consistent"),
        ("no-return", "return assertion"),
        ("fee", "change destination"),
        ("change", "change destination"),
        ("no-expiry", "on-chain expiry"),
        ("stale", "on-chain expiry"),
        ("different", "return not bound"),
    ],
)
def test_coin_conditions(fault, text):
    v, intent, row = example(fault)
    found = inspect.describe(v, row, intent.expires)
    assert text in found, found
    if fault:
        with pytest.raises(ValueError):
            c.proposal(v, intent, row)
    else:
        assert c.proposal(v, intent, row)
        # A self-consistent transaction cannot recover the original independent challenge.
        other = c.Intent.make(
            owner_check.Challenge("", v, "", "", time.monotonic() + 600),
            bytes([9]) * 32,
        )
        with pytest.raises(ValueError):
            c.proposal(v, other, row)


@pytest.mark.parametrize(
    "fault,expected",
    [
        ("auto", "settings"),
        ("fee", "fee"),
        ("expiry", "expiry format"),
        ("earlier", "expiry earlier"),
        ("later", "expiry later"),
        ("current", "current vault coin"),
        ("nfts", "NFT list"),
        ("launcher", "launcher"),
        ("custody", "custody hash"),
        ("nested", "nested custody"),
        ("count", "spend count"),
        ("puzzle", "input puzzle"),
        ("amount", "coin encoding"),
        ("blob", "funding solution"),
        ("control", "vault delegated puzzle"),
        ("shape", "vault delegated effects"),
    ],
)
def test_shape_errors(fault, expected):
    v, intent, row = example()
    spend = row["coinSpends"][0]
    bad = "untrusted-content"
    if fault == "auto":
        row["autoSubmit"] = True
    if fault == "fee":
        row["offerDetails"]["fee"] = "1"
    if fault == "expiry":
        row["offerDetails"]["expiresAt"] = "invalid"
    if fault in ("earlier", "later"):
        row["offerDetails"]["expiresAt"] = owner_check.utc(
            intent.expires + (1 if fault == "later" else -1)
        )
    if fault == "current":
        row["vault"]["coinId"] = "02" * 32
    if fault == "nfts":
        row["offerDetails"]["nfts"] = [{}]
    if fault == "launcher":
        row["vault"]["launcherId"] = "01" * 32
    if fault == "custody":
        row["vault"]["custodyHash"] = "01" * 32
    if fault == "nested":
        row["vault"]["controlledVaults"] = [{}]
    if fault == "count":
        row["coinSpends"] = []
    if fault == "puzzle":
        spend["puzzleReveal"] = bad
    if fault == "amount":
        spend["coin"]["amount"] = 0
    if fault == "blob":
        spend["solution"] = bad
    if fault == "control":
        row["vault"]["delegatedSpend"]["solution"] = bad
    if fault == "shape":
        row["vault"]["delegatedSpend"]["puzzle"] = "01"
    out = inspect.describe(v, row, intent.expires)
    assert bad not in out and expected in out
    with pytest.raises((*inspect.FAULTS,)):
        c.proposal(v, intent, row)


@pytest.mark.parametrize(
    "fault",
    [
        "ok",
        "unavailable",
        "changed",
        "outside",
        "duplicate",
        "wrong_app",
        "empty",
        "no_link",
        "signed",
        "wrong_asset",
        "other_tx",
        "other_wallet",
        "no_access",
    ],
)
async def test_receive_existing_only(monkeypatch, fault):
    v, intent, row = example()
    start = intent.expires - 539
    tx = {
        "id": "WalletTransaction_test",
        "state": "UNSIGNED",
        "type": "CREATE_OFFER",
        "initiatingApplicationName": "Solslot",
    }
    req = "SignatureRequest_test"
    row.update(
        id=req, wallet={"id": v.wallet}, status="UNSIGNED", transaction=tx.copy()
    )
    row["offerDetails"]["assets"] = [
        {"amount": "1", "royalty": 0, "type": "OFFERED", "asset": {"assetHash": None}}
    ]
    node = tx | {
        "createdAt": owner_check.utc(start + 2),
        "signatureRequest": {"id": req},
    }
    if fault == "no_link":
        node["signatureRequest"] = None
    if fault == "outside":
        node["createdAt"] = owner_check.utc(start - 1)
    if fault == "wrong_app":
        node["initiatingApplicationName"] = "other"
    if fault == "signed":
        row["status"] = "SIGNED"
    if fault == "other_tx":
        row["transaction"]["id"] = "WalletTransaction_other"
    if fault == "other_wallet":
        row["wallet"]["id"] = "Wallet_other"
    if fault == "wrong_asset":
        row["offerDetails"]["assets"][0]["asset"]["assetHash"] = "01" * 32
    calls = []

    async def query(token, doc, variables):
        calls.append(doc)
        assert doc.startswith("query ") and token == "synthetic"
        if fault == "no_access":
            raise oauth.GrantLost
        if doc == inspect.FIND:
            assert variables == {"id": v.wallet, "after": owner_check.utc(start)}
            return {
                "wallet": {
                    "id": v.wallet,
                    "state": "PENDING" if fault == "changed" else "READY",
                    "transactions": {
                        "pageInfo": {"hasNextPage": False},
                        "edges": [{"node": node}]
                        * (2 if fault == "duplicate" else 0 if fault == "empty" else 1),
                    },
                }
            }
        assert doc == inspect.DETAIL and variables == {"id": req}
        if fault == "unavailable":
            raise oauth.Unavailable()
        return {"signatureRequest": row}

    monkeypatch.setattr(oauth, "graphql", query)
    text = await inspect.inspect("synthetic", v, start, start + 15, intent.expires)
    assert len(calls) == (
        1
        if fault
        in (
            "no_access",
            "changed",
            "wrong_app",
            "outside",
            "duplicate",
            "empty",
            "no_link",
        )
        else 2
    )
    assert ("shape consistent" in text) == (fault == "ok")
    assert all(
        item not in text
        for item in [v.wallet, req, tx["id"], v.launcher.hex(), "synthetic"]
    )


@pytest.mark.parametrize(
    "variant",
    [
        "wallet",
        "offers",
        "no_access",
        "lost_selection",
        "no_invite",
        "withdrawn",
        "multiple",
    ],
)
async def test_read_only_route(h, monkeypatch, variant):  # noqa: F811
    from urllib.parse import parse_qs, urlsplit

    import httpx
    from test_compatibility import NAV, USER
    from test_owner import START, simulation

    simulation(h, monkeypatch)
    clock = int(time.time())
    scopes = inspect.READ_OFFERS if variant == "offers" else inspect.READ
    spec = inspect.Window(clock - 120, clock - 109, clock + 410, clock + 550, scopes)

    def visible(reference):
        return (
            spec
            if reference and h.fault != "withdrawn" and variant != "no_invite"
            else None
        )

    monkeypatch.setattr(inspect, "window", visible)
    queries = []

    async def diagnose(token, v, a, b, x):
        assert (
            v == h.v
            and token == h.token
            and (a, b, x) == (spec.after, spec.before, spec.expiry)
        )
        queries.append(1)
        if variant == "lost_selection":
            h.fault = "withdrawn"
        if variant == "no_access":
            raise oauth.GrantLost
        return "synthetic result"

    monkeypatch.setattr(inspect, "inspect", diagnose)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=h.app), base_url=oauth.ORIGIN
    ) as browser:

        async def page():
            return (await browser.get(owner_check.PATH, headers=NAV)).text

        first = await page()
        assert ("Inspect one unsigned request" in first) == (variant != "no_invite")
        res = await browser.post(START, headers=USER, data={"review": "inspection"})
        if variant == "no_invite":
            assert res.status_code == 403 and not h.tokens
            return
        assert res.status_code == 303
        h.q = parse_qs(urlsplit(res.headers["location"]).query)
        assert h.q["scope"] == [" ".join(scopes)]
        if variant in ("withdrawn", "multiple"):
            h.fault = variant
        params = {"state": h.q["state"][0], "iss": oauth.ISSUER, "code": "fixture"}
        ret = await browser.get(oauth.CALLBACK, params=params)
        assert ret.status_code == 303
        output = await page()
        assert ("synthetic result" in output) == (variant in ("wallet", "offers"))
        assert (
            "Request one" not in output
            and h.token not in output
            and h.v.wallet not in output
        )
        assert h.revoked == h.tokens and not h.signed and not h.messages
        assert h.revoked == (0 if variant == "withdrawn" else 1)
        assert len(queries) == int(variant not in ("multiple", "withdrawn"))
        assert not h.app.state.chia_cloud.sessions
        assert not any(
            isinstance(item, owner_check.Challenge)
            for item in h.app.state.chia_cloud.owner_checks.values()
        )
        attempts = len(queries)
        await browser.get(oauth.CALLBACK, params=params)
        assert len(queries) == attempts


@pytest.mark.parametrize(
    "mode",
    [
        "wallet",
        "offers",
        "offer.create",
        "not-selected",
        "not-root",
        "stale",
        "wide",
        "overlong",
        "unsigned",
        "writable",
        "symlink",
        "indefinite",
    ],
)
def test_operator_window(monkeypatch, mode):
    from types import SimpleNamespace

    now = int(time.time())
    reference = "synthetic"
    meta = SimpleNamespace(
        st_uid=int(mode == "not-root"),
        st_mode=0o120777
        if mode == "symlink"
        else 0o100666
        if mode == "writable"
        else 0o100644,
        st_size=112,
    )
    digest = oauth.digest(reference if mode != "not-selected" else "unselected").hex()
    begin = now - 120
    cutoff = (
        now - 1
        if mode == "stale"
        else now + 3600
        if mode == "indefinite"
        else now + 300
    )
    text = " ".join(
        map(
            str,
            [
                digest,
                begin,
                begin + (31 if mode == "wide" else 15),
                begin + (541 if mode == "overlong" else 525),
                cutoff,
                mode if mode in ("offers", "offer.create", "unsigned") else "wallet",
            ],
        )
    )
    monkeypatch.setattr(
        inspect,
        "GATE",
        SimpleNamespace(lstat=lambda: meta, read_text=lambda **kw: text),
    )
    assert inspect.window(None) is None
    grant = inspect.window(reference)
    if mode in ("wallet", "offers"):
        assert grant.scopes == (
            ("wallet.read",) if mode == "wallet" else ("wallet.read", "offer.read")
        )
    else:
        assert grant is None


def simulate_inspection(host, monkeypatch, offers):
    from test_owner import simulation

    simulation(host, monkeypatch)
    old = oauth.graphql
    stamp = int(time.time())
    spec = inspect.Window(
        stamp - 600,
        stamp - 585,
        stamp - 80,
        stamp + 420,
        inspect.READ_OFFERS if offers else inspect.READ,
        receipt=not offers,
    )
    monkeypatch.setattr(inspect, "window", lambda ref: spec if ref else None)
    tx = {
        "id": "WalletTransaction_test",
        "type": "CREATE_OFFER",
        "state": "UNSIGNED",
        "initiatingApplicationName": "Solslot",
    }
    rid = "SignatureRequest_test"
    intent = c.Intent(
        spec.expiry, c.bytes32(bytes([3]) * 32), c.bytes32(bytes([4]) * 32)
    )
    row, _ = sample(intent, "no-return")
    row.update(id=rid, wallet={"id": host.v.wallet}, status="UNSIGNED", transaction=tx)
    row["offerDetails"]["assets"] = [
        {"amount": "1", "royalty": "0", "type": "OFFERED", "asset": {"assetHash": None}}
    ]
    reads = []

    async def query(token, doc, variables):
        assert token == host.token and "mutation" not in doc
        if doc == inspect.FIND:
            assert variables == {
                "id": host.v.wallet,
                "after": owner_check.utc(spec.after),
            }
            reads.append("window")
            node = tx | {
                "createdAt": owner_check.utc(spec.after + 4),
                "signatureRequest": {"id": rid},
            }
            return {
                "wallet": {
                    "id": host.v.wallet,
                    "state": "READY",
                    "transactions": {
                        "edges": [{"node": node}],
                        "pageInfo": {"hasNextPage": False},
                    },
                }
            }
        if doc == inspect.RECEIPT:
            assert not offers and variables == {"id": rid}
            reads.append("detail")
            tx["signatureProgress"] = {"signedCount": 0, "requiredCount": 1}
            return {"signatureRequest": row | {"messages": [{"signed": False}]}}
        if doc == inspect.DETAIL:
            assert variables == {"id": rid}
            reads.append("detail")
            return {"signatureRequest": row}
        return await old(token, doc, variables)

    monkeypatch.setattr(oauth, "graphql", query)
    return reads
