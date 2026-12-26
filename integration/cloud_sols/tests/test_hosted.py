"""Two independent signatures in an offline SDK vault and a mocked Chia API."""

import os
from copy import deepcopy
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from chia_rs import AugSchemeMPL, G2Element
from test_compatibility import NAV, USER
from test_flow import h  # noqa: F401
from test_offer_control import sample, simulate
from test_owner import CHECK, START

from solslot_api.cloud_sols import oauth
from solslot_api.cloud_sols import offer_control as c
from solslot_api.cloud_sols import offer_inspection as lookup
from solslot_api.cloud_sols import owner_check as owner
from solslot_api.cloud_sols import signature_profile as sc


def vault_key(spend):
    # The SDK fixture uses a single PasskeyMemberPuzzleAssert in a delegated puzzle feeder.
    a = c.Program.from_bytes(bytes(spend.puzzle_reveal))
    for _ in range(4):
        a = list(a.uncurry()[1].as_iter())[-1]
    return c.owner_key(a.as_atom().hex())


def make(intent, fault=""):
    sk = AugSchemeMPL.key_gen(os.urandom(32))
    payload = os.urandom(32)
    condition = [50, bytes(sk.get_g1()), payload]
    if fault == "invalid-key":
        condition[1] = bytes(48)
    if fault == "short":
        condition[2] = payload[:-1]
    if fault == "zero":
        condition[2] = bytes(32)
    if fault == "unsafe":
        condition[0] = 49
    extra = [condition]
    if fault == "duplicate":
        extra.append(condition)
    if fault == "order":
        extra.append([52, 0])
    row, wire = sample(intent, fault, additional=extra)
    spends = c.decode(wire["bech32"])
    fund = spends[1].coin
    key = vault_key(spends[0]).hex()
    message = (
        c.program(row["vault"]["delegatedSpend"]["puzzle"]).get_tree_hash()
        + spends[0].coin.puzzle_hash
    )
    if fault == "new-payload":
        payload = os.urandom(32)
    if fault == "new-key":
        sk = AugSchemeMPL.key_gen(os.urandom(32))
    if fault in ("new-payload", "new-key", "changed-return", "old-witness"):
        _, other = sample(
            intent,
            "no-return" if fault == "changed-return" else "",
            additional=[
                [
                    50,
                    bytes(sk.get_g1()),
                    os.urandom(32) if fault == "old-witness" else payload,
                ]
            ],
        )
        new = c.decode(other["bech32"])
        spends = [new[0], spends[1]] if fault == "old-witness" else new
    if fault == "bad-bls":
        sk = AugSchemeMPL.key_gen(os.urandom(32))
    msg = (
        payload
        + (spends[0].coin.name() if fault == "wrong-coin" else fund.name())
        + (bytes(32) if fault == "wrong-network" else sc.MAINNET)
    )
    sig = G2Element() if fault == "absent" else AugSchemeMPL.sign(sk, msg)
    wire["bech32"] = c.Offer({}, c.WalletSpendBundle(spends, sig), {}).to_bech32()
    return row, wire, key, message.hex()


def simulate_hosted(host, mp, case="ok"):
    simulate(host, mp)
    previous = oauth.graphql
    saved = {}
    host.probes = []

    async def read(token, doc, variables):
        if doc not in (c.PENDING, c.READ, lookup.DETAIL, sc.MESSAGES, sc.CUSTODY):
            return await previous(token, doc, variables)
        (item,) = host.app.state.chia_cloud.owner_checks.values()
        assert token == host.token and host.requests == 1
        done = bool(item.offer.reviewed)
        if doc in (c.PENDING, c.READ):
            base = (await previous(token, doc, variables))["signatureRequest"]
            if doc == c.PENDING:
                assert not saved
                details, wire, key, message = make(item.offer.intent, case)
                saved.update(
                    details=deepcopy(details), offer=wire, key=key, msg=message
                )
                return {"signatureRequest": base | details}
            return {
                "signatureRequest": base
                | {"transaction": dict(base["transaction"], offer=saved["offer"])}
            }
        assert variables == {
            "id": item.vault.wallet if doc == sc.CUSTODY else item.request_id
        }
        host.probes.append((doc.split("(")[0], done))
        key = saved["key"]
        if (case == "rotate" and done) or (case == "mismatch" and doc == sc.CUSTODY):
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.hazmat.primitives.serialization import (
                Encoding,
                PublicFormat,
            )

            if "other" not in saved:
                saved["other"] = (
                    ec.generate_private_key(ec.SECP256R1())
                    .public_key()
                    .public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
                    .hex()
                )
            key = saved["other"]
        signer = {"curve": "SECP256R1", "publicKey": key}
        tx = {"id": item.offer.tx, "state": "SIGNED" if done else "UNSIGNED"}
        root = {
            "id": item.request_id,
            "wallet": {"id": item.vault.wallet},
            "transaction": tx,
            "status": "SUBMITTED" if done else "UNSIGNED",
        }
        if doc == lookup.DETAIL:
            tx.update(type="CREATE_OFFER", initiatingApplicationName="Solslot")
            detail = deepcopy(saved["details"])
            detail["offerDetails"]["assets"] = [
                {
                    "type": "OFFERED",
                    "amount": "2" if case == "amount" else "1",
                    "royalty": "0",
                    "asset": {"assetHash": None},
                }
            ]
            if case == "split":
                detail["splitDetails"] = {}
            if case == "foreign":
                tx["initiatingApplicationName"] = "other"
            if case == "offchain":
                detail["autoSubmit"] = True
            if case == "lost":
                raise httpx.ReadTimeout("offline")
            return {"signatureRequest": root | detail}
        if doc == sc.CUSTODY:
            keys = {
                "edges": [{"node": signer}],
                "pageInfo": {"hasNextPage": case == "truncated"},
            }
            if case == "multiple":
                keys["edges"] *= 2
            if case == "revoke" and done:
                raise oauth.GrantLost
            cfg = {"vaultLauncherId": item.vault.launcher.hex(), "custodyKeys": keys}
            return {
                "wallet": {
                    "id": item.vault.wallet,
                    "state": "READY",
                    "custodyConfig": {"vaultCustodyConfig": cfg},
                }
            }
        if case == "early":
            tx["state"] = "SIGNED"
        if case == "changed-state" and done:
            tx["state"] = "RE_ORG"
        if case == "swap-tx" and done:
            tx["id"] = "WalletTransaction_other"
        if case == "swap-id":
            root["id"] = "SignatureRequest_other"
        if case == "curve":
            signer["curve"] = "BLS12_381"
        msg = saved["msg"]
        if case == "wrong-message" or (done and case == "swap-message"):
            msg = os.urandom(64).hex()
        m = signer | {
            "message": msg,
            "signed": (done and case != "unsigned") or case == "premature",
        }
        return {
            "signatureRequest": root
            | {"messages": [m] * (2 if case == "unexpected" else 1)}
        }

    mp.setattr(oauth, "graphql", read)


@pytest.mark.parametrize(
    "case",
    [
        "ok",
        "invalid-key",
        "short",
        "zero",
        "unsafe",
        "duplicate",
        "order",
        "no-return",
        "fee",
        "change",
        "stale",
        "different",
        "amount",
        "foreign",
        "lost",
        "split",
        "offchain",
        "mismatch",
        "truncated",
        "multiple",
        "early",
        "wrong-message",
        "curve",
        "swap-id",
        "unexpected",
        "premature",
        "unsigned",
        "swap-message",
        "rotate",
        "swap-tx",
        "changed-state",
        "new-key",
        "new-payload",
        "wrong-coin",
        "wrong-network",
        "absent",
        "bad-bls",
        "old-witness",
        "changed-return",
        "revoke",
    ],
)
async def test_hosted(h, monkeypatch, case):  # noqa: F811
    simulate_hosted(h, monkeypatch, case)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=h.app), base_url=oauth.ORIGIN
    ) as b:

        async def post(value):
            return await b.post(CHECK, headers=USER, data={"review": value})

        async def page():
            return (await b.get(owner.PATH, headers=NAV)).text

        assert "Review offer permissions" in await page()
        r = await b.post(START, headers=USER, data={"review": "offer"})
        h.q = parse_qs(urlsplit(r.headers["location"]).query)
        await b.get(
            oauth.CALLBACK,
            params={"state": h.q["state"][0], "iss": oauth.ISSUER, "code": "fixture"},
        )
        assert "Request one offer for review" in await page()
        db = h.app.state.chia_cloud
        (item,) = db.owner_checks.values()
        await post("prepare-offer")
        await post("prepare-offer")
        finish = case in (
            "ok",
            "unsigned",
            "swap-message",
            "rotate",
            "swap-tx",
            "changed-state",
            "new-key",
            "new-payload",
            "wrong-coin",
            "wrong-network",
            "absent",
            "bad-bls",
            "old-witness",
            "changed-return",
            "revoke",
        )
        if finish:
            pending = await page()
            assert (
                "separate BLS signature" in pending
                and "Offer ready for owner review" in pending
            )
            assert item.offer.reviewed.binding is not None
            assert item.offer.reviewed.additional.payload.hex() not in pending
            item.retry = 0
            await post("check-offer")
        final = await page()
        expected = (
            "offer_verified"
            if case == "ok"
            else "offer_mismatch"
            if finish
            else "offer_review"
        )
        assert owner.RESULTS[expected][0] in final
        assert h.token not in final and "offer1" not in final
        assert (
            h.requests == 1
            and h.revoked == 1
            and not db.sessions
            and len(db.owner_checks) == 1
            and all(
                type(x) is owner.CheckResult and x.outcome == expected
                for x in db.owner_checks.values()
            )
            and not h.messages
        )
        if case == "ok":
            assert len(h.probes) == 5
