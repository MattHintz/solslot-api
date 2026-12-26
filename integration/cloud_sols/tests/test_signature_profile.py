"""Synthetic SDK spend exercises the same read-only state as Chrome."""

from hashlib import sha256

import pytest
from chia.wallet.puzzles.p2_delegated_puzzle_or_hidden_puzzle import (
    DEFAULT_HIDDEN_PUZZLE_HASH,
    calculate_synthetic_public_key,
)
from chia_rs import G1Element
from test_inspection import example
from test_offer_control import sample

from solslot_api.cloud_sols import oauth, owner_check
from solslot_api.cloud_sols import offer_control as control
from solslot_api.cloud_sols import offer_inspection as inspect
from solslot_api.cloud_sols import signature_profile as sc

KEY = G1Element.generator()
PK = bytes(KEY)
MESSAGE = b"untrusted test string"
REQ = "SignatureRequest_fixture"
TX = "WalletTransaction_fixture"


@pytest.mark.parametrize(
    "case,expected",
    [
        ("missing", "funding key absent"),
        ("empty", "payload empty (0 bytes)"),
        ("challenge", "payload challenge"),
        ("coin", "payload funding coin ID"),
        ("constant", "payload zero hash"),
        ("repeated", "2 funding signature condition(s)"),
        ("invalid", "structure unconfirmed"),
        ("wrong", "different message pending"),
        ("raw", "raw payload pending"),
        ("full", "full message pending"),
        ("complete", "full message signed"),
        ("passkey", "WEBAUTHN vault puzzle digest pending"),
        ("key", "matches active BLS"),
        ("synthetic", "matches synthetic active BLS"),
        ("roster", "active custody unavailable"),
        ("closed", "signing data unavailable"),
        ("loss", "signing data access refused"),
        ("unavailable", "signing data unavailable"),
        ("roster_refused", "active custody access refused"),
        ("wrong_wallet", "signing data unavailable"),
        ("missing_return", "return assertion missing"),
        ("bad_output", "change destination"),
    ],
)
async def test_case(case, expected, monkeypatch):
    v, intent, _ = example()
    fund = control.Coin(bytes([1]) * 32, v.primary, control.uint64(987))
    key = (
        bytes(calculate_synthetic_public_key(KEY, DEFAULT_HIDDEN_PUZZLE_HASH))
        if case == "synthetic"
        else PK
    )
    msg = {
        "constant": bytes(32),
        "empty": b"",
        "challenge": intent.challenge,
        "coin": fund.name(),
    }.get(case, MESSAGE)
    extra = [[50, key if case != "invalid" else bytes(48), msg]] * (
        2 if case == "repeated" else 1
    )
    fault = {"missing_return": "no-return", "bad_output": "change"}.get(case, "")
    row, _ = sample(intent, fault, additional=extra)
    with pytest.raises(ValueError):
        control.proposal(v, intent, row)
    tx = {
        "id": TX,
        "state": "UNSIGNED",
        "type": "CREATE_OFFER",
        "initiatingApplicationName": "Solslot",
    }
    row.update(id=REQ, status="UNSIGNED", transaction=tx, wallet={"id": v.wallet})
    row["offerDetails"]["assets"] = [
        {"type": "OFFERED", "amount": "1", "royalty": "0", "asset": {"assetHash": None}}
    ]
    start = intent.expires - 536
    seen = []

    async def query(token, doc, args):
        assert (
            doc.startswith("query ") and token == "synthetic" and "mutation" not in doc
        )
        seen.append(doc)
        if doc == inspect.FIND:
            node = tx | {
                "createdAt": owner_check.utc(start + 2),
                "signatureRequest": {"id": REQ},
            }
            return {
                "wallet": {
                    "id": v.wallet,
                    "state": "READY",
                    "transactions": {
                        "edges": [{"node": node}],
                        "pageInfo": {"hasNextPage": False},
                    },
                }
            }
        if doc == inspect.DETAIL:
            return {"signatureRequest": row}
        if doc == sc.MESSAGES:
            assert args == {"id": REQ}
            if case == "loss":
                raise oauth.GrantLost
            if case == "unavailable":
                raise oauth.Unavailable
            payload = msg + fund.name() + sc.MAINNET
            if case == "raw":
                payload = msg
            if case == "wrong":
                payload = b"other"
            items = [
                {
                    "curve": "BLS12_381",
                    "publicKey": "0x" + key.hex(),
                    "message": payload.hex(),
                    "signed": case == "complete",
                }
            ]
            if case == "missing":
                items = []
            if case == "passkey":
                vh = control.program(
                    row["vault"]["delegatedSpend"]["puzzle"]
                ).get_tree_hash()
                items = [
                    {
                        "curve": "WEBAUTHN",
                        "publicKey": "01" * 33,
                        "message": sha256(vh + v.coin.puzzle_hash).hexdigest(),
                        "signed": False,
                    }
                ]
            return {
                "signatureRequest": {
                    "id": REQ,
                    "wallet": {"id": "other" if case == "wrong_wallet" else v.wallet},
                    "transaction": {"id": TX, "state": "UNSIGNED"},
                    "status": "SIGNED" if case == "closed" else "UNSIGNED",
                    "messages": items,
                }
            }
        assert doc == sc.CUSTODY and args == {"id": v.wallet} and "recovery" not in doc
        if case == "roster_refused":
            raise oauth.GrantLost
        custody = {
            "vaultLauncherId": v.launcher.hex(),
            "custodyKeys": {
                "pageInfo": {"hasNextPage": case == "roster"},
                "edges": [{"node": {"curve": "BLS12_381", "publicKey": PK.hex()}}],
            },
        }
        return {
            "wallet": {
                "id": v.wallet,
                "state": "READY",
                "custodyConfig": {"vaultCustodyConfig": custody},
            }
        }

    monkeypatch.setattr(oauth, "graphql", query)
    output = await inspect.inspect("synthetic", v, start, start + 15, intent.expires)
    assert expected in output
    for private in (
        REQ,
        TX,
        v.wallet,
        v.launcher.hex(),
        MESSAGE.hex(),
        MESSAGE.decode(),
        PK.hex(),
        key.hex(),
        fund.name().hex(),
    ):
        assert private not in output
    assert len(seen) == (
        2
        if case in ("invalid", "missing_return", "bad_output")
        else 3
        if case == "loss"
        else 4
    )


@pytest.mark.parametrize(
    "condition",
    [
        [49, PK, b""],
        [50, PK],
        [50, PK, b"", b"extra"],
        [50, PK, bytes(1025)],
        [50, bytes(G1Element()), b""],
        [50, b"", b""],
    ],
)
def test_invalid(condition):
    v, _, _ = example()
    with pytest.raises(sc.FAIL):
        sc.signing_pair(v.coin, sc.P(condition))
