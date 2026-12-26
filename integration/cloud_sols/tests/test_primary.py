"""Offline provider and chain doubles. No account, network or payment required."""

import time

import pytest
from chia.types.blockchain_format.program import Program
from chia.util.bech32m import encode_puzzle_hash
from solslot_api.cloud_sols import login, market, oauth, offer_control, owner_check
from solslot_api.cloud_sols import vault as selected_vault
from test_flow import begin, h  # noqa: F401
from test_flow import test_checkout as run_checkout

from sdk import vault


def capture(host, mp, variant):
    real = oauth.graphql
    writes, reads = [], []

    async def query(token, doc, variables):
        if doc == market.MAKE:
            writes.append(variables["input"])
        data = await real(token, doc, variables)
        if doc == selected_vault.SELECT:
            rows = data["wallet"]["vaultAddresses"]
            if variant == "duplicate":
                rows.append(dict(rows[0]))
            elif variant == "secondary":
                rows[0]["index"] = 1
            elif variant == "malformed":
                rows[0]["index"] = False
            elif variant != "indexed":
                rows.clear()
        if doc == login.SINGLE_RECEIVER and variant == "unknown_type":
            data["wallet"]["addresses"]["edges"][0]["node"]["type"] = "UNKNOWN"
            reads.append(doc)
        if doc == login.UNINDEXED:
            reads.append(doc)
            row = data["wallet"]["address"]
            if variant == "unknown_type":
                row["type"] = "UNKNOWN"
            elif variant == "other_primary":
                other = bytes([11]) * 32
                row.update(
                    puzzleHash=other.hex(), address=encode_puzzle_hash(other, "xch")
                )
            elif variant == "network":
                row["address"] = encode_puzzle_hash(host.v.primary, "txch")
            elif variant == "consent_changed":
                host.names.clear()
        return data

    mp.setattr(oauth, "graphql", query)
    return reads, writes


@pytest.mark.parametrize("variant", ["indexed", "unindexed", "sole", "unknown_type"])
async def test_default_primary_checkout(h, monkeypatch, variant):  # noqa: F811
    reads, writes = capture(h, monkeypatch, variant)
    h.fault = variant
    await run_checkout(h, 0)
    assert bool(reads) == (variant != "indexed")
    if variant == "unknown_type":
        assert login.SINGLE_RECEIVER in reads
    (input_,) = writes
    assert "fromAddressIndex" not in input_
    assert input_["walletId"] == h.v.wallet and input_["fee"] == "0"
    assert input_["splitInputCoins"] is input_["autoSubmit"] is False


@pytest.mark.parametrize(
    "variant",
    [
        "other_primary",
        "network",
        "no-receiver",
        "wrong-wallet",
        "wrong-hash",
        "conflict",
        "ambiguous",
        "duplicate",
        "malformed",
        "secondary",
        "consent_changed",
        "tip",
    ],
)
async def test_fail_before_offer(h, monkeypatch, variant):  # noqa: F811
    ticket = await begin(h)
    reads, writes = capture(h, monkeypatch, variant)
    h.fault = variant
    request = await h.act("review", ticket=ticket)
    if variant in {"consent_changed", "wrong-wallet"}:
        assert request.json() == {"connected": False, "revoked": True}
        assert h.revoked == 1 and not h.app.state.chia_cloud.sessions
    else:
        assert request.status_code == 409
    assert not writes and not h.signed
    assert bool(reads) == (variant not in {"secondary", "duplicate", "malformed"})


async def test_no_retry_on_lost_reply(h, monkeypatch):  # noqa: F811
    _, writes = capture(h, monkeypatch, "unindexed")
    ticket = await begin(h)
    h.fault = "lost"
    for _ in range(2):
        assert (await h.act("review", ticket=ticket)).status_code == 409
    assert len(writes) == 1 and "fromAddressIndex" not in writes[0]


def test_guarded_owner_intent():
    v, _ = vault()
    check = owner_check.Challenge("", v, "", "", time.monotonic() + 600)
    intent = offer_control.Intent.make(check, bytes([7]) * 32)
    data = intent.variables(v.wallet)["input"]
    assert "fromAddressIndex" not in data
    assert data["walletId"] == v.wallet and data["fee"] == "0"
    assert data["autoSubmit"] is data["splitInputCoins"] is False
    assert data["offered"] == [{"amount": "1"}] and data["requested"] == []
    assert data["extraConditions"] == [
        bytes(Program.to([60, intent.challenge])).hex(),
        bytes(Program.to([63, intent.refund])).hex(),
    ]
