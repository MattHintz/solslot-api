"""Network-disabled integration tests. No real signer or account."""

import os
from dataclasses import replace

import pytest
from chia_rs import AugSchemeMPL, G1Element, G2Element
from test_inspection import example
from test_offer_control import sample

from solslot_api.cloud_sols import offer_control as c
from solslot_api.cloud_sols.signature_profile import signing_pair
from solslot_api.cloud_sols.vault import MAINNET


def prepare(msg):
    v, intent, _ = example()
    fund = c.Coin(bytes([1]) * 32, v.primary, c.uint64(987))
    sk = AugSchemeMPL.key_gen(os.urandom(32))
    pin = c.ExpectedFundingSignature(fund, bytes(sk.get_g1()), msg, 6)
    row, offer = sample(intent, additional=[pin.condition()])
    spends = c.decode(offer["bech32"])
    assert len(spends) == 2
    _, _, full = signing_pair(fund, c.P(pin.condition()))
    assert full == msg + fund.name() + MAINNET
    return v, intent, fund, sk, pin, row, offer, spends, full


def encoded(spends, sig):
    return c.Offer({}, c.WalletSpendBundle(spends, sig), {}).to_bech32()


@pytest.mark.parametrize("msg", [b"", b"test only", bytes(32)])
def test_exact(msg):
    v, intent, _, sk, pin, row, offer, spends, full = prepare(msg)
    with pytest.raises(ValueError):
        c.proposal(v, intent, row)
    review = c.proposal(v, intent, row, additional=pin)
    sig = AugSchemeMPL.sign(sk, full)
    real = offer | {"bech32": encoded(spends, sig)}
    with pytest.raises(ValueError):
        c.decode(real["bech32"])
    assert c.signed(v, intent, review, real) is None


@pytest.mark.parametrize(
    "fault",
    [
        "key",
        "payload",
        "funding",
        "duplicate",
        "unsafe",
        "extra",
        "position",
        "missing",
        "fee",
        "no-return",
        "stale",
        "different",
        "change",
        "auto",
        "vault",
        "nested",
        "expiry",
        "split",
        "custody",
        "outsider",
    ],
)
def test_proposal(fault):
    v, intent, fund, _, pin, row, _, _, _ = prepare(b"")
    other = AugSchemeMPL.key_gen(os.urandom(32))
    extra = pin.condition()
    terms = [extra]
    if fault == "key":
        extra[1] = bytes(other.get_g1())
    if fault == "payload":
        extra[2] = b"changed"
    if fault == "funding":
        pin = replace(pin, coin=c.Coin(bytes(32), fund.puzzle_hash, fund.amount))
    if fault == "duplicate":
        terms.append(extra)
    if fault == "unsafe":
        extra[0] = 49
    if fault == "extra":
        terms.append([51, v.primary, 1])
    if fault == "position":
        pin = replace(pin, position=5)
    if fault == "missing":
        terms = []
    row, _ = sample(intent, fault, additional=terms)
    if fault == "auto":
        row["autoSubmit"] = True
    if fault == "split":
        row["splitDetails"] = {}
    if fault == "vault":
        row["vault"]["coinId"] = "02" * 32
    if fault == "nested":
        row["vault"]["controlledVaults"] = [{}]
    if fault == "expiry":
        row["offerDetails"]["expiresAt"] = "invalid"
    if fault == "custody":
        row["vault"]["custodyHash"] = "03" * 32
    if fault == "outsider":
        pin = object()
    with pytest.raises(ValueError):
        c.proposal(v, intent, row, additional=pin)


@pytest.mark.parametrize(
    "fault",
    [
        "empty",
        "wrong-key",
        "coin",
        "network",
        "payload",
        "witness",
        "offer",
        "replaced",
        "review",
        "replay",
    ],
)
def test_final(fault):
    v, intent, _, sk, pin, row, offer, spends, full = prepare(b"x")
    review = c.proposal(v, intent, row, additional=pin)
    if fault == "wrong-key":
        sk = AugSchemeMPL.key_gen(os.urandom(32))
    if fault == "coin":
        full = b"x" + v.coin.name() + MAINNET
    if fault == "network":
        full = full[:-32] + bytes(32)
    if fault == "payload":
        full = b"y" + full[1:]
    sig = G2Element() if fault == "empty" else AugSchemeMPL.sign(sk, full)
    if fault == "witness":
        _, altered = sample(intent, "change", additional=[pin.condition()])
        spends = [c.decode(altered["bech32"])[0], spends[1]]
    if fault == "replaced":
        _, altered = sample(intent, "change", additional=[pin.condition()])
        spends = c.decode(altered["bech32"])
    if fault == "review":
        review = replace(review, additional=None)
    if fault == "replay":
        intent = replace(intent, challenge=c.bytes32(os.urandom(32)))
    if fault == "offer":
        offer["state"] = "CANCELLED"
    with pytest.raises(ValueError):
        c.signed(v, intent, review, offer | {"bech32": encoded(spends, sig)})


@pytest.mark.parametrize("key", [b"", bytes(48), bytes(G1Element())])
def test_key(key):
    _, _, _, _, p, _, _, _, _ = prepare(b"")
    with pytest.raises(ValueError):
        replace(p, public_key=key)
